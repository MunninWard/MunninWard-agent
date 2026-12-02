// Package thresholds turns performance samples into a small number of events.
//
// A value above its threshold for at least Duration raises one "high" event. Nothing more is
// raised while it stays high, and after it recovers ("recovered" event) a new "high" waits for
// Cooldown since the last one, so a flapping value cannot flood the platform.
package thresholds

import (
	"fmt"
	"sort"
	"time"

	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/internal/config"
	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/internal/metrics"
)

// Rule watches one value.
type Rule struct {
	Key       string // e.g. "cpu", "memory", "disk:/var"
	Metric    string // event action family: cpu, memory, disk, load, temperature
	Label     string // human description, e.g. "CPU usage"
	Unit      string
	Threshold float64
	Duration  time.Duration
	Cooldown  time.Duration
}

// Event is raised when a rule starts or stops firing.
type Event struct {
	Key       string    `json:"key"`
	Action    string    `json:"action"` // host.cpu.high, host.cpu.recovered, ...
	Severity  string    `json:"severity"`
	Message   string    `json:"message"`
	Value     float64   `json:"value"`
	Threshold float64   `json:"threshold"`
	At        time.Time `json:"at"`
}

type ruleState struct {
	aboveSince time.Time
	firing     bool
	lastFired  time.Time
}

// Evaluator keeps state between samples. Not safe for concurrent use.
type Evaluator struct {
	rules map[string]Rule
	state map[string]*ruleState
}

func NewEvaluator() *Evaluator {
	return &Evaluator{rules: map[string]Rule{}, state: map[string]*ruleState{}}
}

// SetRules replaces the rules (after a configuration change). State of rules that stay is kept,
// so an ongoing condition does not raise a second event.
func (e *Evaluator) SetRules(rules []Rule) {
	next := make(map[string]Rule, len(rules))
	for _, rule := range rules {
		next[rule.Key] = rule
	}
	for key := range e.state {
		if _, ok := next[key]; !ok {
			delete(e.state, key)
		}
	}
	e.rules = next
}

// Observe feeds one value of a rule and returns the events it causes (zero or one).
func (e *Evaluator) Observe(key string, value float64, at time.Time) []Event {
	rule, ok := e.rules[key]
	if !ok {
		return nil
	}
	st := e.state[key]
	if st == nil {
		st = &ruleState{}
		e.state[key] = st
	}
	if value > rule.Threshold {
		if st.aboveSince.IsZero() {
			st.aboveSince = at
		}
		cooledDown := st.lastFired.IsZero() || at.Sub(st.lastFired) >= rule.Cooldown
		if !st.firing && at.Sub(st.aboveSince) >= rule.Duration && cooledDown {
			st.firing = true
			st.lastFired = at
			return []Event{event(rule, "high", value, at)}
		}
		return nil
	}
	st.aboveSince = time.Time{}
	if st.firing {
		st.firing = false
		return []Event{event(rule, "recovered", value, at)}
	}
	return nil
}

// ObserveSample feeds every watched value of a sample.
func (e *Evaluator) ObserveSample(sample metrics.Sample) []Event {
	var events []Event
	at := sample.At
	if sample.CPUPercent != nil {
		events = append(events, e.Observe("cpu", *sample.CPUPercent, at)...)
	}
	if sample.Memory != nil {
		events = append(events, e.Observe("memory", sample.Memory.UsedPercent, at)...)
	}
	for _, disk := range sample.Disks {
		events = append(events, e.Observe("disk:"+disk.Mount, disk.UsedPercent, at)...)
	}
	if sample.Load != nil && sample.CPUCount > 0 {
		events = append(events, e.Observe("load", sample.Load.Load1/float64(sample.CPUCount), at)...)
	}
	if sample.TemperatureC != nil {
		events = append(events, e.Observe("temperature", *sample.TemperatureC, at)...)
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Key < events[j].Key })
	return events
}

func event(rule Rule, kind string, value float64, at time.Time) Event {
	severity := "warning"
	message := fmt.Sprintf("%s is %.1f%s, above %.1f%s", rule.Label, value, rule.Unit, rule.Threshold, rule.Unit)
	if rule.Duration > 0 {
		message += fmt.Sprintf(" for more than %s", rule.Duration)
	}
	if kind == "recovered" {
		severity = "info"
		message = fmt.Sprintf("%s is back to %.1f%s (threshold %.1f%s)", rule.Label, value, rule.Unit, rule.Threshold, rule.Unit)
	}
	return Event{
		Key:       rule.Key,
		Action:    fmt.Sprintf("host.%s.%s", rule.Metric, kind),
		Severity:  severity,
		Message:   message,
		Value:     value,
		Threshold: rule.Threshold,
		At:        at,
	}
}

// RulesFor builds the rules of a configuration. Disk rules need the mounts seen on the machine
// (the configuration may limit them).
func RulesFor(cfg config.Config, mounts []string) []Rule {
	m := cfg.Monitoring
	var rules []Rule
	sec := func(n int) time.Duration { return time.Duration(n) * time.Second }
	if m.CPU.Enabled {
		rules = append(rules, Rule{Key: "cpu", Metric: "cpu", Label: "CPU usage", Unit: "%",
			Threshold: m.CPU.Threshold, Duration: sec(m.CPU.DurationSec), Cooldown: sec(m.CPU.CooldownSec)})
	}
	if m.Memory.Enabled {
		rules = append(rules, Rule{Key: "memory", Metric: "memory", Label: "Memory usage", Unit: "%",
			Threshold: m.Memory.Threshold, Duration: sec(m.Memory.DurationSec), Cooldown: sec(m.Memory.CooldownSec)})
	}
	if m.Disk.Enabled {
		watched := map[string]bool{}
		for _, mount := range m.Disk.Mounts {
			watched[mount] = true
		}
		for _, mount := range mounts {
			if len(watched) > 0 && !watched[mount] {
				continue
			}
			rules = append(rules, Rule{Key: "disk:" + mount, Metric: "disk", Label: "Disk usage of " + mount, Unit: "%",
				Threshold: m.Disk.Threshold, Cooldown: sec(m.Disk.CooldownSec)})
		}
	}
	if m.Load.Enabled && m.Load.Threshold != nil {
		rules = append(rules, Rule{Key: "load", Metric: "load", Label: "Load per CPU core",
			Threshold: *m.Load.Threshold, Duration: sec(m.Load.DurationSec), Cooldown: sec(m.Load.CooldownSec)})
	}
	if m.Temperature.Enabled && m.Temperature.Threshold != nil {
		rules = append(rules, Rule{Key: "temperature", Metric: "temperature", Label: "Temperature", Unit: "°C",
			Threshold: *m.Temperature.Threshold, Duration: sec(m.Temperature.DurationSec), Cooldown: sec(m.Temperature.CooldownSec)})
	}
	return rules
}
