package thresholds

import (
	"testing"
	"time"

	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/internal/config"
)

func ptr(v float64) *float64 { return &v }

func actions(events []Event) []string {
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, e.Action)
	}
	return out
}

func TestSustainedThresholdFiresOnceAndRecovers(t *testing.T) {
	e := NewEvaluator()
	e.SetRules([]Rule{{Key: "cpu", Metric: "cpu", Label: "CPU usage", Unit: "%", Threshold: 90, Duration: time.Minute, Cooldown: 15 * time.Minute}})
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var got []string
	for i, value := range []float64{95, 96, 97, 99, 98, 50} { // every 30 s
		got = append(got, actions(e.Observe("cpu", value, t0.Add(time.Duration(i)*30*time.Second)))...)
	}
	want := []string{"host.cpu.high", "host.cpu.recovered"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestShortSpikesDoNotFire(t *testing.T) {
	e := NewEvaluator()
	e.SetRules([]Rule{{Key: "cpu", Metric: "cpu", Threshold: 90, Duration: time.Minute}})
	t0 := time.Now()
	for i, value := range []float64{95, 50, 95, 50, 95} {
		if events := e.Observe("cpu", value, t0.Add(time.Duration(i)*30*time.Second)); len(events) > 0 {
			t.Fatalf("spike fired: %v", actions(events))
		}
	}
}

func TestCooldownSuppressesFlapping(t *testing.T) {
	e := NewEvaluator()
	e.SetRules([]Rule{{Key: "disk:/", Metric: "disk", Threshold: 95, Cooldown: time.Hour}})
	t0 := time.Now()
	var got []string
	for i, value := range []float64{97, 90, 97, 90, 97} { // a minute apart
		got = append(got, actions(e.Observe("disk:/", value, t0.Add(time.Duration(i)*time.Minute)))...)
	}
	if len(got) != 2 || got[0] != "host.disk.high" || got[1] != "host.disk.recovered" {
		t.Fatalf("got %v", got)
	}
	// After the cooldown it may fire again.
	if a := actions(e.Observe("disk:/", 99, t0.Add(2*time.Hour))); len(a) != 1 || a[0] != "host.disk.high" {
		t.Fatalf("after cooldown got %v", a)
	}
}

func TestRulesForFollowsConfiguration(t *testing.T) {
	cfg := config.Default()
	cfg.Monitoring.Disk.Mounts = []string{"/var"}
	cfg.Monitoring.Load = config.Optional{Enabled: true, Threshold: ptr(2), DurationSec: 60}
	cfg.Monitoring.Memory.Enabled = false
	rules := RulesFor(cfg, []string{"/", "/var"})
	keys := map[string]bool{}
	for _, rule := range rules {
		keys[rule.Key] = true
	}
	if !keys["cpu"] || keys["memory"] || keys["disk:/"] || !keys["disk:/var"] || !keys["load"] || keys["temperature"] {
		t.Fatalf("unexpected rules %v", keys)
	}
}

func TestSetRulesKeepsOngoingState(t *testing.T) {
	e := NewEvaluator()
	rule := Rule{Key: "memory", Metric: "memory", Threshold: 80}
	e.SetRules([]Rule{rule})
	t0 := time.Now()
	if len(e.Observe("memory", 90, t0)) != 1 {
		t.Fatal("expected high")
	}
	e.SetRules([]Rule{rule})
	if len(e.Observe("memory", 91, t0.Add(time.Minute))) != 0 {
		t.Fatal("re-applying the same rules raised a second event")
	}
}
