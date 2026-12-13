package logs

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Limits on the rules the platform sends (the platform enforces the same).
const (
	MaxRules         = 40
	MaxMatcherValues = 20
	MaxMatcherLength = 200
)

// Fields a rule can match. They are the fields the sources put on their events (Event.Fields),
// plus "message". A field an event does not have never matches.
var matchFields = map[string]bool{
	"process": true, "identifier": true, "unit": true, "subsystem": true, "category": true,
	"channel": true, "provider": true, "eventId": true, "message": true,
}

// Matcher matches one field: a value is accepted when it equals, starts with or contains any of
// the listed strings (case-insensitive).
type Matcher struct {
	Equals   []string `json:"equals,omitempty"`
	Prefix   []string `json:"prefix,omitempty"`
	Contains []string `json:"contains,omitempty"`
}

// Rule decides what happens to the events it matches. All fields in Match must match. Exactly
// one of MinSeverity (this rule's own minimum, instead of the general one) and Drop is set.
// Rules are tried in order and the first match wins.
type Rule struct {
	Match       map[string]Matcher `json:"match"`
	MinSeverity string             `json:"minSeverity,omitempty"`
	Drop        bool               `json:"drop,omitempty"`
}

// Verdict is what a RuleSet decides for one event.
type Verdict int

const (
	Send Verdict = iota
	// BelowSeverity: under the minimum that applies to it.
	BelowSeverity
	// Dropped: a rule says to drop it.
	Dropped
)

type compiledMatcher struct {
	equals, prefix, contains []string
}

type compiledRule struct {
	match       map[string]compiledMatcher
	minSeverity string
	drop        bool
}

// RuleSet is the verified filter of one log source: a general minimum severity and rules.
type RuleSet struct {
	minSeverity string
	rules       []compiledRule

	mu      sync.Mutex
	seen    int
	sent    int
	below   int
	dropped int
}

// NewRuleSet verifies and compiles the filter. An invalid filter is an error: the agent then
// refuses the whole configuration instead of collecting something the user did not choose.
func NewRuleSet(minSeverity string, rules []Rule) (*RuleSet, error) {
	if _, ok := severityRank[minSeverity]; !ok {
		return nil, fmt.Errorf("unknown minimum severity %q", minSeverity)
	}
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("at most %d log rules are allowed", MaxRules)
	}
	set := &RuleSet{minSeverity: minSeverity}
	for i, rule := range rules {
		compiled, err := compileRule(rule)
		if err != nil {
			return nil, fmt.Errorf("log rule %d: %w", i+1, err)
		}
		set.rules = append(set.rules, compiled)
	}
	return set, nil
}

// ValidateRules checks a configuration's filter without keeping it.
func ValidateRules(minSeverity string, rules []Rule) error {
	_, err := NewRuleSet(minSeverity, rules)
	return err
}

func compileRule(rule Rule) (compiledRule, error) {
	if rule.Drop == (rule.MinSeverity != "") {
		return compiledRule{}, fmt.Errorf("set either drop or minSeverity")
	}
	if rule.MinSeverity != "" {
		if _, ok := severityRank[rule.MinSeverity]; !ok {
			return compiledRule{}, fmt.Errorf("unknown severity %q", rule.MinSeverity)
		}
	}
	if len(rule.Match) == 0 {
		return compiledRule{}, fmt.Errorf("a rule needs at least one match field")
	}
	out := compiledRule{match: map[string]compiledMatcher{}, minSeverity: rule.MinSeverity, drop: rule.Drop}
	for field, matcher := range rule.Match {
		if !matchFields[field] {
			return compiledRule{}, fmt.Errorf("unknown match field %q", field)
		}
		compiled, err := compileMatcher(matcher)
		if err != nil {
			return compiledRule{}, fmt.Errorf("%s: %w", field, err)
		}
		out.match[field] = compiled
	}
	return out, nil
}

func compileMatcher(m Matcher) (compiledMatcher, error) {
	total := len(m.Equals) + len(m.Prefix) + len(m.Contains)
	if total == 0 {
		return compiledMatcher{}, fmt.Errorf("a matcher needs at least one value")
	}
	if total > MaxMatcherValues {
		return compiledMatcher{}, fmt.Errorf("at most %d values per matcher", MaxMatcherValues)
	}
	lower := func(values []string) ([]string, error) {
		out := make([]string, 0, len(values))
		for _, value := range values {
			if value == "" || len(value) > MaxMatcherLength {
				return nil, fmt.Errorf("values must be 1 to %d characters", MaxMatcherLength)
			}
			out = append(out, strings.ToLower(value))
		}
		return out, nil
	}
	var c compiledMatcher
	var err error
	if c.equals, err = lower(m.Equals); err != nil {
		return c, err
	}
	if c.prefix, err = lower(m.Prefix); err != nil {
		return c, err
	}
	c.contains, err = lower(m.Contains)
	return c, err
}

func (m compiledMatcher) matches(value string) bool {
	value = strings.ToLower(value)
	for _, v := range m.equals {
		if value == v {
			return true
		}
	}
	for _, v := range m.prefix {
		if strings.HasPrefix(value, v) {
			return true
		}
	}
	for _, v := range m.contains {
		if strings.Contains(value, v) {
			return true
		}
	}
	return false
}

func (r compiledRule) matches(event Event) bool {
	for field, matcher := range r.match {
		var value string
		if field == "message" {
			value = event.Message
		} else {
			raw, ok := event.Fields[field]
			if !ok || raw == nil {
				return false
			}
			value = fmt.Sprint(raw)
		}
		if !matcher.matches(value) {
			return false
		}
	}
	return true
}

// Floor is the lowest severity any part of the filter lets through. Sources use it to avoid
// reading lines that no rule could accept.
func (s *RuleSet) Floor() string {
	floor := s.minSeverity
	for _, rule := range s.rules {
		if !rule.drop && Rank(rule.minSeverity) < Rank(floor) {
			floor = rule.minSeverity
		}
	}
	return floor
}

// Decide applies the filter to one event and counts the outcome.
func (s *RuleSet) Decide(event Event) Verdict {
	verdict := Send
	minimum := s.minSeverity
	rules := s.rules
	if event.Routine && s.minSeverity != "debug" {
		verdict, rules = Dropped, nil
	}
	for _, rule := range rules {
		if !rule.matches(event) {
			continue
		}
		if rule.drop {
			verdict = Dropped
		} else {
			minimum = rule.minSeverity
		}
		break
	}
	if verdict == Send && !AtLeast(event.Severity, minimum) {
		verdict = BelowSeverity
	}
	s.mu.Lock()
	s.seen++
	switch verdict {
	case Send:
		s.sent++
	case BelowSeverity:
		s.below++
	case Dropped:
		s.dropped++
	}
	s.mu.Unlock()
	return verdict
}

// Summary returns an event describing what the filter did since the last call (nothing when
// no line was read). It is an agent event, so it is sent whatever the filter says: the user can
// always see how much a profile leaves out.
func (s *RuleSet) Summary(source string, now time.Time) (Event, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == 0 {
		return Event{}, false
	}
	seen, sent, below, dropped := s.seen, s.sent, s.below, s.dropped
	s.seen, s.sent, s.below, s.dropped = 0, 0, 0, 0
	return Event{
		Time:     now,
		Severity: "info",
		Category: "agent",
		Action:   "agent.logs.filtered",
		Message: fmt.Sprintf("%s: %d log lines read, %d sent, %d left out by severity, %d by rules",
			source, seen, sent, below, dropped),
		Fields: map[string]any{
			"source": source, "read": seen, "sent": sent, "belowSeverity": below, "droppedByRule": dropped,
		},
	}, true
}
