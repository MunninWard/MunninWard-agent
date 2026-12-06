package logs

import (
	"strings"
	"testing"
	"time"
)

func event(severity, message string, fields map[string]any) Event {
	return Event{Severity: severity, Message: message, Fields: fields}
}

func mustSet(t *testing.T, minimum string, rules []Rule) *RuleSet {
	t.Helper()
	set, err := NewRuleSet(minimum, rules)
	if err != nil {
		t.Fatalf("NewRuleSet: %v", err)
	}
	return set
}

func TestWithoutRulesOnlyTheMinimumApplies(t *testing.T) {
	set := mustSet(t, "warning", nil)
	if set.Decide(event("error", "x", nil)) != Send {
		t.Fatal("error should be sent at minimum warning")
	}
	if set.Decide(event("info", "x", nil)) != BelowSeverity {
		t.Fatal("info should be below warning")
	}
}

func TestARuleReplacesTheMinimumForTheLinesItMatches(t *testing.T) {
	set := mustSet(t, "critical", []Rule{
		{Match: map[string]Matcher{"process": {Equals: []string{"sshd", "sudo"}}}, MinSeverity: "notice"},
	})
	if set.Decide(event("notice", "Accepted publickey", map[string]any{"process": "sshd"})) != Send {
		t.Fatal("sshd notice should be sent by its rule")
	}
	if set.Decide(event("error", "noise", map[string]any{"process": "mdworker"})) != BelowSeverity {
		t.Fatal("other processes keep the general minimum")
	}
	if set.Decide(event("critical", "fault", map[string]any{"process": "mdworker"})) != Send {
		t.Fatal("critical passes the general minimum")
	}
	if set.Floor() != "notice" {
		t.Fatalf("floor = %s, want notice", set.Floor())
	}
}

func TestDropAndFirstMatchWins(t *testing.T) {
	set := mustSet(t, "info", []Rule{
		{Match: map[string]Matcher{"subsystem": {Prefix: []string{"com.apple.network"}}}, Drop: true},
		{Match: map[string]Matcher{"subsystem": {Contains: []string{"network"}}}, MinSeverity: "debug"},
	})
	if set.Decide(event("critical", "x", map[string]any{"subsystem": "com.apple.network.tcp"})) != Dropped {
		t.Fatal("the first rule drops")
	}
	if set.Decide(event("debug", "x", map[string]any{"subsystem": "other.network"})) != Send {
		t.Fatal("the second rule lowers the minimum")
	}
	if set.Floor() != "debug" {
		t.Fatalf("floor = %s, want debug", set.Floor())
	}
}

func TestDropRulesDoNotLowerTheFloorAndMatchingIsCaseInsensitive(t *testing.T) {
	set := mustSet(t, "warning", []Rule{
		{Match: map[string]Matcher{"process": {Equals: []string{"SSHD"}}}, Drop: true},
	})
	if set.Floor() != "warning" {
		t.Fatalf("floor = %s", set.Floor())
	}
	if set.Decide(event("error", "x", map[string]any{"process": "sshd"})) != Dropped {
		t.Fatal("matching ignores case")
	}
}

func TestAllMatchFieldsMustMatchAndMissingFieldsNeverMatch(t *testing.T) {
	set := mustSet(t, "error", []Rule{{
		Match: map[string]Matcher{
			"channel": {Equals: []string{"Security"}},
			"eventId": {Equals: []string{"4625"}},
		},
		MinSeverity: "debug",
	}})
	if set.Decide(event("info", "x", map[string]any{"channel": "Security", "eventId": 4625})) != Send {
		t.Fatal("numeric event ids match their text")
	}
	if set.Decide(event("info", "x", map[string]any{"channel": "Security", "eventId": 4624})) != BelowSeverity {
		t.Fatal("a different event id does not match")
	}
	if set.Decide(event("info", "x", map[string]any{"channel": "Security"})) != BelowSeverity {
		t.Fatal("a missing field does not match")
	}
}

func TestMessageCanBeMatched(t *testing.T) {
	set := mustSet(t, "error", []Rule{
		{Match: map[string]Matcher{"message": {Contains: []string{"failed password"}}}, MinSeverity: "info"},
	})
	if set.Decide(event("info", "Failed password for root", nil)) != Send {
		t.Fatal("message should match")
	}
}

func TestInvalidFiltersAreRefused(t *testing.T) {
	long := strings.Repeat("a", MaxMatcherLength+1)
	cases := map[string]struct {
		minimum string
		rules   []Rule
	}{
		"unknown minimum":  {"loud", nil},
		"neither action":   {"info", []Rule{{Match: map[string]Matcher{"process": {Equals: []string{"a"}}}}}},
		"both actions":     {"info", []Rule{{Match: map[string]Matcher{"process": {Equals: []string{"a"}}}, Drop: true, MinSeverity: "info"}}},
		"unknown severity": {"info", []Rule{{Match: map[string]Matcher{"process": {Equals: []string{"a"}}}, MinSeverity: "loud"}}},
		"no match":         {"info", []Rule{{Drop: true}}},
		"unknown field":    {"info", []Rule{{Match: map[string]Matcher{"pid": {Equals: []string{"1"}}}, Drop: true}}},
		"empty matcher":    {"info", []Rule{{Match: map[string]Matcher{"process": {}}, Drop: true}}},
		"empty value":      {"info", []Rule{{Match: map[string]Matcher{"process": {Equals: []string{""}}}, Drop: true}}},
		"value too long":   {"info", []Rule{{Match: map[string]Matcher{"process": {Equals: []string{long}}}, Drop: true}}},
		"too many values":  {"info", []Rule{{Match: map[string]Matcher{"process": {Equals: make21()}}, Drop: true}}},
		"too many rules":   {"info", manyRules(MaxRules + 1)},
	}
	for name, c := range cases {
		if _, err := NewRuleSet(c.minimum, c.rules); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := NewRuleSet("info", manyRules(MaxRules)); err != nil {
		t.Errorf("the maximum number of rules is allowed: %v", err)
	}
}

func make21() []string {
	out := make([]string, MaxMatcherValues+1)
	for i := range out {
		out[i] = "v"
	}
	return out
}

func manyRules(n int) []Rule {
	rules := make([]Rule, n)
	for i := range rules {
		rules[i] = Rule{Match: map[string]Matcher{"process": {Equals: []string{"a"}}}, Drop: true}
	}
	return rules
}

func TestSummaryCountsWhatTheFilterDid(t *testing.T) {
	set := mustSet(t, "error", []Rule{
		{Match: map[string]Matcher{"process": {Equals: []string{"noisy"}}}, Drop: true},
	})
	set.Decide(event("critical", "a", nil))
	set.Decide(event("info", "b", nil))
	set.Decide(event("critical", "c", map[string]any{"process": "noisy"}))
	summary, ok := set.Summary("unified", time.Now())
	if !ok {
		t.Fatal("expected a summary")
	}
	if summary.Action != "agent.logs.filtered" || summary.Category != "agent" || summary.Severity != "info" {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if summary.Fields["read"] != 3 || summary.Fields["sent"] != 1 ||
		summary.Fields["belowSeverity"] != 1 || summary.Fields["droppedByRule"] != 1 {
		t.Fatalf("unexpected counts: %+v", summary.Fields)
	}
	if _, again := set.Summary("unified", time.Now()); again {
		t.Fatal("counters reset after a summary")
	}
}
