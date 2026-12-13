package logs

import "testing"

func TestSuccessfulLogin(t *testing.T) {
	accepted := "Accepted password for alice from 203.0.113.7 port 5 ssh2"
	journal := func(identifier, message string) Event {
		return Event{Message: message, Fields: map[string]any{"identifier": identifier}}
	}
	cases := []struct {
		name  string
		event Event
		want  bool
	}{
		{"journal", journal("sshd-session", accepted), true},
		{"failed", journal("sshd", "Failed password for alice from 203.0.113.7 port 5 ssh2"), false},
		{"another program", journal("nginx", accepted), false},
		{"file", Event{Message: "Dec 13 19:42:05 web-1 sshd[10]: " + accepted}, true},
		{"file, name holding the words", Event{Message: "Dec 13 19:42:05 web-1 sshd[10]: Invalid user x]: Accepted from 203.0.113.7"}, false},
		{"windows", Event{Fields: map[string]any{"channel": "Security", "eventId": 4624}}, true},
		{"windows failure", Event{Fields: map[string]any{"channel": "Security", "eventId": 4625}}, false},
	}
	for _, c := range cases {
		if got := SuccessfulLogin(c.event); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestRoutineLinesAreLeftOutUnlessEverythingIsCollected(t *testing.T) {
	rules := []Rule{{Match: map[string]Matcher{"eventId": {Equals: []string{"4624"}}}, MinSeverity: "info"}}
	event := Event{Severity: "info", Routine: true, Fields: map[string]any{"eventId": 4624}}
	recommended, err := NewRuleSet("warning", rules)
	if err != nil {
		t.Fatal(err)
	}
	if recommended.Decide(event) != Dropped {
		t.Fatal("a routine line was sent")
	}
	all, err := NewRuleSet("debug", nil)
	if err != nil {
		t.Fatal(err)
	}
	if all.Decide(event) != Send {
		t.Fatal("collecting everything left a line out")
	}
}
