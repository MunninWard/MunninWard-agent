package mac

import (
	"strings"
	"testing"
)

func TestMacNamesAndTerminals(t *testing.T) {
	for name, want := range map[string]bool{"alice": true, "_www": true, "a.b-c": true, "": false, "-x": false, "a b": false, "a;b": false, "a/b": false} {
		if got := validAccountName(name); got != want {
			t.Errorf("account %q = %v", name, got)
		}
	}
	for session, want := range map[string]bool{"ttys001": true, "ttys0012": true, "console": false, "tty1": false, "ttys": false, "../x": false, "ttys001 x": false} {
		if got := validTerminal(session); got != want {
			t.Errorf("terminal %q = %v", session, got)
		}
	}
	if got := strings.Join(pwpolicyArgs("alice", false), " "); got != "-u alice -disableuser" {
		t.Fatal(got)
	}
	if got := strings.Join(pwpolicyArgs("alice", true), " "); got != "-u alice -enableuser" {
		t.Fatal(got)
	}
}

func TestProcessesOfAnAccountOnATerminal(t *testing.T) {
	output := "  412 bob\n  413 bob\n  500 alice\n    1 bob\n  abc bob\n  601 bobby\n"
	got := parsePS(output, "bob")
	if len(got) != 2 || got[0] != 412 || got[1] != 413 {
		t.Fatalf("pids = %v (only the account's own processes, never pid 1)", got)
	}
	if got := strings.Join(psArgs("ttys003"), " "); got != "-t ttys003 -o pid=,user=" {
		t.Fatal(got)
	}
}
