//go:build linux

package linux

import "testing"

func TestTerminalFromProcStat(t *testing.T) {
	cases := map[string]string{
		"3273 (bash) S 3272 3273 3273 34816 3277 0":  "pts/0",
		"3273 (a ) b) S 3272 3273 3273 34819 3277 0": "pts/3",
		"900 (login) S 1 900 900 1025 900 0":         "tty1",
		"1359 (sshd) S 1 1359 1359 0 -1 0":           "",
		"garbage":                                    "",
	}
	for stat, want := range cases {
		if got := statTerminal(stat); got != want {
			t.Errorf("statTerminal(%q) = %q, want %q", stat, got, want)
		}
	}
}

func TestSessionScope(t *testing.T) {
	if got := sessionScope("0::/user.slice/user-1000.slice/session-22.scope\n"); got != "session-22.scope" {
		t.Errorf("got %q", got)
	}
	if got := sessionScope("0::/system.slice/ssh.service\n"); got != "" {
		t.Errorf("got %q", got)
	}
}
