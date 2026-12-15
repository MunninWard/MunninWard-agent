package mac

import (
	"regexp"
	"strconv"
	"strings"
)

// Everything in this file builds or reads text and runs nothing, so it is tested on any system.

var (
	accountName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	terminal    = regexp.MustCompile(`^ttys[0-9]{3,4}$`)
)

func validAccountName(name string) bool { return accountName.MatchString(name) }

// validTerminal accepts a terminal the way utmpx writes it (ttys001).
func validTerminal(session string) bool { return terminal.MatchString(session) }

// pwpolicyArgs disable or enable an account: a disabled account cannot sign in at all.
func pwpolicyArgs(name string, enable bool) []string {
	flag := "-disableuser"
	if enable {
		flag = "-enableuser"
	}
	return []string{"-u", name, flag}
}

// psArgs list the processes on a terminal, one per line with the owner: "  123 bob".
func psArgs(session string) []string {
	return []string{"-t", session, "-o", "pid=,user="}
}

// parsePS reads the output of psArgs and returns the processes of the account.
func parsePS(output, account string) []int {
	var pids []int
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != account {
			continue
		}
		if pid, err := strconv.Atoi(fields[0]); err == nil && pid > 1 {
			pids = append(pids, pid)
		}
	}
	return pids
}
