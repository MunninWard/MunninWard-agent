//go:build linux

package linux

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

// logindSessions reads who is logged in from systemd-logind, for distributions without utmp
// (Ubuntu 26.04). Only sessions of a person on a terminal count, as in utmp.
func (p *Platform) logindSessions() ([]inventory.Session, error) {
	entries, err := os.ReadDir(p.hostPath("/run/systemd/sessions"))
	if errors.Is(err, fs.ErrNotExist) {
		return []inventory.Session{}, nil
	}
	if err != nil {
		return nil, err
	}
	terminals, err := scopeTerminals(p.hostPath("/proc"))
	if err != nil {
		return nil, err
	}
	sessions := []inventory.Session{}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || strings.Contains(entry.Name(), ".") {
			continue
		}
		data, err := os.ReadFile(p.hostPath("/run/systemd/sessions/" + entry.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		fields := map[string]string{}
		for _, line := range strings.Split(string(data), "\n") {
			if key, value, found := strings.Cut(line, "="); found {
				fields[key] = value
			}
		}
		if fields["CLASS"] != "user" || fields["STATE"] == "closing" || fields["USER"] == "" {
			continue
		}
		terminal := strings.TrimPrefix(fields["TTY"], "/dev/")
		if terminal == "" {
			// sshd opens the session before it has a terminal: the session's processes know it.
			terminal = terminals[fields["SCOPE"]]
		}
		if terminal == "" {
			continue
		}
		micros, _ := strconv.ParseInt(fields["REALTIME"], 10, 64)
		sessions = append(sessions, inventory.UnixSession(fields["USER"], terminal, fields["REMOTE_HOST"], micros/1_000_000))
	}
	return sessions, nil
}

// scopeTerminals maps each session scope (session-3.scope) to the terminal of its processes.
func scopeTerminals(proc string) (map[string]string, error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		// A process that ends while we look is not an error.
		cgroup, err := os.ReadFile(proc + "/" + entry.Name() + "/cgroup")
		if err != nil {
			continue
		}
		scope := sessionScope(string(cgroup))
		if scope == "" || out[scope] != "" {
			continue
		}
		stat, err := os.ReadFile(proc + "/" + entry.Name() + "/stat")
		if err != nil {
			continue
		}
		if terminal := statTerminal(string(stat)); terminal != "" {
			out[scope] = terminal
		}
	}
	return out, nil
}

func sessionScope(cgroup string) string {
	for _, part := range strings.FieldsFunc(cgroup, func(r rune) bool { return r == '/' || r == '\n' }) {
		if strings.HasPrefix(part, "session-") && strings.HasSuffix(part, ".scope") {
			return part
		}
	}
	return ""
}

// statTerminal names the controlling terminal in a /proc/<pid>/stat line ("" for none).
func statTerminal(stat string) string {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return ""
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 5 {
		return ""
	}
	number, err := strconv.Atoi(fields[4])
	if err != nil || number <= 0 {
		return ""
	}
	major := number >> 8 & 0xfff
	minor := number&0xff | number>>12&0xfff00
	switch {
	case major >= 136 && major <= 143:
		return "pts/" + strconv.Itoa((major-136)*256+minor)
	case major == 4 && minor < 64:
		return "tty" + strconv.Itoa(minor)
	}
	return ""
}
