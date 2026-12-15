package posture

import (
	"context"
	"path/filepath"
	"strings"
)

const (
	sshdConfig     = "/etc/ssh/sshd_config"
	maxIncludeDeep = 5
)

// sshSettings are the three SSH settings the checks look at, lower case.
type sshSettings struct {
	rootLogin, emptyPasswords, passwordAuth string
}

// The values OpenSSH uses when a setting is not given.
func sshDefaults() sshSettings {
	return sshSettings{rootLogin: "prohibit-password", emptyPasswords: "no", passwordAuth: "yes"}
}

// sshChecks tells whether root may log in with a password, whether empty passwords are accepted
// and whether SSH takes passwords at all. It asks the SSH server for its effective settings
// (sshd -T) and reads the configuration files itself where that is not possible.
func (e Env) sshChecks(ctx context.Context, snapshot *Snapshot) {
	program, hasBinary := e.find("sshd")
	if !hasBinary && !e.exists(sshdConfig) {
		for _, id := range []string{SSHRootLogin, SSHEmptyPasswords, SSHPasswordAuth} {
			snapshot.Add(id, NA, "")
		}
		return
	}
	if e.SSHActive != nil && !e.SSHActive(ctx) {
		for _, id := range []string{SSHRootLogin, SSHEmptyPasswords, SSHPasswordAuth} {
			snapshot.Add(id, NA, "not_running")
		}
		return
	}
	settings, ok := sshSettings{}, false
	if hasBinary && e.Run != nil {
		if out, err := e.Run(ctx, program, "-T"); err == nil {
			settings, ok = parseSSHDT(out)
		}
	}
	if !ok {
		var matched bool
		settings, ok, matched = e.readSSHConfig()
		if matched {
			snapshot.Note("ssh_match_blocks")
		}
	}
	if !ok {
		for _, id := range []string{SSHRootLogin, SSHEmptyPasswords, SSHPasswordAuth} {
			snapshot.Add(id, Unknown, "")
		}
		snapshot.Note("ssh_unreadable")
		return
	}
	snapshot.Add(SSHRootLogin, failIf(settings.rootLogin == "yes"), settings.rootLogin)
	snapshot.Add(SSHEmptyPasswords, failIf(settings.emptyPasswords == "yes"), settings.emptyPasswords)
	snapshot.Add(SSHPasswordAuth, failIf(settings.passwordAuth == "yes"), settings.passwordAuth)
}

func failIf(bad bool) string {
	if bad {
		return Fail
	}
	return Pass
}

func (e Env) find(name string) (string, bool) {
	if e.Find == nil {
		return "", false
	}
	return e.Find(name)
}

// parseSSHDT reads what `sshd -T` prints: one lower case "keyword value" line per setting.
func parseSSHDT(output string) (sshSettings, bool) {
	settings := sshDefaults()
	found := 0
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		value = strings.ToLower(strings.TrimSpace(value))
		switch strings.ToLower(key) {
		case "permitrootlogin":
			settings.rootLogin = value
			found++
		case "permitemptypasswords":
			settings.emptyPasswords = value
			found++
		case "passwordauthentication":
			settings.passwordAuth = value
			found++
		}
	}
	// A real answer always has all three.
	return settings, found == 3
}

// readSSHConfig follows the configuration files the way sshd does: the first value of a setting
// wins, Include lines are followed, and everything after the first Match line is left out because
// it only holds for some connections (matched says that such a line was there).
func (e Env) readSSHConfig() (settings sshSettings, ok, matched bool) {
	settings = sshDefaults()
	seen := map[string]bool{}
	text, err := e.readFile(sshdConfig)
	if err != nil {
		return settings, false, false
	}
	var read func(text string, depth int) bool
	read = func(text string, depth int) bool {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(strings.ReplaceAll(line, "=", " "))
			if len(fields) < 2 {
				continue
			}
			key, value := strings.ToLower(fields[0]), strings.ToLower(strings.Trim(fields[1], "\""))
			switch key {
			case "match":
				matched = true
				return false
			case "include":
				if depth >= maxIncludeDeep {
					continue
				}
				for _, pattern := range fields[1:] {
					pattern = strings.Trim(pattern, "\"")
					if !strings.HasPrefix(pattern, "/") {
						pattern = "/etc/ssh/" + pattern
					}
					files, _ := filepath.Glob(e.Root + pattern)
					for _, file := range files {
						inner, err := e.readFile(strings.TrimPrefix(file, e.Root))
						if err == nil && !read(inner, depth+1) {
							return false
						}
					}
				}
			case "permitrootlogin", "permitemptypasswords", "passwordauthentication":
				if seen[key] {
					continue
				}
				seen[key] = true
				switch key {
				case "permitrootlogin":
					settings.rootLogin = value
				case "permitemptypasswords":
					settings.emptyPasswords = value
				default:
					settings.passwordAuth = value
				}
			}
		}
		return true
	}
	read(text, 0)
	return settings, true, matched
}
