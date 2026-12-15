package inventory

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

// Session kinds. Linux and macOS cannot tell SSH from other remote programs: a terminal with a
// remote host that sshd or another login program wrote down is called "ssh".
const (
	SessionSSH     = "ssh"
	SessionConsole = "console"
	SessionRemote  = "remote" // remote desktop and similar
	SessionLocal   = "local"  // a terminal or window on this machine
)

// Session states.
const (
	SessionActive       = "active"
	SessionDisconnected = "disconnected"
)

// MaxSessions bounds the sessions in one snapshot.
const MaxSessions = 200

// Session is one logged-in session at the moment of the snapshot. Never what runs in it: no
// commands, processes or window titles.
type Session struct {
	User string `json:"user"`
	// ID is the terminal (pts/0, ttys001) or the session number on Windows.
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// From is the address the session came from (an IP address, or a host name when that is all
	// the machine wrote down); empty for a local session.
	From string `json:"from,omitempty"`
	// Since is when the session began, in milliseconds since the Unix epoch; 0 when unknown.
	Since int64  `json:"since"`
	State string `json:"state"`
}

// cleanText keeps a name or terminal as printable text of a bounded length.
func cleanText(text string, limit int) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '�' {
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, ""))
	return clipTo(strings.TrimSpace(text), limit)
}

// CleanAddress returns an IP address as it is written in the platform's events, or a plain host
// name; anything else (an X display such as ":0", a terminal multiplexer's text) gives "".
func CleanAddress(host string) string {
	host = strings.TrimSpace(strings.TrimRight(host, "\x00"))
	if host == "" || len(host) > 253 {
		return ""
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Unmap().String()
	}
	for _, r := range host {
		valid := r == '.' || r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if !valid {
			return ""
		}
	}
	return host
}

// normalizeSessions bounds, cleans and sorts the sessions, so two looks at the same sessions give
// the same hash. nil stays nil: the machine could not read them.
func normalizeSessions(sessions []Session, snapshot *Snapshot) []Session {
	if sessions == nil {
		return nil
	}
	out := make([]Session, 0, len(sessions))
	for _, session := range sessions {
		session.User = cleanText(session.User, maxTextLen)
		session.ID = cleanText(session.ID, 64)
		session.From = cleanText(session.From, maxTextLen)
		if session.User == "" {
			continue
		}
		out = append(out, session)
	}
	slices.SortFunc(out, func(a, b Session) int {
		return cmp.Or(
			strings.Compare(a.User, b.User), strings.Compare(a.ID, b.ID),
			cmp.Compare(a.Since, b.Since), strings.Compare(a.From, b.From),
		)
	})
	out = slices.Compact(out)
	if len(out) > MaxSessions {
		out = out[:MaxSessions]
		snapshot.Note("too_many_sessions")
	}
	return out
}
