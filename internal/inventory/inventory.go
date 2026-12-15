// Package inventory describes the user accounts of a machine, the same way on every OS. The agent
// only describes what is there now; the platform compares it with what it saw before.
//
// Only what is needed to spot a changed account is collected. Password hashes are never read into
// a snapshot, and neither are full names, comments or keys (only the fingerprints of SSH keys).
package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Account types.
const (
	TypePerson   = "person"
	TypeSystem   = "system"   // accounts of the operating system and its services
	TypeExternal = "external" // not a local account (e.g. a domain user in a local admin group)
)

// Password states. Which of them a system can tell differs; unknown is never a change.
const (
	PasswordSet         = "set"
	PasswordEmpty       = "empty"       // signing in needs no password
	PasswordLocked      = "locked"      // a password exists but is locked
	PasswordNone        = "none"        // no password was ever set; other sign-in methods only
	PasswordRequired    = "required"    // Windows: the account needs a password
	PasswordNotRequired = "notRequired" // Windows: the account may have an empty password
	PasswordUnknown     = "unknown"
)

// Limits of one snapshot. A machine beyond them gets an incomplete snapshot.
const (
	MaxAccounts = 2000
	MaxGroups   = 200
	maxTextLen  = 256
	// Well below the gateway's message limit (1 MiB), also once quoted inside the message.
	maxBytes = 640 << 10
)

// Account is one user account.
type Account struct {
	// ID is the UID on Linux and macOS and the SID on Windows: it stays when the account is renamed.
	ID       string `json:"id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Disabled bool   `json:"disabled"`
	Password string `json:"password"`
	// Admin: the account is in an administrators group (or is UID 0).
	Admin  bool     `json:"admin"`
	Shell  string   `json:"shell,omitempty"`
	Home   string   `json:"home,omitempty"`
	Groups []string `json:"groups"`
	// Privileges are rights beyond the groups, e.g. "sudo: (root) NOPASSWD: ALL", and SSHKeys the
	// fingerprints of the keys that may sign in as the account. null: could not be read, which the
	// platform never takes for "none".
	Privileges []string `json:"privileges"`
	SSHKeys    []string `json:"sshKeys"`
}

// Snapshot is every account at one moment.
type Snapshot struct {
	Accounts []Account `json:"accounts"`
	// Complete is false when something could not be read: the platform then never takes a missing
	// account for a removed one.
	Complete bool `json:"complete"`
	// Problems names what could not be read, never account data.
	Problems []string `json:"problems,omitempty"`
	// Sessions are who is logged in now (agent 0.5.3). nil: the machine could not read them, which
	// the platform never takes for "nobody".
	Sessions []Session `json:"sessions"`
}

// Incomplete marks the snapshot as partial and says why.
func (s *Snapshot) Incomplete(problem string) {
	s.Complete = false
	if !slices.Contains(s.Problems, problem) {
		s.Problems = append(s.Problems, problem)
	}
}

// Note names something that could not be read for some accounts, without making the whole
// snapshot incomplete: their fields are null instead.
func (s *Snapshot) Note(problem string) {
	if !slices.Contains(s.Problems, problem) {
		s.Problems = append(s.Problems, problem)
	}
}

// Encode puts the snapshot in its one canonical form (sorted and bounded) and returns it as JSON
// with its SHA-256, so two collections of the same accounts give the same hash.
func Encode(snapshot Snapshot) (data []byte, hash string, err error) {
	normalized := normalize(snapshot)
	for {
		data, err = json.Marshal(normalized)
		if err != nil {
			return nil, "", fmt.Errorf("encode account snapshot: %w", err)
		}
		if len(data) <= maxBytes || len(normalized.Accounts) == 0 {
			break
		}
		normalized.Accounts = normalized.Accounts[:len(normalized.Accounts)*3/4]
		normalized.Incomplete("too_large")
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

func normalize(snapshot Snapshot) Snapshot {
	out := Snapshot{Complete: snapshot.Complete, Problems: slices.Clone(snapshot.Problems)}
	out.Sessions = normalizeSessions(snapshot.Sessions, &out)
	out.Accounts = make([]Account, 0, len(snapshot.Accounts))
	for _, account := range snapshot.Accounts {
		account.ID, account.Name = clip(account.ID), clip(account.Name)
		account.Shell, account.Home = clip(account.Shell), clip(account.Home)
		groups := make([]string, 0, len(account.Groups))
		for _, group := range account.Groups {
			if group = clip(group); group != "" {
				groups = append(groups, group)
			}
		}
		slices.Sort(groups)
		account.Groups = slices.Compact(groups)
		account.Privileges, account.SSHKeys = listed(account.Privileges), listed(account.SSHKeys)
		if len(account.Groups) > MaxGroups {
			account.Groups = account.Groups[:MaxGroups]
			out.Incomplete("too_many_groups")
		}
		out.Accounts = append(out.Accounts, account)
	}
	slices.SortFunc(out.Accounts, func(a, b Account) int {
		if byID := strings.Compare(a.ID, b.ID); byID != 0 {
			return byID
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(out.Accounts) > MaxAccounts {
		out.Accounts = out.Accounts[:MaxAccounts]
		out.Incomplete("too_many_accounts")
	}
	slices.Sort(out.Problems)
	return out
}

// clip bounds one text and keeps it valid UTF-8 (a passwd file may hold anything).
func clip(text string) string {
	text = strings.ToValidUTF8(text, "�")
	return clipTo(text, maxTextLen)
}

func clipTo(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}
