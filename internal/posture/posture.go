// Package posture checks how well a machine is hardened: whether a firewall is on, whether the disk
// is encrypted, whether root may log in over SSH with a password, whether an antivirus runs, and so
// on. The agent only reads. It never changes a setting, and it sends nothing but a fixed check id, a
// result and one short fixed word (such as "yes" or "prohibit-password") for each check.
//
// Nothing here logs a setting, a path or a value, and no file content leaves the machine.
package posture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// What a check found.
const (
	Pass    = "pass"    // the setting is as it should be
	Fail    = "fail"    // the setting is not as it should be
	Unknown = "unknown" // it could not be told (a tool is missing or the setting could not be read)
	NA      = "na"      // the check does not apply to this machine
)

// The checks. The ids are part of the protocol: the platform owns what each one means.
const (
	SSHRootLogin      = "ssh.root_login"      // root may log in over SSH with a password
	SSHEmptyPasswords = "ssh.empty_passwords" // SSH accepts accounts with an empty password
	SSHPasswordAuth   = "ssh.password_auth"   // SSH accepts passwords at all
	FirewallEnabled   = "firewall.enabled"    // a host firewall has rules or is on
	DiskEncrypted     = "disk.encrypted"      // the system disk is encrypted
	AVRealtime        = "av.realtime"         // an antivirus protects in real time (Windows)
	GatekeeperEnabled = "gatekeeper.enabled"  // Gatekeeper checks programs before they run (macOS)
	LSMActive         = "lsm.active"          // SELinux or AppArmor enforces (Linux)
	UACEnabled        = "uac.enabled"         // user account control is on (Windows)
	LSAProtected      = "lsa.protected"       // the local security authority runs protected (Windows)
	SIPEnabled        = "sip.enabled"         // system integrity protection is on (macOS)
	RDPNLA            = "rdp.nla"             // remote desktop needs network level authentication
	SMB1Disabled      = "smb1.disabled"       // the old SMBv1 protocol is off
	SecureBoot        = "secureboot.enabled"  // the machine boots only signed software
	AutoUpdates       = "updates.automatic"   // security updates install by themselves
)

const (
	// MaxChecks bounds a snapshot: more than this is a sign that something is wrong.
	MaxChecks = 64
	maxID     = 60
	maxValue  = 40
)

// Check is one finding.
type Check struct {
	ID     string `json:"id"`
	Result string `json:"result"`
	// Value is one short fixed word that says what was found ("yes", "none", "luks", "ufw"). The platform
	// shows it next to the result. It never holds a path, a name or free text.
	Value string `json:"value,omitempty"`
}

// Snapshot is every check of one run.
type Snapshot struct {
	Checks []Check `json:"checks"`
	// Complete is false when the run could not finish: the platform then keeps what it had.
	Complete bool `json:"complete"`
	// Problems names what could not be read, never a path or a name.
	Problems []string `json:"problems,omitempty"`
}

// New starts a snapshot that is complete until something says otherwise.
func New() Snapshot { return Snapshot{Complete: true} }

// Add records one check.
func (s *Snapshot) Add(id, result, value string) {
	s.Checks = append(s.Checks, Check{ID: id, Result: result, Value: value})
}

// Note names something that could not be read without making the snapshot incomplete.
func (s *Snapshot) Note(problem string) {
	if !slices.Contains(s.Problems, problem) {
		s.Problems = append(s.Problems, problem)
	}
}

// Incomplete marks the snapshot as partial and says why.
func (s *Snapshot) Incomplete(problem string) {
	s.Complete = false
	s.Note(problem)
}

// Encode puts the snapshot in its one canonical form (sorted, deduplicated and bounded) and returns
// it as JSON with its SHA-256, so two runs that find the same give the same hash.
func Encode(snapshot Snapshot) (data []byte, hash string, err error) {
	data, err = json.Marshal(normalize(snapshot))
	if err != nil {
		return nil, "", fmt.Errorf("encode the snapshot: %w", err)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

func normalize(snapshot Snapshot) Snapshot {
	out := Snapshot{Complete: snapshot.Complete, Problems: slices.Clone(snapshot.Problems)}
	seen := map[string]bool{}
	for _, check := range snapshot.Checks {
		check.ID = strings.ToLower(clipTo(check.ID, maxID))
		check.Value = word(check.Value)
		if check.ID == "" || seen[check.ID] {
			continue
		}
		if !slices.Contains([]string{Pass, Fail, Unknown, NA}, check.Result) {
			check.Result = Unknown
		}
		seen[check.ID] = true
		out.Checks = append(out.Checks, check)
	}
	slices.SortFunc(out.Checks, func(a, b Check) int { return strings.Compare(a.ID, b.ID) })
	if len(out.Checks) > MaxChecks {
		out.Checks = out.Checks[:MaxChecks]
		out.Incomplete("too_many_checks")
	}
	for i, problem := range out.Problems {
		out.Problems[i] = clipTo(problem, 40)
	}
	slices.Sort(out.Problems)
	return out
}

// word keeps a value to lower case letters, digits and . _ - so it can only be a short fixed word.
func word(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	kept := strings.Map(func(r rune) rune {
		if r < unicode.MaxASCII && (unicode.IsLower(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-') {
			return r
		}
		return -1
	}, value)
	if len(kept) > maxValue {
		kept = kept[:maxValue]
	}
	return kept
}

// clipTo cuts text to at most limit characters and drops control characters.
func clipTo(text string, limit int) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	text = strings.TrimSpace(text)
	runes := []rune(text)
	if len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return text
}
