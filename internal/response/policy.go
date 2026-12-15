package response

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// PolicyFile is where the machine's owner says which actions are allowed. It is written with
// `muninnward-agent actions allow` and is read again for every order, so a change takes effect
// at once. Only the service account may change it: the platform cannot.
const PolicyFile = "actions.json"

// Permissions the owner can give. Each covers the order that undoes it.
const (
	PermLockAccount = "lock_account" // lock_account, unlock_account
	PermKillSession = "kill_session"
	PermBlockIP     = "block_ip" // block_ip, unblock_ip
	PermIsolate     = "isolate"  // isolate, release
)

// Permissions lists them in the order they are shown.
var Permissions = []string{PermLockAccount, PermKillSession, PermBlockIP, PermIsolate}

// PermissionFor is the permission an order needs; false for an action that does not exist.
func PermissionFor(action string) (string, bool) {
	switch action {
	case LockAccount, UnlockAccount:
		return PermLockAccount, true
	case KillSession:
		return PermKillSession, true
	case BlockIP, UnblockIP:
		return PermBlockIP, true
	case Isolate, Release:
		return PermIsolate, true
	}
	return "", false
}

// MaxCheckin bounds how long an isolated machine may go between asking the platform whether the
// isolation is lifted.
const MaxCheckin = 24 * time.Hour

// Policy is what the machine allows.
type Policy struct {
	Allowed []string `json:"allowed"`
	// CheckinMinutes: an isolated machine brings its network up for a moment this often, behind its
	// firewall lock, to ask the platform whether the isolation is lifted. 0: it never does.
	CheckinMinutes int `json:"checkinMinutes,omitempty"`
}

// ErrInsecurePolicy means the policy file can be changed by someone other than the service
// account. It then allows nothing.
var ErrInsecurePolicy = errors.New("the actions file can be changed by other users: all actions are refused until it is fixed")

// Allows reports whether the owner allowed the permission.
func (p Policy) Allows(permission string) bool { return slices.Contains(p.Allowed, permission) }

// Checkin is how often an isolated machine asks the platform whether the isolation is lifted;
// 0 means never.
func (p Policy) Checkin() time.Duration {
	if p.CheckinMinutes <= 0 {
		return 0
	}
	return min(time.Duration(p.CheckinMinutes)*time.Minute, MaxCheckin)
}

// LoadPolicy reads the policy in dir. No file means nothing is allowed, and so does a file that
// cannot be trusted or read (the error says why).
func LoadPolicy(dir string) (Policy, error) {
	path := filepath.Join(dir, PolicyFile)
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Policy{}, nil
	}
	if err != nil {
		return Policy{}, fmt.Errorf("read the actions file: %w", err)
	}
	if err := checkPolicyFile(path); err != nil {
		return Policy{}, err
	}
	var stored Policy
	if err := json.Unmarshal(raw, &stored); err != nil {
		return Policy{}, fmt.Errorf("the actions file is damaged, so all actions are refused: %w", err)
	}
	var policy Policy
	for _, name := range Permissions {
		if slices.Contains(stored.Allowed, name) {
			policy.Allowed = append(policy.Allowed, name)
		}
	}
	policy.CheckinMinutes = max(0, min(stored.CheckinMinutes, int(MaxCheckin/time.Minute)))
	return policy, nil
}

// SavePolicy writes the policy, readable by the service account only.
func SavePolicy(dir string, policy Policy) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create the state directory: %w", err)
	}
	if policy.Allowed == nil {
		policy.Allowed = []string{}
	}
	data, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return fmt.Errorf("encode the actions file: %w", err)
	}
	return writeAtomic(filepath.Join(dir, PolicyFile), append(data, '\n'))
}

// ParsePermissions reads a list such as "block_ip,kill_session" (or "all").
func ParsePermissions(list string) ([]string, error) {
	var out []string
	for _, part := range strings.Split(list, ",") {
		name := strings.ToLower(strings.TrimSpace(part))
		switch {
		case name == "":
		case name == "all":
			out = append(out, Permissions...)
		case slices.Contains(Permissions, name):
			out = append(out, name)
		default:
			return nil, fmt.Errorf("unknown action %q: use %s or all", name, strings.Join(Permissions, ", "))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("name at least one action: " + strings.Join(Permissions, ", "))
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// writeAtomic replaces a file so that a crash leaves either the old or the new content.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create %s: %w", filepath.Base(path), err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := os.Chmod(name, 0o600); err != nil && !isWindows() {
		return fmt.Errorf("protect %s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("replace %s: %w", filepath.Base(path), err)
	}
	return nil
}
