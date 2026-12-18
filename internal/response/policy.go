package response

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Permissions the platform can give a machine. Each covers the order that undoes it.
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

// Policy is which orders the machine accepts. It comes from the platform, in the signed
// configuration, and cannot be set on the machine: there is no file or command for it.
type Policy struct {
	Allowed []string
	// CheckinMinutes: an isolated machine brings its network up for a moment this often, behind its
	// firewall lock, to ask the platform whether the isolation is lifted. 0: it never does.
	CheckinMinutes int
}

// NewPolicy builds the policy of a signed configuration: names that are not permissions are left
// out, and the check-in is kept between zero and MaxCheckin.
func NewPolicy(allowed []string, checkinMinutes int) Policy {
	var policy Policy
	for _, name := range Permissions {
		if slices.Contains(allowed, name) {
			policy.Allowed = append(policy.Allowed, name)
		}
	}
	policy.CheckinMinutes = max(0, min(checkinMinutes, int(MaxCheckin/time.Minute)))
	return policy
}

// AllowAll is what a machine accepts when the platform has set nothing: every order.
func AllowAll() Policy { return NewPolicy(Permissions, 0) }

// Allows reports whether the permission is given.
func (p Policy) Allows(permission string) bool { return slices.Contains(p.Allowed, permission) }

// Checkin is how often an isolated machine asks the platform whether the isolation is lifted;
// 0 means never.
func (p Policy) Checkin() time.Duration {
	if p.CheckinMinutes <= 0 {
		return 0
	}
	return min(time.Duration(p.CheckinMinutes)*time.Minute, MaxCheckin)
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
