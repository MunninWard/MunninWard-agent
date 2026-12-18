//go:build darwin

package mac

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
)

// UseSplit makes the next installation the split agent.
func (p *Platform) UseSplit(on bool) { p.wantSplit = on }

// Split says whether this machine runs the split agent: it was asked for, or it was installed so.
func (p *Platform) Split() bool {
	if p.wantSplit {
		return true
	}
	_, err := os.Stat(filepath.Join(p.stateDir, splitMarker))
	return err == nil
}

func (p *Platform) profilePath() string { return filepath.Join(p.stateDir, CoreProfileName) }

// RelayState reports on the relay's daemon. Present is false on a machine that does not run split.
func (p *Platform) RelayState() (guard.ServiceState, error) {
	if !p.Split() {
		return guard.ServiceState{}, nil
	}
	state := guard.ServiceState{}
	if _, err := os.Stat(RelayPlistPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, nil
		}
		return state, fmt.Errorf("look for %s: %w", RelayPlistPath, err)
	}
	state.Present = true
	if out, err := launchctl("print", "system/"+RelayLabel); err == nil {
		state.Running = parseJobRunning(out)
	}
	disabled, err := launchctl("print-disabled", "system")
	if err != nil {
		return state, fmt.Errorf("launchctl print-disabled: %w: %s", err, strings.TrimSpace(disabled))
	}
	state.Enabled = !parseJobDisabled(disabled, RelayLabel)
	return state, nil
}

// startLogTap starts the log helper's daemon.
func (p *Platform) startLogTap() error {
	if _, err := launchctl("print", "system/"+LogTapLabel); err != nil {
		if out, err := launchctl("bootstrap", "system", LogTapPlistPath); err != nil {
			return fmt.Errorf("launchctl bootstrap: %w: %s", err, strings.TrimSpace(out))
		}
	}
	if out, err := launchctl("kickstart", "system/"+LogTapLabel); err != nil {
		return fmt.Errorf("launchctl kickstart: %w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// StartRelay starts the relay's daemon (the guard and the agent call it).
func (p *Platform) StartRelay() error {
	if out, err := launchctl("enable", "system/"+RelayLabel); err != nil {
		return fmt.Errorf("launchctl enable: %w: %s", err, strings.TrimSpace(out))
	}
	if _, err := launchctl("print", "system/"+RelayLabel); err != nil {
		if out, err := launchctl("bootstrap", "system", RelayPlistPath); err != nil {
			return fmt.Errorf("launchctl bootstrap: %w: %s", err, strings.TrimSpace(out))
		}
	}
	if out, err := launchctl("kickstart", "system/"+RelayLabel); err != nil {
		return fmt.Errorf("launchctl kickstart: %w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func dscl(args ...string) (string, error) {
	out, err := exec.Command("/usr/bin/dscl", append([]string{"."}, args...)...).CombinedOutput()
	return string(out), err
}

// dsclValue reads one attribute of a record ("" when it is not there).
func dsclValue(record, attribute string) string {
	out, err := dscl("-read", record, attribute)
	if err != nil {
		return ""
	}
	// "UniqueID: 399" or, for a value that was put on its own line, "UserShell:\n /usr/bin/false".
	value := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), attribute+":"))
	return value
}

// ensureRelayAccount makes the relay's account (a hidden service account without a shell, a password or a home) or checks
// that the one that is there is fit to be it. It returns the number of the account and of its group (the same).
func ensureRelayAccount() (int, error) {
	record := "/Users/" + RelayUser
	if existing := dsclValue(record, "UniqueID"); existing != "" {
		uid, err := strconv.Atoi(existing)
		if err != nil {
			return 0, fmt.Errorf("the account %s has no usable number: %w", RelayUser, err)
		}
		gid, _ := strconv.Atoi(dsclValue(record, "PrimaryGroupID"))
		shell := dsclValue(record, "UserShell")
		switch {
		case uid <= 0 || uid >= 500:
			return 0, fmt.Errorf("the account %s exists but is not a service account (number %d)", RelayUser, uid)
		case shell != "/usr/bin/false" && shell != "/usr/bin/nologin":
			return 0, fmt.Errorf("the account %s exists but can sign in (shell %s)", RelayUser, shell)
		case gid != uid:
			return 0, fmt.Errorf("the account %s exists but has another group than its own", RelayUser)
		}
		// The group the daemon runs as has to be there too (a removal that could not take the account leaves it without one).
		if dsclValue("/Groups/"+RelayUser, "PrimaryGroupID") != strconv.Itoa(uid) {
			if err := createRelayGroup(uid); err != nil {
				return 0, err
			}
		}
		return uid, nil
	}
	users, err := dscl("-list", "/Users", "UniqueID")
	if err != nil {
		return 0, fmt.Errorf("list the accounts: %w: %s", err, strings.TrimSpace(users))
	}
	groups, err := dscl("-list", "/Groups", "PrimaryGroupID")
	if err != nil {
		return 0, fmt.Errorf("list the groups: %w: %s", err, strings.TrimSpace(groups))
	}
	usedUsers, _, _ := parseDsclIDs(users, RelayUser)
	usedGroups, _, _ := parseDsclIDs(groups, RelayUser)
	id, ok := freeAccountID(usedUsers, usedGroups)
	if !ok {
		return 0, errors.New("there is no free number for the relay's account")
	}
	number := strconv.Itoa(id)
	if err := createRelayGroup(id); err != nil {
		return 0, err
	}
	steps := [][]string{
		{"-create", record},
		{"-create", record, "UniqueID", number},
		{"-create", record, "PrimaryGroupID", number},
		{"-create", record, "UserShell", "/usr/bin/false"},
		{"-create", record, "RealName", RelayComment},
		{"-create", record, "NFSHomeDirectory", "/var/empty"},
		{"-create", record, "Password", "*"},
		{"-create", record, "IsHidden", "1"},
	}
	for _, step := range steps {
		if out, err := dscl(step...); err != nil {
			return 0, fmt.Errorf("create the account %s (dscl %v): %w: %s", RelayUser, step, err, strings.TrimSpace(out))
		}
	}
	return id, nil
}

// createRelayGroup makes the relay's group (it has the same number as the account).
func createRelayGroup(id int) error {
	number := strconv.Itoa(id)
	for _, step := range [][]string{
		{"-create", "/Groups/" + RelayUser},
		{"-create", "/Groups/" + RelayUser, "PrimaryGroupID", number},
		{"-create", "/Groups/" + RelayUser, "RealName", RelayComment},
		{"-create", "/Groups/" + RelayUser, "Password", "*"},
	} {
		if out, err := dscl(step...); err != nil {
			return fmt.Errorf("create the group %s (dscl %v): %w: %s", RelayUser, step, err, strings.TrimSpace(out))
		}
	}
	return nil
}

// installRelay writes the core's sandbox, makes the relay's account and daemon and starts it. The core's own daemon is
// written by the caller with the sandbox this puts in place.
func (p *Platform) installRelay(binary string) error {
	if _, err := os.Stat(SandboxExec); err != nil {
		return fmt.Errorf("the core cannot be kept off the network on this machine: %s is missing", SandboxExec)
	}
	uid, err := ensureRelayAccount()
	if err != nil {
		return err
	}
	// launchd opens the log as the relay's account, which cannot make a file in the (root's) log directory: it is made here.
	if err := os.MkdirAll(LogDir, 0o755); err != nil {
		return fmt.Errorf("create the log directory: %w", err)
	}
	logPath := filepath.Join(LogDir, "relay.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		return fmt.Errorf("create the relay's log: %w", err)
	}
	if err := os.Chown(logPath, uid, uid); err != nil {
		return fmt.Errorf("give the relay's log to the relay: %w", err)
	}
	if err := os.WriteFile(p.profilePath(), []byte(CoreSandboxProfile()), 0o644); err != nil {
		return fmt.Errorf("write the core's sandbox: %w", err)
	}
	if err := os.WriteFile(RelayPlistPath, []byte(RelayPlist(binary)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", RelayPlistPath, err)
	}
	if err := os.WriteFile(LogTapPlistPath, []byte(LogTapPlist(binary)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", LogTapPlistPath, err)
	}
	if err := os.WriteFile(filepath.Join(p.stateDir, splitMarker), []byte(strconv.Itoa(uid)+"\n"), 0o600); err != nil {
		return fmt.Errorf("write the split marker: %w", err)
	}
	return nil
}

// relayIDs returns the relay's account number (also its group's).
func (p *Platform) relayID() (int, error) {
	raw, err := os.ReadFile(filepath.Join(p.stateDir, splitMarker))
	if err == nil {
		if id, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && id > 0 {
			return id, nil
		}
	}
	return ensureRelayAccount()
}

// uninstallRelay removes the relay's daemon, its sandbox and its account (only when it is ours).
func (p *Platform) uninstallRelay() error {
	_, _ = launchctl("bootout", "system/"+RelayLabel)
	_, _ = launchctl("bootout", "system/"+LogTapLabel)
	if err := os.Remove(RelayPlistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", RelayPlistPath, err)
	}
	if err := os.Remove(LogTapPlistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", LogTapPlistPath, err)
	}
	_ = os.RemoveAll(filepath.Dir(LogTapSocket))
	_ = os.Remove(p.profilePath())
	_ = os.Remove(filepath.Join(p.stateDir, splitMarker))
	// macOS can refuse to remove an account from a session without a person at the machine (a permission error even for root).
	// The account is then left, harmless (no shell, no password, hidden), and the next installation uses it again; its group stays
	// with it.
	if dsclValue("/Users/"+RelayUser, "RealName") == RelayComment {
		if _, err := dscl("-delete", "/Users/"+RelayUser); err == nil && dsclValue("/Groups/"+RelayUser, "RealName") == RelayComment {
			_, _ = dscl("-delete", "/Groups/"+RelayUser)
		}
	}
	_ = os.RemoveAll(filepath.Dir(CoreSocket))
	return nil
}
