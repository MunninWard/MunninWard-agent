//go:build linux

package linux

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
)

// splitMarkerPath is the file in the state directory that says this machine runs the split agent. The guard and the
// agent use it to put the right services back.
func (p *Platform) splitMarkerPath() string { return filepath.Join(p.stateDir, splitMarker) }

// UseSplit makes the next installation the split agent.
func (p *Platform) UseSplit(on bool) { p.wantSplit = on }

// Split says whether this machine runs the split agent: it was asked for, or it was installed so.
func (p *Platform) Split() bool {
	if p.wantSplit {
		return true
	}
	_, err := os.Stat(p.splitMarkerPath())
	return err == nil
}

// relayUIDForFirewall is the relay's account number on a split agent (-1 on a machine that does not run split, or when the
// account cannot be found: the lock then lets the connection through for everybody, as before).
func (p *Platform) relayUIDForFirewall() int {
	if !p.Split() {
		return -1
	}
	account, err := user.Lookup(RelayUser)
	if err != nil {
		return -1
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid <= 0 {
		return -1
	}
	return uid
}

// RelayState reports on the relay's service. Present is false on a machine that does not run split.
func (p *Platform) RelayState() (guard.ServiceState, error) {
	if !p.Split() {
		return guard.ServiceState{}, nil
	}
	out, err := systemctlShow(RelayServiceName)
	if err != nil {
		return guard.ServiceState{}, err
	}
	return parseServiceState(out), nil
}

// StartRelay starts the relay again (the guard calls it).
func (p *Platform) StartRelay() error {
	_ = exec.Command(sysTool("systemctl"), "unmask", RelayServiceName).Run()
	_ = exec.Command(sysTool("systemctl"), "reset-failed", RelayServiceName).Run()
	for _, args := range [][]string{{"enable", RelayServiceName}, {"start", RelayServiceName}} {
		if out, err := exec.Command(sysTool("systemctl"), args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %v: %w: %s", args, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// relayAccount is what the system says about the relay's account.
type relayAccount struct {
	UID, GID int
	Shell    string
	Comment  string
	Groups   int
}

// readPasswd finds the relay's line in /etc/passwd (shell and comment are not in os/user).
func readPasswd(passwd, name string) (shell, comment string, found bool) {
	for _, line := range strings.Split(passwd, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) >= 7 && fields[0] == name {
			return fields[6], fields[4], true
		}
	}
	return "", "", false
}

// checkRelayAccount refuses an account that is not a service account without rights, so that the relay never runs as
// somebody who can do more than it should (a "muninnward" user somebody else made, with a shell, a home or sudo).
func checkRelayAccount(account relayAccount) error {
	switch {
	case account.UID == 0 || account.GID == 0:
		return errors.New("the account is root")
	case account.UID >= 1000:
		return fmt.Errorf("the account is not a system account (uid %d)", account.UID)
	case !strings.HasSuffix(account.Shell, "/nologin") && !strings.HasSuffix(account.Shell, "/false"):
		return fmt.Errorf("the account can log in (shell %s)", account.Shell)
	case account.Groups > 1:
		return errors.New("the account is a member of other groups")
	}
	return nil
}

// loginShell is the shell of an account that cannot log in.
func loginShell() string {
	for _, path := range []string{"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/false", "/bin/false"} {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return "/bin/false"
}

// ensureRelayAccount makes the relay's account, or checks that the one that is there is fit to be it.
func ensureRelayAccount() (*user.User, error) {
	found, err := user.Lookup(RelayUser)
	var unknown user.UnknownUserError
	if err != nil {
		if !errors.As(err, &unknown) {
			return nil, fmt.Errorf("look up the account %s: %w", RelayUser, err)
		}
		args := []string{"--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent",
			"--shell", loginShell(), "--comment", relayComment, RelayUser}
		if out, err := exec.Command(sysTool("useradd"), args...).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("create the account %s: %w: %s", RelayUser, err, strings.TrimSpace(string(out)))
		}
		// A system account has no password; this makes sure of it.
		_ = exec.Command(sysTool("passwd"), "-l", RelayUser).Run()
		if found, err = user.Lookup(RelayUser); err != nil {
			return nil, fmt.Errorf("look up the new account %s: %w", RelayUser, err)
		}
	}
	account, err := describeRelayAccount(found)
	if err != nil {
		return nil, err
	}
	if err := checkRelayAccount(account); err != nil {
		return nil, fmt.Errorf("the account %s exists but is not fit to run the relay: %w", RelayUser, err)
	}
	return found, nil
}

func describeRelayAccount(found *user.User) (relayAccount, error) {
	uid, err := strconv.Atoi(found.Uid)
	if err != nil {
		return relayAccount{}, fmt.Errorf("the uid of %s: %w", RelayUser, err)
	}
	gid, err := strconv.Atoi(found.Gid)
	if err != nil {
		return relayAccount{}, fmt.Errorf("the gid of %s: %w", RelayUser, err)
	}
	raw, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return relayAccount{}, fmt.Errorf("read /etc/passwd: %w", err)
	}
	shell, comment, _ := readPasswd(string(raw), RelayUser)
	groups, err := found.GroupIds()
	if err != nil {
		return relayAccount{}, fmt.Errorf("the groups of %s: %w", RelayUser, err)
	}
	return relayAccount{UID: uid, GID: gid, Shell: shell, Comment: comment, Groups: len(groups)}, nil
}

// installRelay makes the relay's account and writes and starts its service. The core's unit has been written by the caller.
func (p *Platform) installRelay(binary string) error {
	if _, err := ensureRelayAccount(); err != nil {
		return err
	}
	if err := os.WriteFile(RelayUnitPath, []byte(SystemdRelayUnit(binary)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", RelayUnitPath, err)
	}
	if err := os.WriteFile(p.splitMarkerPath(), []byte("1\n"), 0o600); err != nil {
		return fmt.Errorf("write the split marker: %w", err)
	}
	// A ssh login as the relay's account is refused whatever else is set up (it has no password and no shell either).
	if _, err := os.Stat(filepath.Dir(sshdDropIn)); err == nil {
		if err := os.WriteFile(sshdDropIn, []byte("# MuninnWard: the relay's account never logs in.\nDenyUsers "+RelayUser+"\n"), 0o644); err != nil {
			// The account has no password and no shell, so this is a second lock: say it, but go on.
			fmt.Fprintf(os.Stderr, "warning: could not write %s: %v\n", sshdDropIn, err)
		}
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", RelayServiceName}, {"restart", RelayServiceName}} {
		if out, err := exec.Command(sysTool("systemctl"), args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %v: %w: %s", args, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// uninstallRelay stops and removes the relay's service, its account and its directory. An account that is not the
// agent's own (its comment is not ours) is left alone.
func (p *Platform) uninstallRelay() error {
	_ = exec.Command(sysTool("systemctl"), "disable", "--now", RelayServiceName).Run()
	if err := os.Remove(RelayUnitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", RelayUnitPath, err)
	}
	_ = os.Remove(p.splitMarkerPath())
	_ = os.Remove(sshdDropIn)
	_ = exec.Command(sysTool("systemctl"), "daemon-reload").Run()
	if _, err := user.Lookup(RelayUser); err == nil {
		if raw, err := os.ReadFile("/etc/passwd"); err == nil {
			if _, comment, ok := readPasswd(string(raw), RelayUser); ok && comment == relayComment {
				if out, err := exec.Command(sysTool("userdel"), RelayUser).CombinedOutput(); err != nil {
					return fmt.Errorf("remove the account %s: %w: %s", RelayUser, err, strings.TrimSpace(string(out)))
				}
			}
		}
	}
	_ = os.RemoveAll("/var/lib/" + RelayStateName)
	return nil
}
