//go:build darwin

package mac

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
)

// Keeper is the guard's view of this machine.
func (p *Platform) Keeper() guard.Keeper { return keeper{p: p} }

type keeper struct{ p *Platform }

// RelayState and StartRelay make the keeper a guard.RelayKeeper: the guard keeps the relay of a split agent running too.
func (k keeper) RelayState() (guard.ServiceState, error) { return k.p.RelayState() }
func (k keeper) StartRelay() error                       { return k.p.StartRelay() }

func launchctl(args ...string) (string, error) {
	out, err := exec.Command("/bin/launchctl", args...).CombinedOutput()
	return string(out), err
}

func (k keeper) State() (guard.ServiceState, error) {
	state := guard.ServiceState{}
	if _, err := os.Stat(PlistPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, nil
		}
		return state, fmt.Errorf("look for %s: %w", PlistPath, err)
	}
	state.Present = true
	// A job that is not loaded makes `print` fail: it is stopped, which is an answer.
	if out, err := launchctl("print", "system/"+Label); err == nil {
		state.Running = parseJobRunning(out)
	}
	disabled, err := launchctl("print-disabled", "system")
	if err != nil {
		return state, fmt.Errorf("launchctl print-disabled: %w: %s", err, strings.TrimSpace(disabled))
	}
	state.Enabled = !parseJobDisabled(disabled, Label)
	return state, nil
}

func (k keeper) Start() error {
	if out, err := launchctl("enable", "system/"+Label); err != nil {
		return fmt.Errorf("launchctl enable: %w: %s", err, strings.TrimSpace(out))
	}
	if _, err := launchctl("print", "system/"+Label); err != nil {
		if out, err := launchctl("bootstrap", "system", PlistPath); err != nil {
			return fmt.Errorf("launchctl bootstrap: %w: %s", err, strings.TrimSpace(out))
		}
	}
	if out, err := launchctl("kickstart", "system/"+Label); err != nil {
		return fmt.Errorf("launchctl kickstart: %w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func (k keeper) Repair(binary string) error { return k.p.InstallService(binary) }

func (k keeper) GuardState() (guard.JobState, error) {
	state := guard.JobState{}
	if _, err := os.Stat(GuardPlistPath); err != nil {
		return state, nil
	}
	state.Installed = true
	_, err := launchctl("print", "system/"+GuardLabel)
	state.Active = err == nil
	return state, nil
}

func (k keeper) InstallGuard(binary string) error {
	if err := os.MkdirAll(LogDir, 0o755); err != nil {
		return fmt.Errorf("create log directory: %w", err)
	}
	if err := os.WriteFile(GuardPlistPath, []byte(GuardPlist(binary, k.p.stateDir, LogDir)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", GuardPlistPath, err)
	}
	_, _ = launchctl("bootout", "system/"+GuardLabel)
	for _, args := range [][]string{{"bootstrap", "system", GuardPlistPath}, {"enable", "system/" + GuardLabel}} {
		if out, err := launchctl(args...); err != nil {
			return fmt.Errorf("launchctl %v: %w: %s", args, err, strings.TrimSpace(out))
		}
	}
	return nil
}

func (k keeper) RemoveGuard() error {
	_, _ = launchctl("bootout", "system/"+GuardLabel)
	if err := os.Remove(GuardPlistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", GuardPlistPath, err)
	}
	return nil
}
