//go:build linux

package linux

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
)

// The guard is a systemd timer that runs `muninnward-agent guard` every few seconds (see package guard).
const (
	GuardServiceName = "muninnward-guard.service"
	GuardTimerName   = "muninnward-guard.timer"
	// GuardServicePath and GuardTimerPath are where the guard's units are installed.
	GuardServicePath = "/etc/systemd/system/" + GuardServiceName
	GuardTimerPath   = "/etc/systemd/system/" + GuardTimerName
)

// GuardServiceUnit renders the unit the timer starts: one pass of the guard, then it ends.
func GuardServiceUnit(binary, stateDir string) string {
	lines := []string{
		"[Unit]",
		"Description=MuninnWard agent guard",
		"Documentation=https://github.com/MunninWard/MunninWard-agent",
		"",
		"[Service]",
		"Type=oneshot",
		fmt.Sprintf("ExecStart=%s guard", quoteSystemd(binary)),
		fmt.Sprintf("Environment=MUNINNWARD_STATE_DIR=%s", quoteSystemd(stateDir)),
		"NoNewPrivileges=yes",
		"PrivateTmp=yes",
		"UMask=0077",
		"",
	}
	return strings.Join(lines, "\n")
}

// GuardTimerUnit renders the timer: shortly after boot, then every 15 seconds.
func GuardTimerUnit() string {
	lines := []string{
		"[Unit]",
		"Description=MuninnWard agent guard (keeps the monitoring agent running)",
		"",
		"[Timer]",
		"OnBootSec=30s",
		"OnUnitActiveSec=15s",
		"AccuracySec=1s",
		"Unit=" + GuardServiceName,
		"",
		"[Install]",
		"WantedBy=timers.target",
		"",
	}
	return strings.Join(lines, "\n")
}

// Keeper is the guard's view of this machine.
func (p *Platform) Keeper() guard.Keeper { return keeper{p: p} }

type keeper struct{ p *Platform }

// RelayState and StartRelay make the keeper a guard.RelayKeeper: the guard keeps the relay of a split agent running too.
func (k keeper) RelayState() (guard.ServiceState, error) { return k.p.RelayState() }
func (k keeper) StartRelay() error                       { return k.p.StartRelay() }

// parseServiceState reads `systemctl show --property=LoadState,ActiveState,UnitFileState`.
func parseServiceState(output string) guard.ServiceState {
	values := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			values[key] = value
		}
	}
	load, active, file := values["LoadState"], values["ActiveState"], values["UnitFileState"]
	state := guard.ServiceState{Present: load != "" && load != "not-found"}
	switch active {
	case "active", "activating", "reloading":
		state.Running = true
	}
	state.Enabled = state.Present && load != "masked" && file != "disabled" && file != "masked" && file != "masked-runtime"
	return state
}

func systemctlShow(unit string) (string, error) {
	out, err := exec.Command(sysTool("systemctl"), "show", unit, "--property=LoadState,ActiveState,UnitFileState").Output()
	if err != nil {
		return "", fmt.Errorf("systemctl show %s: %w", unit, err)
	}
	return string(out), nil
}

func (k keeper) State() (guard.ServiceState, error) {
	out, err := systemctlShow(agentUnitName)
	if err != nil {
		return guard.ServiceState{}, err
	}
	return parseServiceState(out), nil
}

func (k keeper) Start() error {
	// Unmasking and resetting a failed state may have nothing to do; starting must work.
	_ = exec.Command(sysTool("systemctl"), "unmask", agentUnitName).Run()
	_ = exec.Command(sysTool("systemctl"), "reset-failed", agentUnitName).Run()
	for _, args := range [][]string{{"enable", agentUnitName}, {"start", agentUnitName}} {
		if out, err := exec.Command(sysTool("systemctl"), args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %v: %w: %s", args, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (k keeper) Repair(binary string) error { return k.p.InstallService(binary) }

func (k keeper) GuardState() (guard.JobState, error) {
	var state guard.JobState
	_, serviceErr := os.Stat(GuardServicePath)
	_, timerErr := os.Stat(GuardTimerPath)
	state.Installed = serviceErr == nil && timerErr == nil
	if !state.Installed {
		return state, nil
	}
	// `is-active` answers with its exit status; "inactive" is an answer, not a failure.
	out, _ := exec.Command(sysTool("systemctl"), "is-active", GuardTimerName).Output()
	enabled, _ := exec.Command(sysTool("systemctl"), "is-enabled", GuardTimerName).Output()
	state.Active = strings.TrimSpace(string(out)) == "active" && strings.TrimSpace(string(enabled)) == "enabled"
	return state, nil
}

func (k keeper) InstallGuard(binary string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemd was not found")
	}
	// The guard's files may be locked: they are put right here, and locked again by the caller.
	for _, path := range []string{GuardServicePath, GuardTimerPath} {
		_ = setImmutable(path, false)
	}
	if err := os.WriteFile(GuardServicePath, []byte(GuardServiceUnit(binary, k.p.stateDir)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", GuardServicePath, err)
	}
	if err := os.WriteFile(GuardTimerPath, []byte(GuardTimerUnit()), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", GuardTimerPath, err)
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", GuardTimerName}} {
		if out, err := exec.Command(sysTool("systemctl"), args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %v: %w: %s", args, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (k keeper) RemoveGuard() error {
	_ = exec.Command(sysTool("systemctl"), "disable", "--now", GuardTimerName).Run()
	for _, path := range []string{GuardTimerPath, GuardServicePath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	_ = exec.Command(sysTool("systemctl"), "daemon-reload").Run()
	return nil
}
