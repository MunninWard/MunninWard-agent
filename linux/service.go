//go:build linux

package linux

import (
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
)

// InstallService writes the systemd unit, enables it at boot and (re)starts it.
func (p *Platform) InstallService(binary string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemd was not found: run 'muninnward-agent run' under your init system instead")
	}
	// A service that is locked cannot be written to or restarted: the lock is lifted for the installation.
	if err := p.Unlock(); err != nil {
		return err
	}
	if err := os.MkdirAll(p.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	split := p.Split()
	unit := SystemdUnit(binary, p.stateDir)
	if split {
		unit = SystemdSplitUnit(binary, p.stateDir)
		// The account first: the core's unit does not name it as a user, but its socket belongs to its group.
		if _, err := ensureRelayAccount(); err != nil {
			return err
		}
	}
	if err := os.WriteFile(UnitPath, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", UnitPath, err)
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "muninnward-agent.service"}, {"restart", "muninnward-agent.service"}} {
		if out, err := exec.Command(sysTool("systemctl"), args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %v: %w: %s", args, err, out)
		}
	}
	if split {
		if err := p.installRelay(binary); err != nil {
			return fmt.Errorf("install the relay: %w", err)
		}
	}
	// The guard starts the agent again if somebody stops it; without it the agent would be easy to switch off.
	if err := (keeper{p: p}).InstallGuard(binary); err != nil {
		return fmt.Errorf("install the guard: %w", err)
	}
	// Where the file system cannot lock the files the agent runs without the lock and says so.
	if err := p.Lock(); err != nil {
		logging.LogError(fmt.Errorf("the service could not be locked: %w", err))
	}
	return nil
}

// UninstallService stops, disables and removes the unit (state is kept unless removed separately).
func (p *Platform) UninstallService() error {
	if err := p.Unlock(); err != nil {
		return err
	}
	// The guard goes first, or it would start the agent again.
	if err := (keeper{p: p}).RemoveGuard(); err != nil {
		return err
	}
	// The relay goes first: it is bound to the core and has nothing to do without it.
	if err := p.uninstallRelay(); err != nil {
		return err
	}
	_ = exec.Command(sysTool("systemctl"), "disable", "--now", "muninnward-agent.service").Run()
	// The unit that locks the firewall of an isolated machine at boot belongs to the agent.
	if err := p.RemoveEarlyLock(); err != nil {
		return err
	}
	if err := os.Remove(UnitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", UnitPath, err)
	}
	_ = exec.Command(sysTool("systemctl"), "daemon-reload").Run()
	return nil
}
