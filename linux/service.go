//go:build linux

package linux

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// InstallService writes the systemd unit, enables it at boot and (re)starts it.
func (p *Platform) InstallService(binary string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemd was not found: run 'muninnward-agent run' under your init system instead")
	}
	if err := os.MkdirAll(p.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if err := os.WriteFile(UnitPath, []byte(SystemdUnit(binary, p.stateDir)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", UnitPath, err)
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "muninnward-agent.service"}, {"restart", "muninnward-agent.service"}} {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %v: %w: %s", args, err, out)
		}
	}
	// The guard starts the agent again if somebody stops it; without it the agent would be easy to switch off.
	if err := (keeper{p: p}).InstallGuard(binary); err != nil {
		return fmt.Errorf("install the guard: %w", err)
	}
	return nil
}

// UninstallService stops, disables and removes the unit (state is kept unless removed separately).
func (p *Platform) UninstallService() error {
	// The guard goes first, or it would start the agent again.
	if err := (keeper{p: p}).RemoveGuard(); err != nil {
		return err
	}
	_ = exec.Command("systemctl", "disable", "--now", "muninnward-agent.service").Run()
	// The unit that locks the firewall of an isolated machine at boot belongs to the agent.
	if err := p.RemoveEarlyLock(); err != nil {
		return err
	}
	if err := os.Remove(UnitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", UnitPath, err)
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return nil
}
