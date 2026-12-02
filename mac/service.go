//go:build darwin

package mac

import (
	"fmt"
	"os"
	"os/exec"
)

// InstallService writes the launchd daemon and (re)loads it, which starts the agent.
func (p *Platform) InstallService(binary string) error {
	if err := os.MkdirAll(p.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if err := os.Chmod(p.stateDir, 0o700); err != nil {
		return fmt.Errorf("restrict state directory: %w", err)
	}
	if err := os.MkdirAll(LogDir, 0o755); err != nil {
		return fmt.Errorf("create log directory: %w", err)
	}
	if err := os.WriteFile(PlistPath, []byte(LaunchdPlist(binary, p.stateDir)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", PlistPath, err)
	}
	// Reinstall: unload the old definition first (fails harmlessly when it is not loaded).
	_ = exec.Command("launchctl", "bootout", "system/"+Label).Run()
	for _, args := range [][]string{
		{"bootstrap", "system", PlistPath},
		{"enable", "system/" + Label},
		{"kickstart", "-k", "system/" + Label},
	} {
		if out, err := exec.Command("launchctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("launchctl %v: %w: %s", args, err, out)
		}
	}
	return nil
}

// UninstallService stops and removes the daemon (state is kept).
func (p *Platform) UninstallService() error {
	_ = exec.Command("launchctl", "bootout", "system/"+Label).Run()
	if err := os.Remove(PlistPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", PlistPath, err)
	}
	return nil
}
