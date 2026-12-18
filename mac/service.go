//go:build darwin

package mac

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
)

// InstallService writes the launchd daemon and (re)loads it, which starts the agent.
func (p *Platform) InstallService(binary string) error {
	// The job files may be locked: the lock is lifted for the installation.
	if err := p.Unlock(); err != nil {
		return err
	}
	if err := os.MkdirAll(p.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if err := os.Chmod(p.stateDir, 0o700); err != nil {
		return fmt.Errorf("restrict state directory: %w", err)
	}
	if err := os.MkdirAll(LogDir, 0o755); err != nil {
		return fmt.Errorf("create log directory: %w", err)
	}
	split := p.Split()
	plist := LaunchdPlist(binary, p.stateDir)
	if split {
		if err := p.installRelay(binary); err != nil {
			return fmt.Errorf("install the relay: %w", err)
		}
		id, err := p.relayID()
		if err != nil {
			return err
		}
		plist = SplitCorePlist(binary, p.stateDir, p.profilePath(), id, id)
	}
	if err := os.WriteFile(PlistPath, []byte(plist), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", PlistPath, err)
	}
	// Reinstall: unload the old definition first (fails harmlessly when it is not loaded).
	_ = exec.Command("/bin/launchctl", "bootout", "system/"+Label).Run()
	_ = exec.Command("/bin/launchctl", "bootout", "system/"+RelayLabel).Run()
	_ = exec.Command("/bin/launchctl", "bootout", "system/"+LogTapLabel).Run()
	for _, args := range [][]string{
		{"bootstrap", "system", PlistPath},
		{"enable", "system/" + Label},
		{"kickstart", "-k", "system/" + Label},
	} {
		if out, err := exec.Command("/bin/launchctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("launchctl %v: %w: %s", args, err, out)
		}
	}
	if split {
		if err := p.startLogTap(); err != nil {
			return fmt.Errorf("start the log helper: %w", err)
		}
		if err := p.StartRelay(); err != nil {
			return fmt.Errorf("start the relay: %w", err)
		}
	}
	// The guard starts the agent again if somebody stops it; without it the agent would be easy to switch off.
	if err := (keeper{p: p}).InstallGuard(binary); err != nil {
		return fmt.Errorf("install the guard: %w", err)
	}
	if err := p.Lock(); err != nil {
		logging.LogError(fmt.Errorf("the service could not be locked: %w", err))
	}
	return nil
}

// UninstallService stops and removes the daemon (state is kept).
func (p *Platform) UninstallService() error {
	if err := p.Unlock(); err != nil {
		return err
	}
	// The guard goes first, or it would start the agent again.
	if err := (keeper{p: p}).RemoveGuard(); err != nil {
		return err
	}
	// The relay first: it has nothing to do without the core.
	if err := p.uninstallRelay(); err != nil {
		return err
	}
	_ = exec.Command("/bin/launchctl", "bootout", "system/"+Label).Run()
	if err := os.Remove(PlistPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", PlistPath, err)
	}
	return nil
}
