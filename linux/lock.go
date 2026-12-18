//go:build linux

package linux

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/MunninWard/MunninWard-agent/platform"
)

// fsImmutableFlag is FS_IMMUTABLE_FL of <linux/fs.h>: the attribute `chattr +i` sets.
const fsImmutableFlag = 0x00000010

// RefuseStopLine makes systemd refuse `systemctl stop` (and `disable --now`) of the agent's unit.
// The agent is only stopped on purpose by removing it with the platform's approval, which lifts this.
const RefuseStopLine = "RefuseManualStop=yes"

// lockedFiles are the files the lock covers: the agent's unit and the guard's.
func lockedFiles() []string {
	files := []string{UnitPath, GuardServicePath, GuardTimerPath}
	if _, err := os.Stat(RelayUnitPath); err == nil {
		files = append(files, RelayUnitPath)
	}
	return files
}

// lockedUnits are the units that refuse to be stopped: the agent's, and the relay's where it runs split.
func lockedUnits() []string {
	units := []string{UnitPath}
	if _, err := os.Stat(RelayUnitPath); err == nil {
		units = append(units, RelayUnitPath)
	}
	return units
}

// withRefuseStop adds RefuseManualStop to the [Unit] section of a unit (once).
func withRefuseStop(unit string) string {
	if strings.Contains(unit, RefuseStopLine+"\n") {
		return unit
	}
	if i := strings.Index(unit, "[Unit]\n"); i >= 0 {
		at := i + len("[Unit]\n")
		return unit[:at] + RefuseStopLine + "\n" + unit[at:]
	}
	return RefuseStopLine + "\n" + unit
}

// withoutRefuseStop takes the line out again.
func withoutRefuseStop(unit string) string {
	return strings.ReplaceAll(unit, RefuseStopLine+"\n", "")
}

// withoutLockLine is what the integrity check hashes: whether the unit is locked is not a change of
// the service definition (the agent follows the lock by itself and puts it back).
func withoutLockLine(unit []byte) []byte { return []byte(withoutRefuseStop(string(unit))) }

// setImmutable sets or clears the immutable attribute of a file (what `chattr +i` does).
func setImmutable(path string, on bool) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	flags, err := unix.IoctlGetInt(int(file.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil {
		return err
	}
	if on {
		flags |= fsImmutableFlag
	} else {
		flags &^= fsImmutableFlag
	}
	return unix.IoctlSetPointerInt(int(file.Fd()), unix.FS_IOC_SETFLAGS, flags)
}

func isImmutable(path string) (bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	flags, err := unix.IoctlGetInt(int(file.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil {
		return false, err
	}
	return flags&fsImmutableFlag != 0, nil
}

// unsupported says the file system has no immutable attribute (containers, tmpfs, some network shares).
func unsupported(err error) bool {
	return errors.Is(err, syscall.ENOTTY) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL)
}

// clearImmutable lifts the attribute from every file that has it; a file that is not there is fine.
func clearImmutable() error {
	var failed []error
	for _, path := range lockedFiles() {
		if err := setImmutable(path, false); err != nil && !errors.Is(err, os.ErrNotExist) && !unsupported(err) {
			failed = append(failed, fmt.Errorf("%s: %w", path, err))
		}
	}
	return errors.Join(failed...)
}

// Unlock lifts the lock: the files may be changed or removed and the service may be stopped.
func (p *Platform) Unlock() error {
	if err := clearImmutable(); err != nil {
		return fmt.Errorf("unlock the service files: %w", err)
	}
	changed := false
	for _, path := range lockedUnits() {
		content, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		if unlocked := withoutRefuseStop(string(content)); unlocked != string(content) {
			if err := os.WriteFile(path, []byte(unlocked), 0o644); err != nil {
				return fmt.Errorf("write %s: %w", path, err)
			}
			changed = true
		}
	}
	if changed {
		if out, err := exec.Command(sysTool("systemctl"), "daemon-reload").CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Lock makes the agent hard to switch off: systemd refuses to stop it, and its unit files and the
// guard's cannot be changed or removed until the attribute is cleared. Root can still undo this,
// but not without being noticed: the agent reports and restores the lock, and the guard restarts it.
func (p *Platform) Lock() error {
	if err := clearImmutable(); err != nil {
		return fmt.Errorf("prepare the lock: %w", err)
	}
	changed := false
	for _, path := range lockedUnits() {
		content, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		if locked := withRefuseStop(string(content)); locked != string(content) {
			if err := os.WriteFile(path, []byte(locked), 0o644); err != nil {
				return fmt.Errorf("write %s: %w", path, err)
			}
			changed = true
		}
	}
	if changed {
		if out, err := exec.Command(sysTool("systemctl"), "daemon-reload").CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	for _, path := range lockedFiles() {
		if err := setImmutable(path, true); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if unsupported(err) {
				return fmt.Errorf("%w: this file system has no immutable attribute (%s)", platform.ErrNotSupported, path)
			}
			return fmt.Errorf("lock %s: %w", path, err)
		}
	}
	return nil
}

// Locked says whether the lock is in place.
func (p *Platform) Locked() (bool, error) {
	for _, path := range lockedUnits() {
		content, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, fmt.Errorf("read %s: %w", path, err)
		}
		if !strings.Contains(string(content), RefuseStopLine+"\n") {
			return false, nil
		}
	}
	for _, path := range lockedFiles() {
		immutable, err := isImmutable(path)
		if err != nil {
			if unsupported(err) {
				return false, nil
			}
			return false, fmt.Errorf("read the attributes of %s: %w", path, err)
		}
		if !immutable {
			return false, nil
		}
	}
	return true, nil
}
