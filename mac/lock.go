//go:build darwin

package mac

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// lockedFiles are the files the lock covers: the agent's launchd job and the guard's.
func lockedFiles() []string {
	files := []string{PlistPath, GuardPlistPath}
	// The relay's daemon and the core's sandbox of a split agent are as much the agent's as the core's job is.
	for _, extra := range []string{RelayPlistPath, LogTapPlistPath, filepath.Join(stateDirOf(), CoreProfileName)} {
		if _, err := os.Stat(extra); err == nil {
			files = append(files, extra)
		}
	}
	return files
}

// stateDirOf is the state directory (the lock has no platform in its hand).
func stateDirOf() string {
	if dir := os.Getenv("MUNINNWARD_STATE_DIR"); dir != "" {
		return dir
	}
	return DefaultStateDir
}

// setImmutable sets or clears the user immutable flag of a file (what `chflags uchg` does). The
// flag keeps the file from being changed or removed until it is cleared; root can clear it.
func setImmutable(path string, on bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("the file's flags cannot be read")
	}
	flags := int(stat.Flags)
	if on {
		flags |= unix.UF_IMMUTABLE
	} else {
		flags &^= unix.UF_IMMUTABLE
	}
	return unix.Chflags(path, flags)
}

func isImmutable(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, errors.New("the file's flags cannot be read")
	}
	return int(stat.Flags)&unix.UF_IMMUTABLE != 0, nil
}

// Lock makes the launchd job files hard to change or remove. Root can undo it, but not unnoticed:
// the agent reports and restores a lock that was lifted, and the guard starts the job again.
func (p *Platform) Lock() error {
	for _, path := range lockedFiles() {
		if err := setImmutable(path, true); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("lock %s: %w", path, err)
		}
	}
	return nil
}

// Unlock lifts the lock.
func (p *Platform) Unlock() error {
	for _, path := range lockedFiles() {
		if err := setImmutable(path, false); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("unlock %s: %w", path, err)
		}
	}
	return nil
}

// Locked says whether the lock is in place.
func (p *Platform) Locked() (bool, error) {
	for _, path := range lockedFiles() {
		immutable, err := isImmutable(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, fmt.Errorf("read the flags of %s: %w", path, err)
		}
		if !immutable {
			return false, nil
		}
	}
	return true, nil
}
