//go:build !windows

package integrity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// secretFiles in the state directory that only the service account may read.
// The actions file is on the list because who may change it decides what the platform may order.
var secretFiles = []string{"agent.key", "agent.key.next", "identity.json", "actions.json", "actions-state.json"}

// commonProblems checks who may read the key and the identity, who may change the state directory
// and who may replace the program file. It needs no platform knowledge beyond Unix file modes.
func commonProblems(binary, stateDir string) ([]Problem, error) {
	return unixProblems(binary, stateDir, os.Geteuid())
}

func unixProblems(binary, stateDir string, euid int) ([]Problem, error) {
	var problems []Problem
	var errs []error

	if stateDir != "" {
		problems = append(problems, directoryProblems("state", stateDir, 0o077, euid, &errs)...)
		for _, name := range secretFiles {
			problems = append(problems, fileProblems("file:"+name, filepath.Join(stateDir, name), name, 0o077, euid, &errs)...)
		}
	}
	if binary != "" {
		// The program file runs with the service's rights: whoever may replace it, or the directory
		// it is in, may run code as the service.
		problems = append(problems, fileProblems("binary", binary, "The program file", 0o022, euid, &errs)...)
		problems = append(problems, directoryProblems("binary-dir", filepath.Dir(binary), 0o022, euid, &errs)...)
	}
	return problems, errors.Join(errs...)
}

// UnixFileProblems is for the platform probes: one file that must be owned by root or the service
// account and must not have any of the forbidden permission bits (0o022 = others may change it,
// 0o077 = others may even read it).
func UnixFileProblems(key, path, name string, forbidden os.FileMode) ([]Problem, error) {
	var errs []error
	problems := fileProblems(key, path, name, forbidden, os.Geteuid(), &errs)
	return problems, errors.Join(errs...)
}

// fileProblems checks one file: not a link, owned by the service account (or root), and without
// any of the forbidden permission bits.
func fileProblems(key, path, name string, forbidden os.FileMode, euid int, errs *[]error) []Problem {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		*errs = append(*errs, fmt.Errorf("look at %s: %w", name, err))
		return nil
	}
	var problems []Problem
	if info.Mode()&os.ModeSymlink != 0 {
		return []Problem{{Key: key + ":link", Message: name + " is a link"}}
	}
	if info.Mode().Perm()&forbidden != 0 {
		problems = append(problems, Problem{
			Key:     key + ":mode",
			Message: fmt.Sprintf("%s has the permissions %04o", name, info.Mode().Perm()),
		})
	}
	if owner, ok := ownerOf(info); ok && !trustedOwner(owner, euid) {
		problems = append(problems, Problem{Key: key + ":owner", Message: name + " belongs to another user"})
	}
	return problems
}

func directoryProblems(key, path string, forbidden os.FileMode, euid int, errs *[]error) []Problem {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		*errs = append(*errs, fmt.Errorf("look at the directory %s: %w", key, err))
		return nil
	}
	var problems []Problem
	if info.Mode().Perm()&forbidden != 0 {
		problems = append(problems, Problem{
			Key:     key + ":mode",
			Message: fmt.Sprintf("the %s directory has the permissions %04o", key, info.Mode().Perm()),
		})
	}
	if owner, ok := ownerOf(info); ok && !trustedOwner(owner, euid) {
		problems = append(problems, Problem{Key: key + ":owner", Message: "the " + key + " directory belongs to another user"})
	}
	return problems
}

// trustedOwner: root, or the account the agent runs as.
func trustedOwner(owner, euid int) bool { return owner == 0 || owner == euid }

func ownerOf(info os.FileInfo) (int, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(stat.Uid), true
}
