//go:build !windows

package response

import (
	"fmt"
	"os"
	"syscall"
)

func isWindows() bool { return false }

// checkPolicyFile accepts the file only if nobody but its owner (the service account, or root)
// can change it.
func checkPolicyFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("check the actions file: %w", err)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return ErrInsecurePolicy
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		if owner := int(stat.Uid); owner != 0 && owner != os.Geteuid() {
			return ErrInsecurePolicy
		}
	}
	return nil
}
