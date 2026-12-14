//go:build !windows

package inventory

import (
	"errors"
	"syscall"
)

// openNonBlocking keeps a pipe put where a file is expected from stopping the agent.
const openNonBlocking = syscall.O_NONBLOCK

// isNotDirectory: the home is a file such as /dev/null, so there is nothing below it.
func isNotDirectory(err error) bool { return errors.Is(err, syscall.ENOTDIR) }
