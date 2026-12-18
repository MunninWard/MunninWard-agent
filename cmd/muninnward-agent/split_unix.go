//go:build !windows

package main

import "runtime"

// defaultSocketPath is where the core listens. The directory belongs to root and is closed to everybody else.
var defaultSocketPath = func() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/muninnward/core.sock"
	}
	return "/run/muninnward/core.sock"
}()
