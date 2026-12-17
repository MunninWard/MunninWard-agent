//go:build linux || darwin

package main

import "os"

// isElevated says whether this process runs as root.
func isElevated() bool { return os.Geteuid() == 0 }

const elevationHint = "run it as root (with sudo)"
