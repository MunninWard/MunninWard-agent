//go:build !windows

package main

// terminalDevice is the controlling terminal, which still works when the installer's own script is on standard input.
const terminalDevice = "/dev/tty"
