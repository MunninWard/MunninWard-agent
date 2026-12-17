//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

const (
	detachedProcess       = 0x00000008
	createNewProcessGroup = 0x00000200
)

// startSelfRemoval starts `self-remove` as a process that does not belong to the service it is
// going to stop.
func startSelfRemoval() error {
	binary, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find the agent binary: %w", err)
	}
	command := exec.Command(binary, "self-remove")
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess | createNewProcessGroup}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start the removal: %w", err)
	}
	return command.Process.Release()
}
