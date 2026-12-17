//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// startSelfRemoval starts `self-remove` outside the service it is going to stop. Under systemd that
// is a transient unit of its own (the service's own processes end with it); elsewhere a process in
// a session of its own.
func startSelfRemoval() error {
	binary, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find the agent binary: %w", err)
	}
	if os.Getenv("INVOCATION_ID") != "" {
		if systemdRun, lookErr := exec.LookPath("systemd-run"); lookErr == nil {
			args := []string{"--quiet", "--collect", "--no-block", "--description=MuninnWard agent removal"}
			if dir := os.Getenv("MUNINNWARD_STATE_DIR"); dir != "" {
				args = append(args, "--setenv=MUNINNWARD_STATE_DIR="+dir)
			}
			args = append(args, "--", binary, "self-remove")
			if out, runErr := exec.Command(systemdRun, args...).CombinedOutput(); runErr != nil {
				return fmt.Errorf("systemd-run: %w: %s", runErr, out)
			}
			return nil
		}
	}
	command := exec.Command(binary, "self-remove")
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start the removal: %w", err)
	}
	if command.Process == nil {
		return errors.New("the removal did not start")
	}
	return command.Process.Release()
}
