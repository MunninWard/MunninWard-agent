package response

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// RunFunc runs a program (given by its full path) with arguments and the given input. It returns
// what the program wrote to standard error, kept in memory only so that a caller can tell "not
// found" from other failures. It is never put in an error or a log: it can name accounts and
// addresses.
type RunFunc func(ctx context.Context, stdin, program string, args ...string) (stderr string, err error)

// ExitError is a program that failed, without anything it printed.
type ExitError struct {
	Program string
	Code    int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("%s exited with status %d", filepath.Base(e.Program), e.Code)
}

// ExecRun runs programs with the given environment (never the agent's own, whose PATH could have
// been changed). Nothing goes through a shell.
func ExecRun(env []string) RunFunc {
	return func(ctx context.Context, stdin, program string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, program, args...)
		cmd.Env = env
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &cappedWriter{buf: &stderr, limit: 4096}
		cmd.Stdout = &cappedWriter{buf: &bytes.Buffer{}, limit: 4096}
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return stderr.String(), &ExitError{Program: program, Code: exit.ExitCode()}
			}
			return stderr.String(), fmt.Errorf("run %s: %w", filepath.Base(program), errors.Unwrap(err))
		}
		return stderr.String(), nil
	}
}

// ExecOutput is like ExecRun but returns what the program wrote to standard output (at most 256
// KiB), for the places that have to read a program's answer.
func ExecOutput(ctx context.Context, env []string, program string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = env
	var stdout bytes.Buffer
	cmd.Stdout = &cappedWriter{buf: &stdout, limit: 256 << 10}
	cmd.Stderr = &cappedWriter{buf: &bytes.Buffer{}, limit: 4096}
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return "", &ExitError{Program: program, Code: exit.ExitCode()}
		}
		return "", fmt.Errorf("run %s: %w", filepath.Base(program), errors.Unwrap(err))
	}
	return stdout.String(), nil
}

// cappedWriter keeps at most limit bytes and drops the rest.
type cappedWriter struct {
	buf   *bytes.Buffer
	limit int
}

func (w *cappedWriter) Write(data []byte) (int, error) {
	if room := w.limit - w.buf.Len(); room > 0 {
		w.buf.Write(data[:min(room, len(data))])
	}
	return len(data), nil
}
