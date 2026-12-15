package posture

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const (
	// A tool that does not answer in this long is given up on.
	toolTimeout = 15 * time.Second
	// A tool's answer is read up to this size (a firewall rule set can be long).
	toolOutputLimit = 4 << 20
	maxFileBytes    = 1 << 20
)

// Env is what the checks read the machine through. Tests give it a fake tree and canned answers;
// a platform gives it the real ones.
type Env struct {
	// Root is put in front of every path that is read ("" for the machine itself, or where the host's
	// file system is mounted when the agent runs in a container).
	Root string
	// Run runs one program with fixed arguments (never through a shell) and returns what it printed.
	Run func(ctx context.Context, program string, args ...string) (string, error)
	// Find returns the full path of a program in a fixed list of directories, never one found through
	// the search path.
	Find func(name string) (string, bool)
	// SSHActive says whether an SSH server is running. A server that is installed but stopped is
	// not checked: it is no risk until it starts, and the next run then catches it. Nil means it is
	// taken to run.
	SSHActive func(ctx context.Context) bool
}

// FindIn looks for a program in directories that only the administrator can write to.
func FindIn(dirs []string, name string) (string, bool) {
	for _, dir := range dirs {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, true
		}
	}
	return "", false
}

// ExecRun runs a program with a fixed environment and returns its standard output. The error carries
// the program's name and exit code, never what it printed.
func ExecRun(ctx context.Context, program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var out bytes.Buffer
	cmd.Stdout = &limited{buf: &out, limit: toolOutputLimit}
	cmd.Stderr = &limited{buf: &bytes.Buffer{}, limit: 1}
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return out.String(), fmt.Errorf("%s exited with %d", filepath.Base(program), exit.ExitCode())
		}
		return "", fmt.Errorf("run %s failed", filepath.Base(program))
	}
	return out.String(), nil
}

// limited keeps at most limit bytes and drops the rest without failing the program.
type limited struct {
	buf   *bytes.Buffer
	limit int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.limit - l.buf.Len(); room > 0 {
		l.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// readFile reads a small file under the root.
func (e Env) readFile(path string) (string, error) {
	file, err := os.Open(e.Root + path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFileBytes))
	return string(data), err
}

func (e Env) exists(path string) bool {
	_, err := os.Stat(e.Root + path)
	return err == nil
}
