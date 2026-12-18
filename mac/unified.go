//go:build darwin

package mac

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/logs"
)

// maxGap bounds how far back a restart reads what was logged while the agent was stopped.
const maxGap = 24 * time.Hour

// unifiedSource follows unified logging through /usr/bin/log. After a restart it first reads the
// gap with `log show` (the stream is already running, so nothing falls in between) and skips
// entries it stored before.
type unifiedSource struct {
	predicate   string
	minSeverity string
	state       *logs.StateStore
	// viaHelper is set on the split agent: its core runs in a sandbox that /usr/bin/log refuses, so the log helper runs it.
	viaHelper bool

	mu       sync.Mutex
	position unifiedPosition
}

func (u *unifiedSource) Name() string {
	if u.predicate != "" {
		return "unified:" + u.predicate
	}
	return "unified"
}

func (u *unifiedSource) key() string { return "unified:" + u.predicate }

func (u *unifiedSource) Run(ctx context.Context, emit func(logs.Event)) error {
	var saved unifiedPosition
	u.state.Get(u.key(), &saved)
	u.mu.Lock()
	u.position = saved
	u.mu.Unlock()

	stdout, wait, err := u.open(ctx, logTapRequest{Op: "stream", Predicate: u.predicate, MinSeverity: u.minSeverity})
	if err != nil {
		return fmt.Errorf("start log stream: %w", err)
	}
	lines := make(chan []byte, 1024)
	go scanLines(ctx, stdout, lines)

	if !saved.Time.IsZero() {
		start := saved.Time
		if earliest := time.Now().Add(-maxGap); start.Before(earliest) {
			start = earliest
		}
		if err := u.fillGap(ctx, start, emit); err != nil && ctx.Err() == nil {
			emit(logs.Event{Time: time.Now().UTC(), Severity: "warning", Category: "agent",
				Message: "Could not read unified logging from while the agent was stopped: " + err.Error(),
				Action:  "agent.log_source.gap"})
		}
	}

	save := time.NewTicker(2 * time.Second)
	defer save.Stop()
	for {
		select {
		case <-ctx.Done():
			u.savePosition()
			_ = wait() // killed by the context: its error says nothing
			return nil
		case <-save.C:
			u.savePosition()
		case line, ok := <-lines:
			if !ok {
				u.savePosition()
				err := wait()
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("log stream stopped: %v", err)
			}
			u.handle(line, emit)
		}
	}
}

// fillGap reads entries logged since start with `log show`.
func (u *unifiedSource) fillGap(ctx context.Context, start time.Time, emit func(logs.Event)) error {
	stdout, wait, err := u.open(ctx, logTapRequest{Op: "show", Predicate: u.predicate, MinSeverity: u.minSeverity, Start: start.Format(time.RFC3339Nano)})
	if err != nil {
		return fmt.Errorf("start log show: %w", err)
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		u.handle(scanner.Bytes(), emit)
	}
	return wait()
}

// open runs `log` (or has the log helper run it) and returns what it prints and a function that waits for it to end. The
// request is checked the same way in both cases.
func (u *unifiedSource) open(ctx context.Context, request logTapRequest) (io.Reader, func() error, error) {
	if u.viaHelper {
		conn, err := openLogTap(ctx, request)
		if err != nil {
			return nil, nil, err
		}
		return conn, func() error { return conn.Close() }, nil
	}
	args, err := request.args(time.Now())
	if err != nil {
		return nil, nil, err
	}
	command := exec.CommandContext(ctx, "/usr/bin/log", args...)
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("log output: %w", err)
	}
	var stderr strings.Builder
	command.Stderr = &limitedWriter{b: &stderr}
	if err := command.Start(); err != nil {
		return nil, nil, err
	}
	return stdout, func() error {
		if err := command.Wait(); err != nil {
			return fmt.Errorf("%w %s", err, stderr.String())
		}
		return nil
	}, nil
}

func (u *unifiedSource) handle(line []byte, emit func(logs.Event)) {
	entry, ok := parseUnifiedLine(line)
	if !ok {
		return
	}
	u.mu.Lock()
	duplicate := u.position.seen(entry)
	u.mu.Unlock()
	if duplicate {
		return
	}
	origin := entry.Subsystem
	if origin == "" {
		origin = entry.Process
	}
	fields := map[string]any{"process": entry.Process, "pid": entry.PID, "messageType": entry.MessageType}
	if entry.Subsystem != "" {
		fields["subsystem"] = entry.Subsystem
	}
	if entry.Category != "" {
		fields["category"] = entry.Category
	}
	emit(logs.Event{
		Time:     entry.Time,
		Severity: unifiedSeverity(entry.MessageType),
		Category: "system",
		Message:  entry.Message,
		Origin:   "unified:" + origin,
		Fields:   fields,
		Commit: func() {
			u.mu.Lock()
			u.position = u.position.advance(entry)
			position := u.position
			u.mu.Unlock()
			u.state.Set(u.key(), position)
		},
	})
}

func scanLines(ctx context.Context, r io.Reader, lines chan<- []byte) {
	defer logging.Recover("log stream reader")
	defer close(lines)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		select {
		case lines <- line:
		case <-ctx.Done():
			return
		}
	}
}

// limitedWriter keeps the first bytes of an error output for the failure message.
type limitedWriter struct{ b *strings.Builder }

func (w *limitedWriter) Write(p []byte) (int, error) {
	if room := 512 - w.b.Len(); room > 0 {
		w.b.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// savePosition stores the stream position; a failure means entries may be read again after a restart.
func (u *unifiedSource) savePosition() {
	if err := u.state.Save(); err != nil {
		logging.LogError(fmt.Errorf("save unified logging position: %w", err), "source", u.Name())
	}
}
