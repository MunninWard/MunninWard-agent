package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer safe for the logger and the test to share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) lines(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(b.buf.String()), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", line, err)
		}
		out = append(out, entry)
	}
	return out
}

func capture(t *testing.T) *syncBuffer {
	t.Helper()
	previous := Logger()
	t.Cleanup(func() { current.Store(previous) })
	out := &syncBuffer{}
	SetOutput(out)
	return out
}

func TestRecoverLogsPanicWithStack(t *testing.T) {
	out := capture(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer Recover("worker")
		panic("boom")
	}()
	<-done

	lines := out.lines(t)
	if len(lines) != 1 {
		t.Fatalf("want 1 log line, got %d", len(lines))
	}
	entry := lines[0]
	if entry["level"] != "ERROR" || entry["msg"] != "panic" {
		t.Fatalf("unexpected entry %v", entry)
	}
	if entry["goroutine"] != "worker" || entry["panic"] != "boom" {
		t.Fatalf("missing name or value: %v", entry)
	}
	if stack, _ := entry["stack"].(string); !strings.Contains(stack, "TestRecoverLogsPanicWithStack") {
		t.Fatalf("stack does not show where it panicked: %q", stack)
	}
}

func TestRecoverWithoutPanicLogsNothing(t *testing.T) {
	out := capture(t)
	func() {
		defer Recover("quiet")
	}()
	if lines := out.lines(t); len(lines) != 0 {
		t.Fatalf("want no log lines, got %v", lines)
	}
}

func TestLogError(t *testing.T) {
	out := capture(t)
	LogError(errors.New("open buffer: disk full"), "agentId", "a1")
	LogError(nil)
	lines := out.lines(t)
	if len(lines) != 1 || lines[0]["err"] != "open buffer: disk full" || lines[0]["agentId"] != "a1" {
		t.Fatalf("unexpected log %v", lines)
	}
}

func TestCatchTurnsPanicIntoError(t *testing.T) {
	out := capture(t)
	err := Catch("installer", func() error { panic("bad manifest") })
	if err == nil || !strings.Contains(err.Error(), "bad manifest") {
		t.Fatalf("want an error from the panic, got %v", err)
	}
	if lines := out.lines(t); len(lines) != 1 || lines[0]["goroutine"] != "installer" {
		t.Fatalf("panic not logged: %v", lines)
	}
	if err := Catch("ok", func() error { return nil }); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestSuperviseRestartsAfterPanic(t *testing.T) {
	out := capture(t)
	runs := 0
	Supervise(context.Background(), "loop", time.Millisecond, func(context.Context) {
		runs++
		if runs < 3 {
			panic("again")
		}
	})
	if runs != 3 {
		t.Fatalf("want 3 runs, got %d", runs)
	}
	panics := 0
	for _, line := range out.lines(t) {
		if line["msg"] == "panic" {
			panics++
		}
	}
	if panics != 2 {
		t.Fatalf("want 2 logged panics, got %d", panics)
	}
}

func TestSuperviseStopsWithContext(t *testing.T) {
	capture(t)
	ctx, cancel := context.WithCancel(context.Background())
	runs := 0
	Supervise(ctx, "loop", time.Hour, func(context.Context) {
		runs++
		cancel()
		panic("stop")
	})
	if runs != 1 {
		t.Fatalf("want 1 run, got %d", runs)
	}
}
