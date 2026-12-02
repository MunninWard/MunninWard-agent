package logs

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGuessSeverityMatchesWholeWords(t *testing.T) {
	cases := map[string]string{
		"2026-12-01 [ERROR] database down":     "error",
		"kernel: Out of memory: killed (crit)": "critical",
		"WARN disk almost full":                "warning",
		"the terror of tables":                 "info",
		"debug: cache miss":                    "debug",
	}
	for line, want := range cases {
		if got := GuessSeverity(line); got != want {
			t.Errorf("%q: got %s, want %s", line, got, want)
		}
	}
	if !AtLeast("error", "warning") || AtLeast("info", "warning") {
		t.Fatal("severity order is wrong")
	}
}

func TestEncodeUsesThePlatformFormatAndLeavesServerFieldsOut(t *testing.T) {
	raw, err := Event{
		Time:     time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC),
		Severity: "warning",
		Category: "performance",
		Message:  "CPU usage is 97%",
		Action:   "host.cpu.high",
		Origin:   "journald:sshd.service",
		Fields:   map[string]any{"rule": "cpu"},
	}.Encode("web-1")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	_ = json.Unmarshal(raw, &got)
	if got["timestamp"] != "2026-12-01T12:00:00Z" || got["severity"] != "warning" || got["message"] != "CPU usage is 97%" {
		t.Fatalf("unexpected event %s", raw)
	}
	event := got["event"].(map[string]any)
	if event["action"] != "host.cpu.high" || event["category"].([]any)[0] != "host" {
		t.Fatalf("event field %v", event)
	}
	if _, ok := got["source"]; ok {
		t.Fatal("source must be decided by the platform")
	}
	if _, ok := got["fingerprint"]; ok {
		t.Fatal("fingerprint must be decided by the platform")
	}
	metadata := got["metadata"].(map[string]any)
	if metadata["rule"] != "cpu" || metadata["log"].(map[string]any)["origin"] != "journald:sshd.service" {
		t.Fatalf("metadata %v", metadata)
	}
}

func TestEncodeTruncatesLongMessagesOnACharacterBoundary(t *testing.T) {
	raw, _ := Event{Time: time.Now(), Severity: "info", Message: strings.Repeat("å", MaxMessageBytes)}.Encode("h")
	var got map[string]any
	_ = json.Unmarshal(raw, &got)
	message := got["message"].(string)
	if len(message) > MaxMessageBytes+4 || !strings.HasSuffix(message, "…") || strings.ContainsRune(message, '�') {
		t.Fatalf("bad truncation: %d bytes", len(message))
	}
}

func TestLimiterCountsSuppressedLines(t *testing.T) {
	limiter := NewLimiter(10, 10)
	now := time.Now()
	allowed := 0
	for i := 0; i < 25; i++ {
		if limiter.Allow(now) {
			allowed++
		}
	}
	if allowed != 10 {
		t.Fatalf("allowed %d", allowed)
	}
	summary, ok := limiter.Summary("journald", now)
	if !ok || summary.Fields["suppressed"] != 15 || summary.Action != "agent.logs.suppressed" {
		t.Fatalf("summary %+v", summary)
	}
	if _, ok := limiter.Summary("journald", now); ok {
		t.Fatal("summary repeated")
	}
	if !limiter.Allow(now.Add(time.Second)) {
		t.Fatal("tokens did not refill")
	}
}

// collect runs one poll of a file source and returns the lines it emitted.
func collect(t *testing.T, source *FileSource, accept bool) []string {
	t.Helper()
	var lines []string
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // one pass, then stop
	err := source.Run(ctx, func(event Event) {
		if accept {
			lines = append(lines, event.Message)
			event.Commit()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func TestFileSourceFollowsAppendsRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	appendTo(t, path, "old history line that is long enough to identify the file\n")
	state, _ := OpenStateStore(filepath.Join(dir, "state.json"))
	source := &FileSource{Pattern: filepath.Join(dir, "*.log"), Origin: "file:app", State: state}

	if lines := collect(t, source, true); len(lines) != 0 {
		t.Fatalf("history was sent: %v", lines)
	}
	appendTo(t, path, "first\nsecond\npartial")
	if lines := collect(t, source, true); strings.Join(lines, "|") != "first|second" {
		t.Fatalf("got %v", lines)
	}
	appendTo(t, path, " line\n")
	if lines := collect(t, source, true); strings.Join(lines, "|") != "partial line" {
		t.Fatalf("partial line: %v", lines)
	}

	// Positions survive a restart (a new source with a reopened state).
	reopened, _ := OpenStateStore(filepath.Join(dir, "state.json"))
	restarted := &FileSource{Pattern: source.Pattern, Origin: source.Origin, State: reopened}
	appendTo(t, path, "after restart\n")
	if lines := collect(t, restarted, true); strings.Join(lines, "|") != "after restart" {
		t.Fatalf("after restart: %v", lines)
	}

	// Rotation: a new file under the same name is read from the start.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, path, "fresh file after rotation\n")
	if lines := collect(t, restarted, true); strings.Join(lines, "|") != "fresh file after rotation" {
		t.Fatalf("after rotation: %v", lines)
	}

	// Truncation: read again from the start.
	if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if lines := collect(t, restarted, true); strings.Join(lines, "|") != "x" {
		t.Fatalf("after truncation: %v", lines)
	}
}

func TestFileSourceKeepsItsPositionWhenTheBufferRefuses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	appendTo(t, path, "existing content of the file to identify it\n")
	state, _ := OpenStateStore(filepath.Join(dir, "state.json"))
	source := &FileSource{Pattern: path, Origin: "file:app", State: state}
	collect(t, source, true)
	appendTo(t, path, "one\ntwo\n")
	if lines := collect(t, source, false); len(lines) != 0 {
		t.Fatal("refused lines were reported")
	}
	if lines := collect(t, source, true); strings.Join(lines, "|") != "one|two" {
		t.Fatalf("lines lost after a refused write: %v", lines)
	}
}
