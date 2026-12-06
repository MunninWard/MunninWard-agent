package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/buffer"
	"github.com/MunninWard/MunninWard-agent/internal/config"
	"github.com/MunninWard/MunninWard-agent/internal/logs"
	"github.com/MunninWard/MunninWard-agent/internal/metrics"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// scriptedSource emits its events once and then waits for the agent to stop it.
type scriptedSource struct{ events []logs.Event }

func (s scriptedSource) Name() string { return "scripted" }
func (s scriptedSource) Run(ctx context.Context, emit func(logs.Event)) error {
	for _, event := range s.events {
		emit(event)
	}
	<-ctx.Done()
	return nil
}

// sourcePlatform hands out the scripted source and remembers the minimum it was asked to read.
type sourcePlatform struct {
	fakePlatform
	source  scriptedSource
	floor   string
	started chan struct{}
}

func (p *sourcePlatform) LogSource(_ config.LogSource, minSeverity string, _ *logs.StateStore) (logs.Source, error) {
	p.floor = minSeverity
	close(p.started)
	return p.source, nil
}

var _ platform.Platform = (*sourcePlatform)(nil)

func newCollectingAgent(t *testing.T, source scriptedSource) (*Agent, *sourcePlatform) {
	t.Helper()
	dir := t.TempDir()
	buf, err := buffer.Open(filepath.Join(dir, "buffer"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	state, err := logs.OpenStateStore(filepath.Join(dir, "logs-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	p := &sourcePlatform{fakePlatform: fakePlatform{dir: dir}, source: source, started: make(chan struct{})}
	return &Agent{
		Platform: p,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		buffer:   buf,
		logState: state,
		hostname: "test-host",
	}, p
}

func decodeBuffered(t *testing.T, a *Agent) []map[string]any {
	t.Helper()
	records, err := a.buffer.Peek(100)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]map[string]any, 0, len(records))
	for _, record := range records {
		var event map[string]any
		if err := json.Unmarshal(record.Data, &event); err != nil {
			t.Fatal(err)
		}
		out = append(out, event)
	}
	return out
}

func TestSourceSendsOnlyWhatTheFilterAcceptsAndCommitsEverything(t *testing.T) {
	var committed atomic.Int32
	commit := func() { committed.Add(1) }
	events := []logs.Event{
		{Time: time.Now(), Severity: "error", Category: "system", Message: "noise", Fields: map[string]any{"process": "mdworker"}, Commit: commit},
		{Time: time.Now(), Severity: "notice", Category: "system", Message: "Accepted publickey", Fields: map[string]any{"process": "sshd"}, Commit: commit},
		{Time: time.Now(), Severity: "critical", Category: "system", Message: "fault", Fields: map[string]any{"process": "mdworker"}, Commit: commit},
		{Time: time.Now(), Severity: "critical", Category: "system", Message: "dropped", Fields: map[string]any{"process": "chatty"}, Commit: commit},
	}
	a, p := newCollectingAgent(t, scriptedSource{events: events})
	rules := []logs.Rule{
		{Match: map[string]logs.Matcher{"process": {Equals: []string{"chatty"}}}, Drop: true},
		{Match: map[string]logs.Matcher{"process": {Equals: []string{"sshd"}}}, MinSeverity: "notice"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.runSource(ctx, config.LogSource{Type: "scripted", Enabled: true}, "critical", rules)
	}()
	<-p.started
	deadline := time.After(5 * time.Second)
	for int(committed.Load()) < len(events) {
		select {
		case <-deadline:
			t.Fatalf("only %d of %d events were handled", committed.Load(), len(events))
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	<-done

	if p.floor != "notice" {
		t.Fatalf("the source should read from the lowest accepted severity, got %q", p.floor)
	}
	sent := decodeBuffered(t, a)
	if len(sent) != 2 {
		t.Fatalf("expected the sshd line and the critical fault, got %d: %v", len(sent), sent)
	}
	if sent[0]["message"] != "Accepted publickey" || sent[1]["message"] != "fault" {
		t.Fatalf("unexpected events sent: %v", sent)
	}
}

func TestInvalidRulesStopTheSourceAndAreReported(t *testing.T) {
	a, _ := newCollectingAgent(t, scriptedSource{})
	bad := []logs.Rule{{Match: map[string]logs.Matcher{"process": {Equals: []string{"x"}}}}}
	a.runSource(context.Background(), config.LogSource{Type: "scripted", Enabled: true}, "warning", bad)
	sent := decodeBuffered(t, a)
	if len(sent) != 1 {
		t.Fatalf("expected one agent event, got %v", sent)
	}
	if event, _ := sent[0]["event"].(map[string]any); event["action"] != "agent.logs.source_failed" {
		t.Fatalf("unexpected event: %v", sent[0])
	}
}

var _ metrics.Collector = fakeCollector{}
