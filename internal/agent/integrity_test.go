package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/buffer"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/integrity"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/update"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// probePlatform is a platform with a service definition that a test can change.
type probePlatform struct {
	fakePlatform
	hash     string
	shutdown bool
}

func (p *probePlatform) IntegrityProbe() integrity.Probe { return p }
func (p *probePlatform) Fingerprints(string) ([]integrity.Fingerprint, error) {
	return []integrity.Fingerprint{{Label: "unit", Kind: integrity.KindService, Hash: p.hash, What: "The systemd unit"}}, nil
}
func (p *probePlatform) Problems(string) ([]integrity.Problem, error) { return nil, nil }
func (p *probePlatform) ShuttingDown() bool                           { return p.shutdown }

var (
	_ platform.IntegrityProber  = (*probePlatform)(nil)
	_ platform.ShutdownReporter = (*probePlatform)(nil)
)

func newIntegrityAgent(t *testing.T) (*Agent, *probePlatform) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	buf, err := buffer.Open(filepath.Join(dir, "buffer"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	p := &probePlatform{fakePlatform: fakePlatform{dir: dir}, hash: "one"}
	return &Agent{
		Store: identity.Store{Dir: dir}, Platform: p, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Version: "0.5.4", buffer: buf,
	}, p
}

func bufferedActions(t *testing.T, a *Agent) []string {
	t.Helper()
	records, err := a.buffer.Peek(100)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, record := range records {
		var event struct {
			Event struct {
				Action string `json:"action"`
			} `json:"event"`
		}
		if err := json.Unmarshal(record.Data, &event); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, event.Event.Action)
	}
	return actions
}

func newChecker(a *Agent, p *probePlatform) *integrity.Checker {
	return &integrity.Checker{Files: a.Store, Version: a.Version, StateDir: a.Store.Dir, Probe: p.IntegrityProbe()}
}

func TestChangedServiceBecomesAnErrorEventOnce(t *testing.T) {
	a, p := newIntegrityAgent(t)
	checker := newChecker(a, p)
	a.checkIntegrity(checker, true)
	if got := bufferedActions(t, a); len(got) != 0 {
		t.Fatalf("a clean start says nothing: %v", got)
	}
	p.hash = "changed"
	a.checkIntegrity(checker, false)
	a.checkIntegrity(checker, false)
	got := bufferedActions(t, a)
	if len(got) != 1 || got[0] != integrity.ActionServiceChanged {
		t.Fatalf("one event for the change: %v", got)
	}
	records, _ := a.buffer.Peek(1)
	var event map[string]any
	_ = json.Unmarshal(records[0].Data, &event)
	if event["severity"] != "error" || event["category"] != "agent" {
		t.Fatalf("an error event about the agent: %v", event)
	}
}

func TestIntegrityIsNotCheckedWhileAnUpdateIsInProgress(t *testing.T) {
	a, p := newIntegrityAgent(t)
	checker := newChecker(a, p)
	a.checkIntegrity(checker, true)
	p.hash = "changed"
	if err := os.WriteFile(filepath.Join(a.Store.Dir, update.MarkerFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.checkIntegrity(checker, false)
	if got := bufferedActions(t, a); len(got) != 0 {
		t.Fatalf("an update replaces files on purpose: %v", got)
	}
}

func TestStopReasons(t *testing.T) {
	a, p := newIntegrityAgent(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := a.stopReason(ctx); got != StopService {
		t.Fatalf("a stop of the service: %s", got)
	}
	p.shutdown = true
	if got := a.stopReason(ctx); got != StopShutdown {
		t.Fatalf("machine going down: %s", got)
	}
	p.shutdown = false
	shutdownCtx, cancelCause := context.WithCancelCause(context.Background())
	cancelCause(platform.ErrSystemShutdown)
	if got := a.stopReason(shutdownCtx); got != StopShutdown {
		t.Fatalf("shutdown by cause: %s", got)
	}
	updateCtx, cancelUpdate := context.WithCancelCause(context.Background())
	cancelUpdate(update.ErrRestart)
	if got := a.stopReason(updateCtx); got != StopUpdate {
		t.Fatalf("update restart: %s", got)
	}
}

func TestStopIsRecordedOnce(t *testing.T) {
	a, _ := newIntegrityAgent(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.recordStop(ctx)
	a.recordStop(ctx)
	got := bufferedActions(t, a)
	if len(got) != 1 || got[0] != "agent.stopping" {
		t.Fatalf("one stopping event: %v", got)
	}
}

// A stop of a connected agent delivers the event before the connection closes.
func TestStoppingAgentDeliversItsLastEvents(t *testing.T) {
	gateway := &fakeGateway{respond: func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
		if frame.Type != "logs.batch" {
			return
		}
		reply, _ := protocol.NewEnvelope("ack", "", map[string]any{"accepted": 1})
		reply.ID = frame.ID
		data, _ := json.Marshal(reply)
		_ = conn.Write(ctx, websocket.MessageText, data)
	}}
	a, _ := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = a.Run(ctx) }()

	// Connected and the first events delivered.
	waitFor(t, gateway.received, "heartbeat")
	deadline := time.Now().Add(3 * time.Second)
	for a.buffer.Pending() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the agent did not stop")
	}
	for {
		batch := waitFor(t, gateway.received, "logs.batch")
		var payload protocol.LogsBatch
		_ = json.Unmarshal(batch.Payload, &payload)
		for _, raw := range payload.Events {
			var event struct {
				Event struct {
					Action string `json:"action"`
				} `json:"event"`
			}
			_ = json.Unmarshal(raw, &event)
			if event.Event.Action == "agent.stopping" {
				return
			}
		}
	}
}

func init() {
	// Tests whose gateway never answers must not wait the full time for the last events.
	stopFlushTimeout = 400 * time.Millisecond
}

// reverser stands in for the operating system's key protection.
type reverser struct{}

func (reverser) Protect(plain []byte) ([]byte, error) { return reverse(plain), nil }
func (reverser) Unprotect(s []byte) ([]byte, error)   { return reverse(s), nil }

func reverse(in []byte) []byte {
	out := make([]byte, len(in))
	for i, b := range in {
		out[len(in)-1-i] = b
	}
	return out
}

func keyFileText(t *testing.T, store identity.Store) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(store.Dir, "agent.key"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The key of an older version is encrypted only when that older version cannot come back.
func TestKeyIsProtectedOnlyOnceNoOlderVersionCanReturn(t *testing.T) {
	// A new version that is not confirmed yet may still be rolled back to one that cannot read it.
	pending := &fakeGateway{}
	a, store := setup(t, pending)
	a.Store.Protector = reverser{}
	a.Update = update.State{Pending: true}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = a.Run(ctx) }()
	waitFor(t, pending.received, "heartbeat")
	cancel()
	a.running.Wait()
	if strings.HasPrefix(keyFileText(t, store), "dpapi1:") {
		t.Fatal("the key was encrypted before the update was confirmed")
	}

	// A normal start (no update waiting) encrypts it.
	steady := &fakeGateway{}
	b, store2 := setup(t, steady)
	b.Store.Protector = reverser{}
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() { _ = b.Run(ctx2) }()
	waitFor(t, steady.received, "heartbeat")
	cancel2()
	b.running.Wait()
	if !strings.HasPrefix(keyFileText(t, store2), "dpapi1:") {
		t.Fatal("the key was not encrypted at a normal start")
	}
	if loaded, _, err := (identity.Store{Dir: store2.Dir, Protector: reverser{}}).Load(); err != nil || loaded == nil {
		t.Fatalf("the encrypted key must load: %v", err)
	}
}

func TestHeartbeatCarriesTheHashOfTheProgramFileOnlyWhereItCanBeChecked(t *testing.T) {
	file := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(file, []byte("the released program"), 0o755); err != nil {
		t.Fatal(err)
	}
	want, err := integrity.HashFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		features []string
		version  string
		hashed   bool
	}{
		"a release on a platform that checks": {[]string{protocol.FeatureIntegrity}, "0.5.4", true},
		"a platform that does not check":      {nil, "0.5.4", false},
		"a development build":                 {[]string{protocol.FeatureIntegrity}, "0.5.4-dev", false},
	} {
		gateway := &fakeGateway{features: c.features}
		a, _ := setup(t, gateway)
		a.Binary, a.Version = file, c.version
		ctx, cancel := context.WithCancel(context.Background())
		go func() { _ = a.Run(ctx) }()
		var beat protocol.Heartbeat
		_ = json.Unmarshal(waitFor(t, gateway.received, "heartbeat").Payload, &beat)
		cancel()
		a.running.Wait()
		if c.hashed && (beat.BinarySHA256 != want || beat.Platform != runtime.GOOS+"/"+runtime.GOARCH) {
			t.Errorf("%s: heartbeat %+v", name, beat)
		}
		if !c.hashed && (beat.BinarySHA256 != "" || beat.Platform != "") {
			t.Errorf("%s: the hash must not be sent: %+v", name, beat)
		}
	}
}
