package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/config"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/logs"
	"github.com/MunninWard/MunninWard-agent/internal/metrics"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/platform"
)

type fakePlatform struct{ dir string }

func (f fakePlatform) OS() string                   { return "linux" }
func (f fakePlatform) StateDir() string             { return f.dir }
func (f fakePlatform) Collector() metrics.Collector { return fakeCollector{} }
func (f fakePlatform) HostInfo() map[string]any     { return map[string]any{"hostname": "test-host"} }
func (f fakePlatform) InstallService(string) error  { return nil }
func (f fakePlatform) UninstallService() error      { return nil }
func (f fakePlatform) LogSource(config.LogSource, string, *logs.StateStore) (logs.Source, error) {
	return nil, platform.ErrNotSupported
}

type fakeCollector struct{}

func (fakeCollector) Collect(context.Context) (metrics.Sample, error) {
	return metrics.Sample{At: time.Now()}, nil
}

// fakeGateway speaks the gateway side of the protocol and records what the agent sends.
type fakeGateway struct {
	t         *testing.T
	agentKey  ed25519.PublicKey
	signKey   ed25519.PrivateKey
	agentID   string
	received  chan protocol.Envelope
	features  []string
	afterAuth func(ctx context.Context, conn *websocket.Conn)
	// respond answers frames from the agent (e.g. logs.batch) while the test runs.
	respond func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope)
}

func (g *fakeGateway) write(ctx context.Context, conn *websocket.Conn, kind string, payload any) {
	envelope, _ := protocol.NewEnvelope(kind, "", payload)
	data, _ := json.Marshal(envelope)
	_ = conn.Write(ctx, websocket.MessageText, data)
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	ctx := r.Context()
	nonce := "nonce-123"
	g.write(ctx, conn, "hello", protocol.Hello{Nonce: nonce, ServerTime: time.Now().UnixMilli(), ProtocolVersion: 1})
	_, data, err := conn.Read(ctx)
	if err != nil {
		return
	}
	var envelope protocol.Envelope
	_ = json.Unmarshal(data, &envelope)
	var auth protocol.Auth
	_ = json.Unmarshal(envelope.Payload, &auth)
	signature, _ := base64.RawURLEncoding.DecodeString(auth.Signature)
	if envelope.Type != "auth" || !ed25519.Verify(g.agentKey, []byte(protocol.AuthChallenge(nonce, auth.AgentID, auth.Timestamp)), signature) {
		_ = conn.Close(protocol.CloseUnauthorized, "authentication failed")
		return
	}
	g.write(ctx, conn, "auth.ok", protocol.AuthOK{AgentID: g.agentID, HeartbeatIntervalSec: 30, ConfigVersion: 2, Features: g.features})
	raw := json.RawMessage(`{"schemaVersion":1,"reporting":{"metricsIntervalSec":60,"heartbeatIntervalSec":30},"monitoring":{"cpu":{"enabled":true,"threshold":75,"durationSec":60,"cooldownSec":900}}}`)
	text, _ := protocol.ConfigSignaturePayload(g.agentID, 2, raw)
	g.write(ctx, conn, "config", protocol.ConfigMessage{Version: 2, Config: raw, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(g.signKey, []byte(text)))})
	go func() {
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			_ = json.Unmarshal(data, &frame)
			if g.respond != nil {
				g.respond(ctx, conn, frame)
			}
			g.received <- frame
		}
	}()
	if g.afterAuth != nil {
		g.afterAuth(ctx, conn)
	}
	<-ctx.Done()
}

func setup(t *testing.T, gateway *fakeGateway) (*Agent, identity.Store) {
	t.Helper()
	agentPublic, agentPrivate, _ := ed25519.GenerateKey(rand.Reader)
	signPublic, signPrivate, _ := ed25519.GenerateKey(rand.Reader)
	gateway.t, gateway.agentKey, gateway.signKey, gateway.agentID = t, agentPublic, signPrivate, "agent-1"
	gateway.received = make(chan protocol.Envelope, 64)
	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)

	store := identity.Store{Dir: t.TempDir()}
	// An installation restricts the state directory; the integrity check would report it otherwise.
	if err := os.Chmod(store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	err := store.Save(agentPrivate, identity.State{Identity: protocol.Identity{
		AgentID:          "agent-1",
		OrganizationID:   "org-1",
		ProjectID:        "project-1",
		ConnectURL:       "ws" + strings.TrimPrefix(server.URL, "http") + protocol.ConnectPath,
		ConfigSigningKey: base64.RawURLEncoding.EncodeToString(signPublic),
		ProtocolVersion:  1,
	}})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := &Agent{Store: store, Platform: fakePlatform{dir: store.Dir}, Logger: logger, Version: "test"}
	// Runs after the test's own deferred cancel and before the state directory is removed: the
	// stopping agent writes its last events first.
	t.Cleanup(func() { a.running.Wait() })
	return a, store
}

func waitFor(t *testing.T, frames chan protocol.Envelope, kind string) protocol.Envelope {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case frame := <-frames:
			if frame.Type == kind {
				return frame
			}
		case <-timeout:
			t.Fatalf("no %s frame", kind)
		}
	}
}

func TestAgentAuthenticatesAppliesSignedConfigAndSendsHeartbeats(t *testing.T) {
	gateway := &fakeGateway{}
	a, store := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	waitFor(t, gateway.received, "heartbeat")
	ack := waitFor(t, gateway.received, "config.ack")
	var payload protocol.ConfigAck
	_ = json.Unmarshal(ack.Payload, &payload)
	if !payload.Applied || payload.Version != 2 {
		t.Fatalf("config not applied: %+v", payload)
	}
	cfg, version := a.Config()
	if version != 2 || cfg.Monitoring.CPU.Threshold != 75 {
		t.Fatalf("config in use: v%d %+v", version, cfg.Monitoring.CPU)
	}
	if _, err := store.ReadFile(configCacheFile); err != nil {
		t.Fatal("configuration was not cached")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run returned %v", err)
	}
}

func TestAgentStopsAndForgetsItsIdentityWhenRevoked(t *testing.T) {
	gateway := &fakeGateway{afterAuth: func(ctx context.Context, conn *websocket.Conn) {
		time.Sleep(100 * time.Millisecond)
		envelope, _ := protocol.NewEnvelope("revoked", "", map[string]any{})
		data, _ := json.Marshal(envelope)
		_ = conn.Write(ctx, websocket.MessageText, data)
		_ = conn.Close(protocol.CloseForbidden, "revoked")
	}}
	a, store := setup(t, gateway)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := a.Run(ctx)
	if !errors.Is(err, ErrRevoked) {
		t.Fatalf("expected ErrRevoked, got %v", err)
	}
	if _, _, err := store.Load(); !errors.Is(err, identity.ErrNotEnrolled) {
		t.Fatalf("identity still present: %v", err)
	}
}

func TestAgentRejectsUnsignedConfig(t *testing.T) {
	gateway := &fakeGateway{afterAuth: func(ctx context.Context, conn *websocket.Conn) {
		envelope, _ := protocol.NewEnvelope("config", "", protocol.ConfigMessage{
			Version: 3, Config: json.RawMessage(`{"schemaVersion":1}`), Signature: base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
		})
		data, _ := json.Marshal(envelope)
		_ = conn.Write(ctx, websocket.MessageText, data)
	}}
	a, _ := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	for {
		ack := waitFor(t, gateway.received, "config.ack")
		var payload protocol.ConfigAck
		_ = json.Unmarshal(ack.Payload, &payload)
		if payload.Version == 3 {
			if payload.Applied {
				t.Fatal("unsigned configuration was applied")
			}
			break
		}
	}
	if _, version := a.Config(); version != 2 {
		t.Fatalf("config version changed to %d", version)
	}
}

func TestAgentKeepsEventsAndRetriesAfterTheGatewayAsksToWait(t *testing.T) {
	batches := 0
	gateway := &fakeGateway{respond: func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
		if frame.Type != "logs.batch" {
			return
		}
		batches++
		var reply protocol.Envelope
		if batches == 1 {
			reply, _ = protocol.NewEnvelope("error", "", protocol.ErrorMessage{Code: "quota_exceeded", Message: "limit", RetryAfterSec: 1})
		} else {
			reply, _ = protocol.NewEnvelope("ack", "", map[string]any{"accepted": 1})
		}
		reply.ID = frame.ID
		data, _ := json.Marshal(reply)
		_ = conn.Write(ctx, websocket.MessageText, data)
	}}
	a, _ := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	first := waitFor(t, gateway.received, "logs.batch")
	second := waitFor(t, gateway.received, "logs.batch")
	var one, two protocol.LogsBatch
	_ = json.Unmarshal(first.Payload, &one)
	_ = json.Unmarshal(second.Payload, &two)
	if one.Seq != two.Seq || len(two.Events) == 0 {
		t.Fatalf("the refused batch was not sent again: %d vs %d", one.Seq, two.Seq)
	}
	var started map[string]any
	_ = json.Unmarshal(two.Events[0], &started)
	if started["event"].(map[string]any)["action"] != "agent.started" || started["category"] != "agent" {
		t.Fatalf("unexpected first event %v", started)
	}
	deadline := time.Now().Add(3 * time.Second)
	for a.buffer.Pending() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if a.buffer.Pending() != 0 {
		t.Fatalf("acknowledged events still buffered: %d", a.buffer.Pending())
	}
}

func TestAgentRotatesItsKeyWhenAsked(t *testing.T) {
	rotated := make(chan string, 1)
	gateway := &fakeGateway{}
	gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) {
		gateway.write(ctx, conn, "key.rotate.request", map[string]any{})
	}
	gateway.respond = func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
		if frame.Type != "key.rotate" {
			return
		}
		var rotate protocol.KeyRotate
		_ = json.Unmarshal(frame.Payload, &rotate)
		public, _ := base64.RawURLEncoding.DecodeString(rotate.PublicKey)
		proof, _ := base64.RawURLEncoding.DecodeString(rotate.Proof)
		if !ed25519.Verify(public, []byte(protocol.KeyRotationProof("nonce-123", "agent-1", rotate.PublicKey)), proof) {
			return
		}
		rotated <- rotate.PublicKey
		gateway.write(ctx, conn, "key.rotated", protocol.KeyRotated{PublicKey: rotate.PublicKey})
	}
	a, store := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	waitFor(t, gateway.received, "key.rotate")
	newKey := <-rotated

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if key, _, err := store.Load(); err == nil && identity.PublicKey(key) == newKey {
			if store.LoadNextKey() != nil {
				t.Fatal("pending key left behind")
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the rotated key was not stored")
}

func TestAgentPinsANewSigningKeyOnlyWhenThePinnedKeySignedIt(t *testing.T) {
	nextPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	next := base64.RawURLEncoding.EncodeToString(nextPublic)
	forgedPublic, forgedPrivate, _ := ed25519.GenerateKey(rand.Reader)
	forged := base64.RawURLEncoding.EncodeToString(forgedPublic)
	gateway := &fakeGateway{}
	gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) {
		// A forged update (signed by an unknown key) first, then the real one.
		gateway.write(ctx, conn, "signing_key.update", protocol.SigningKeyUpdate{
			PublicKey: forged,
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(forgedPrivate, []byte(protocol.SigningKeyUpdatePayload("agent-1", forged)))),
		})
		gateway.write(ctx, conn, "signing_key.update", protocol.SigningKeyUpdate{
			PublicKey: next,
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(gateway.signKey, []byte(protocol.SigningKeyUpdatePayload("agent-1", next)))),
		})
	}
	a, store := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	ack := waitFor(t, gateway.received, "signing_key.ack")
	var payload protocol.SigningKeyAck
	_ = json.Unmarshal(ack.Payload, &payload)
	if payload.PublicKey != next {
		t.Fatalf("acknowledged %s", payload.PublicKey)
	}
	_, state, err := store.Load()
	if err != nil || state.ConfigSigningKey != next {
		t.Fatalf("pinned key not stored: %v %s", err, state.ConfigSigningKey)
	}
}
