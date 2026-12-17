package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/removal"
)

// signedRevoked is what the platform sends when an agent is revoked.
func signedRevoked(g *fakeGateway, issued, expires time.Time) protocol.Revoked {
	public := base64.RawURLEncoding.EncodeToString(g.agentKey)
	text := protocol.RevokedSignaturePayload(g.agentID, public, issued.UnixMilli(), expires.UnixMilli())
	return protocol.Revoked{
		IssuedAt: issued.UnixMilli(), ExpiresAt: expires.UnixMilli(),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(g.signKey, []byte(text))),
	}
}

func sendRevoked(g *fakeGateway, payload any) func(ctx context.Context, conn *websocket.Conn) {
	return func(ctx context.Context, conn *websocket.Conn) {
		time.Sleep(100 * time.Millisecond)
		g.write(ctx, conn, "revoked", payload)
		_ = conn.Close(protocol.CloseForbidden, "revoked")
	}
}

func TestAgentRemovesItselfWhenTheSignedRevokedMessageArrives(t *testing.T) {
	gateway := &fakeGateway{}
	gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) {
		sendRevoked(gateway, signedRevoked(gateway, time.Now(), time.Now().Add(10*time.Minute)))(ctx, conn)
	}
	a, store := setup(t, gateway)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	removed := make(chan struct{}, 1)
	a.SelfRemove = func() error {
		removed <- struct{}{}
		cancel()
		return nil
	}
	if err := a.Run(ctx); !errors.Is(err, ErrRevoked) {
		t.Fatalf("expected ErrRevoked, got %v", err)
	}
	select {
	case <-removed:
	default:
		t.Fatal("the removal was not started")
	}
	approval, ok, err := removal.ReadApproval(store.Dir)
	if err != nil || !ok || approval.Kind != removal.KindRevoked {
		t.Fatalf("the revoked message was not kept for the removal: %+v %v %v", approval, ok, err)
	}
	if !removal.Approved(store.Dir, a.identityForRemoval(), time.Now()) {
		t.Fatal("the stop is not marked as expected")
	}
}

func TestAgentForgetsItsIdentityWhenRevokedAndNothingCanRemoveIt(t *testing.T) {
	gateway := &fakeGateway{}
	gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) {
		sendRevoked(gateway, signedRevoked(gateway, time.Now(), time.Now().Add(10*time.Minute)))(ctx, conn)
	}
	a, store := setup(t, gateway)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.Run(ctx); !errors.Is(err, ErrRevoked) {
		t.Fatalf("expected ErrRevoked, got %v", err)
	}
	if _, _, err := store.Load(); !errors.Is(err, identity.ErrNotEnrolled) {
		t.Fatalf("identity still present: %v", err)
	}
}

func TestAgentIgnoresARevokedMessageThatIsNotSigned(t *testing.T) {
	for name, payload := range map[string]any{
		"empty":         map[string]any{},
		"bad signature": protocol.Revoked{IssuedAt: time.Now().UnixMilli(), ExpiresAt: time.Now().Add(time.Minute).UnixMilli(), Signature: base64.RawURLEncoding.EncodeToString(make([]byte, 64))},
	} {
		t.Run(name, func(t *testing.T) {
			gateway := &fakeGateway{}
			gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) { sendRevoked(gateway, payload)(ctx, conn) }
			a, store := setup(t, gateway)
			called := false
			a.SelfRemove = func() error { called = true; return nil }
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- a.Run(ctx) }()
			waitFor(t, gateway.received, "heartbeat")
			deadline := time.Now().Add(3 * time.Second)
			var seen bool
			for time.Now().Before(deadline) && !seen {
				records, _ := a.buffer.Peek(100)
				for _, record := range records {
					seen = seen || strings.Contains(string(record.Data), "agent.revoked.unsigned")
				}
				time.Sleep(50 * time.Millisecond)
			}
			select {
			case err := <-done:
				t.Fatalf("the agent ended on an unsigned revoked message: %v", err)
			default:
			}
			cancel()
			<-done
			if !seen {
				t.Fatal("the unsigned message was not reported")
			}
			if called {
				t.Fatal("the agent removed itself")
			}
			if _, _, err := store.Load(); err != nil {
				t.Fatalf("the identity is gone: %v", err)
			}
		})
	}
}

func TestAgentIgnoresAnOldRevokedMessage(t *testing.T) {
	gateway := &fakeGateway{}
	old := time.Now().Add(-time.Hour)
	gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) {
		sendRevoked(gateway, signedRevoked(gateway, old, old.Add(10*time.Minute)))(ctx, conn)
	}
	a, _ := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	time.Sleep(1500 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("the agent ended on an old revoked message: %v", err)
	default:
	}
	cancel()
	<-done
}

// removalOrder is the platform's answer to a good code.
func removalOrder(g *fakeGateway, requestID string, purge bool) protocol.ActionOrder {
	now := time.Now()
	params, _ := json.Marshal(removal.Params{RequestID: requestID, Purge: purge})
	order := protocol.ActionOrder{ID: "order-12345678", Action: removal.ActionRemove, Params: params, IssuedAt: now.UnixMilli(), ExpiresAt: now.Add(5 * time.Minute).UnixMilli()}
	text, _ := protocol.ActionOrderSignaturePayload(g.agentID, order)
	order.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(g.signKey, []byte(text)))
	return order
}

// acknowledging makes a gateway answer every event batch with an ack, so the agent sends the next.
func acknowledging(next func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope)) func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
	return func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
		if frame.Type == "logs.batch" {
			reply, _ := protocol.NewEnvelope("ack", frame.ID, map[string]any{"accepted": 1})
			data, _ := json.Marshal(reply)
			_ = conn.Write(ctx, websocket.MessageText, data)
		}
		if next != nil {
			next(ctx, conn, frame)
		}
	}
}

// eventActions lists the agent events in the batches the gateway received so far.
func eventActions(frames []protocol.Envelope) map[string]string {
	found := map[string]string{}
	for _, frame := range frames {
		if frame.Type != "logs.batch" {
			continue
		}
		var batch protocol.LogsBatch
		_ = json.Unmarshal(frame.Payload, &batch)
		for _, raw := range batch.Events {
			var event struct {
				Severity string `json:"severity"`
				Event    struct {
					Action string `json:"action"`
				} `json:"event"`
			}
			_ = json.Unmarshal(raw, &event)
			found[event.Event.Action] = event.Severity
		}
	}
	return found
}

func collect(t *testing.T, frames chan protocol.Envelope, until func(map[string]string, []protocol.Envelope) bool) ([]protocol.Envelope, map[string]string) {
	t.Helper()
	var all []protocol.Envelope
	timeout := time.After(8 * time.Second)
	for {
		actions := eventActions(all)
		if until(actions, all) {
			return all, actions
		}
		select {
		case frame := <-frames:
			all = append(all, frame)
		case <-timeout:
			t.Fatalf("what the gateway received did not satisfy the test: %v", actions)
		}
	}
}

func hasFrame(frames []protocol.Envelope, kind string) bool {
	for _, frame := range frames {
		if frame.Type == kind {
			return true
		}
	}
	return false
}

func TestAgentReportsARemovalAttemptAndAsksThePlatformToCheckTheCode(t *testing.T) {
	gateway := &fakeGateway{features: []string{protocol.FeatureRemoval}}
	gateway.respond = acknowledging(func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
		if frame.Type != "removal.verify" {
			return
		}
		var verify protocol.RemovalVerify
		_ = json.Unmarshal(frame.Payload, &verify)
		if verify.Code == "GOOD-CODE" {
			gateway.write(ctx, conn, "action.order", removalOrder(gateway, verify.RequestID, verify.Purge))
		}
	})
	a, store := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	waitFor(t, gateway.received, "heartbeat")

	request := removal.Request{ID: removal.NewRequestID(), Code: "GOOD-CODE", Purge: true, At: time.Now(), Origin: removal.Origin{User: "mallory", Remote: "203.0.113.9"}}
	if err := removal.WriteRequest(store.Dir, request); err != nil {
		t.Fatal(err)
	}
	frames, actions := collect(t, gateway.received, func(actions map[string]string, frames []protocol.Envelope) bool {
		return actions["agent.removal.requested"] != "" && hasFrame(frames, "removal.verify") && hasFrame(frames, "action.result")
	})
	if actions["agent.removal.requested"] != "critical" {
		t.Fatalf("the attempt is not a critical event: %v", actions)
	}
	for _, frame := range frames {
		if frame.Type == "logs.batch" && strings.Contains(string(frame.Payload), "GOOD-CODE") {
			t.Fatal("the code was sent in an event")
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	var approval removal.Approval
	var ok bool
	for time.Now().Before(deadline) && !ok {
		approval, ok, _ = removal.ReadApproval(store.Dir)
		time.Sleep(50 * time.Millisecond)
	}
	if !ok {
		t.Fatal("the approval was not stored")
	}
	who := removal.Identity{AgentID: "agent-1", PublicKey: base64.RawURLEncoding.EncodeToString(gateway.agentKey), SigningKey: a.state.ConfigSigningKey}
	if err := removal.VerifyApproval(approval, who, request.ID, time.Now()); err != nil {
		t.Fatalf("the stored approval does not verify: %v", err)
	}
	if _, err := store.ReadFile(removal.RequestFile); err == nil {
		t.Fatal("the request, with the code in it, stayed on disk")
	}
}

func TestAgentRecordsARefusedCodeAsACriticalEvent(t *testing.T) {
	gateway := &fakeGateway{features: []string{protocol.FeatureRemoval}}
	gateway.respond = acknowledging(func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
		if frame.Type != "removal.verify" {
			return
		}
		var verify protocol.RemovalVerify
		_ = json.Unmarshal(frame.Payload, &verify)
		gateway.write(ctx, conn, "removal.denied", protocol.RemovalDenied{RequestID: verify.RequestID, Code: "invalid", AttemptsLeft: 2})
	})
	a, store := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	waitFor(t, gateway.received, "heartbeat")

	request := removal.Request{ID: removal.NewRequestID(), Code: "WRONG", At: time.Now()}
	if err := removal.WriteRequest(store.Dir, request); err != nil {
		t.Fatal(err)
	}
	_, actions := collect(t, gateway.received, func(actions map[string]string, _ []protocol.Envelope) bool {
		return actions["agent.removal.requested"] != "" && actions["agent.removal.code_failed"] != ""
	})
	if actions["agent.removal.code_failed"] != "critical" {
		t.Fatalf("a refused code is not a critical event: %v", actions)
	}
	denial, ok, _ := removal.ReadDenial(store.Dir)
	if !ok || denial.RequestID != request.ID || denial.Code != "invalid" || denial.AttemptsLeft != 2 {
		t.Fatalf("the refusal was not recorded: %+v", denial)
	}
	if _, ok, _ := removal.ReadApproval(store.Dir); ok {
		t.Fatal("a refused code left an approval")
	}
}

func TestAgentReportsARemovalAttemptWithoutACodeAndAsksNobody(t *testing.T) {
	gateway := &fakeGateway{features: []string{protocol.FeatureRemoval}}
	gateway.respond = acknowledging(nil)
	a, store := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	waitFor(t, gateway.received, "heartbeat")

	request := removal.Request{ID: removal.NewRequestID(), At: time.Now()}
	if err := removal.WriteRequest(store.Dir, request); err != nil {
		t.Fatal(err)
	}
	frames, actions := collect(t, gateway.received, func(actions map[string]string, _ []protocol.Envelope) bool {
		return actions["agent.removal.requested"] != ""
	})
	if actions["agent.removal.requested"] != "critical" {
		t.Fatalf("not critical: %v", actions)
	}
	if hasFrame(frames, "removal.verify") {
		t.Fatal("the platform was asked to check an empty code")
	}
	if denial, ok, _ := removal.ReadDenial(store.Dir); !ok || denial.Code != "no_code" {
		t.Fatalf("no refusal recorded: %+v", denial)
	}
}

func TestAgentRefusesARemovalOrderNobodyAskedFor(t *testing.T) {
	gateway := &fakeGateway{features: []string{protocol.FeatureRemoval}}
	gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) {
		time.Sleep(300 * time.Millisecond)
		gateway.write(ctx, conn, "action.order", removalOrder(gateway, removal.NewRequestID(), true))
	}
	a, store := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	result := waitFor(t, gateway.received, "action.result")
	var parsed protocol.ActionResult
	_ = json.Unmarshal(result.Payload, &parsed)
	if parsed.State != "refused" {
		t.Fatalf("an order without a request was not refused: %+v", parsed)
	}
	if _, ok, _ := removal.ReadApproval(store.Dir); ok {
		t.Fatal("an approval was stored without a request")
	}
}
