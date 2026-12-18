package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

func TestSignedFramesWorkEndToEndAndArePinned(t *testing.T) {
	gateway := &fakeGateway{signed: true}
	a, store := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	// The gateway checks the signature and the number of every frame the agent sends (the fake reports a bad one as an error).
	waitFor(t, gateway.received, "heartbeat")
	ack := waitFor(t, gateway.received, "config.ack")
	var payload protocol.ConfigAck
	_ = json.Unmarshal(ack.Payload, &payload)
	if !payload.Applied {
		t.Fatalf("the signed config was not applied: %+v", payload)
	}
	// Now the agent knows that this platform signs: it will not talk to one that does not.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, state, err := store.Load(); err == nil && state.Frames == protocol.FramesSigned {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the agent did not remember that the platform signs its frames")
}

func TestAnAgentThatRequiresSignaturesRefusesAGatewayWithoutThem(t *testing.T) {
	gateway := &fakeGateway{}
	a, _ := setup(t, gateway)
	a.RequireSigned = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	time.Sleep(1500 * time.Millisecond)
	gateway.mu.Lock()
	defer gateway.mu.Unlock()
	if gateway.authenticated != 0 {
		t.Fatal("the agent proved its identity to a platform that would not sign")
	}
	if gateway.connections == 0 {
		t.Fatal("the agent never tried")
	}
}

func TestAnAgentThatHasSeenSignaturesRefusesToGoWithoutThem(t *testing.T) {
	gateway := &fakeGateway{}
	a, store := setup(t, gateway)
	_, state, _ := store.Load()
	state.Frames = protocol.FramesSigned
	if err := store.SaveState(state); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	time.Sleep(1500 * time.Millisecond)
	gateway.mu.Lock()
	defer gateway.mu.Unlock()
	if gateway.authenticated != 0 {
		t.Fatal("a downgrade to unsigned frames worked on an agent that had seen signatures")
	}
}

// The downgrade is reported to the platform once the agent has a connection it can trust again.
func TestARefusedDowngradeIsReportedAsCritical(t *testing.T) {
	gateway := &fakeGateway{signed: true, signedFrom: 2}
	gateway.respond = func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
		if frame.Type == "logs.batch" {
			var batch protocol.LogsBatch
			_ = json.Unmarshal(frame.Payload, &batch)
			reply, _ := protocol.NewEnvelope("ack", frame.ID, map[string]any{"accepted": len(batch.Events)})
			_ = reply
			gateway.write(ctx, conn, "ack", map[string]any{"accepted": len(batch.Events)})
		}
	}
	a, _ := setup(t, gateway)
	a.RequireSigned = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	deadline := time.After(20 * time.Second)
	for {
		select {
		case frame := <-gateway.received:
			if frame.Type != "logs.batch" {
				continue
			}
			text := string(frame.Payload)
			if strings.Contains(text, "agent.downgrade.attempted") {
				if !strings.Contains(text, `critical`) {
					t.Fatalf("the downgrade was not reported as critical: %s", text)
				}
				return
			}
		case <-deadline:
			t.Fatal("the refused downgrade was never reported")
		}
	}
}

func TestAFrameAlteredOnTheWayEndsTheConnectionAndIsReported(t *testing.T) {
	first := true
	gateway := &fakeGateway{signed: true}
	gateway.tamper = func(kind string, frame *protocol.SignedFrame) {
		// The relay changes the configuration the platform sent, once.
		if kind == "config" && first {
			first = false
			frame.Body = strings.Replace(frame.Body, `"cpu"`, `"cpu2"`, 1)
		}
	}
	gateway.respond = func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
		if frame.Type == "logs.batch" {
			var batch protocol.LogsBatch
			_ = json.Unmarshal(frame.Payload, &batch)
			gateway.write(ctx, conn, "ack", map[string]any{"accepted": len(batch.Events)})
		}
	}
	a, _ := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	deadline := time.After(25 * time.Second)
	for {
		select {
		case frame := <-gateway.received:
			if frame.Type == "logs.batch" && strings.Contains(string(frame.Payload), "agent.frame.rejected") {
				return
			}
		case <-deadline:
			t.Fatal("an altered frame was not reported")
		}
	}
}

func TestAnUnsignedAuthOKIsNotBelievedInASignedSession(t *testing.T) {
	gateway := &fakeGateway{signed: true}
	gateway.tamper = func(kind string, frame *protocol.SignedFrame) {
		if kind == "auth.ok" {
			frame.Sig = ""
		}
	}
	a, _ := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	time.Sleep(1500 * time.Millisecond)
	select {
	case frame := <-gateway.received:
		t.Fatalf("the agent went on with a connection whose auth.ok was not signed: %s", frame.Type)
	default:
	}
	_ = identity.Store{}
}
