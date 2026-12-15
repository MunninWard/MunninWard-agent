package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/watch"
)

type persistencePlatform struct{ fakePlatform }

func (persistencePlatform) Persistence(context.Context) (watch.Snapshot, error) {
	s := watch.New()
	s.Add(watch.Entry{Kind: watch.KindScheduled, Key: "cron:/etc/crontab", Hash: "abc", Detail: "backup --password hunter2"})
	return s, nil
}

func TestAgentSendsASignedPersistenceSnapshotUntilItIsAcknowledged(t *testing.T) {
	received := 0
	gateway := &fakeGateway{features: []string{protocol.FeaturePersistence}}
	gateway.respond = func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
		if frame.Type != "persistence.snapshot" {
			return
		}
		received++
		reply, _ := protocol.NewEnvelope("ack", frame.ID, map[string]any{})
		if received == 1 {
			reply, _ = protocol.NewEnvelope("error", frame.ID, protocol.ErrorMessage{Code: "unavailable", RetryAfterSec: 1})
		}
		data, _ := json.Marshal(reply)
		_ = conn.Write(ctx, websocket.MessageText, data)
	}
	a, _ := setup(t, gateway)
	a.Platform = persistencePlatform{a.Platform.(fakePlatform)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	var first, second protocol.PersistenceSnapshot
	if err := json.Unmarshal(waitFor(t, gateway.received, "persistence.snapshot").Payload, &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(waitFor(t, gateway.received, "persistence.snapshot").Payload, &second); err != nil {
		t.Fatal(err)
	}
	if first.Seq != second.Seq || first.Data != second.Data {
		t.Fatal("the refused snapshot was not sent again unchanged")
	}
	if strings.Contains(first.Data, "hunter2") {
		t.Fatal("a command with a password was not masked before it was sent")
	}
	sum := sha256.Sum256([]byte(first.Data))
	if first.Hash != hex.EncodeToString(sum[:]) || first.PreviousHash != "" {
		t.Fatalf("hash %s previous %q", first.Hash, first.PreviousHash)
	}
	signature, _ := base64.RawURLEncoding.DecodeString(first.Signature)
	if !ed25519.Verify(gateway.agentKey, []byte(protocol.PersistenceSignaturePayload("agent-1", first)), signature) {
		t.Fatal("the snapshot signature does not verify")
	}
	// The account snapshot and this one are signed for different things: one cannot be used as the other.
	if ed25519.Verify(gateway.agentKey, []byte(protocol.InventorySignaturePayload("agent-1", first)), signature) {
		t.Fatal("a persistence signature also verifies as an account signature")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, waiting := a.persistence.Next(); !waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the acknowledged snapshot is still queued")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run returned %v", err)
	}
}

func TestAgentDoesNotSendPersistenceToAGatewayThatDoesNotKnowIt(t *testing.T) {
	gateway := &fakeGateway{features: []string{protocol.FeatureInventory}}
	a, _ := setup(t, gateway)
	a.Platform = persistencePlatform{a.Platform.(fakePlatform)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	// Read what the gateway receives while the agent runs, so that nothing blocks.
	sawInventory := false
	deadline := time.After(3 * time.Second)
	for waiting := true; waiting; {
		select {
		case frame := <-gateway.received:
			if frame.Type == "persistence.snapshot" {
				t.Fatal("an older gateway got a frame it does not know")
			}
			if frame.Type == "heartbeat" {
				sawInventory = true
			}
		case <-deadline:
			waiting = false
		}
	}
	cancel()
	<-done
	if !sawInventory {
		t.Fatal("the agent never talked to the gateway, so the test proved nothing")
	}
}
