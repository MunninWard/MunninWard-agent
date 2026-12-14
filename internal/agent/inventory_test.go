package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

type accountPlatform struct{ fakePlatform }

func (accountPlatform) Accounts(context.Context) (inventory.Snapshot, error) {
	return inventory.Snapshot{Complete: true, Accounts: []inventory.Account{{ID: "1000", Name: "alice"}}}, nil
}

func TestAgentSendsASignedAccountSnapshotUntilItIsAcknowledged(t *testing.T) {
	received := 0
	gateway := &fakeGateway{features: []string{protocol.FeatureInventory}}
	gateway.respond = func(ctx context.Context, conn *websocket.Conn, frame protocol.Envelope) {
		if frame.Type != "inventory.snapshot" {
			return
		}
		received++
		// The first answer asks to wait, the second accepts.
		reply, _ := protocol.NewEnvelope("ack", frame.ID, map[string]any{})
		if received == 1 {
			reply, _ = protocol.NewEnvelope("error", frame.ID, protocol.ErrorMessage{Code: "unavailable", RetryAfterSec: 1})
		}
		data, _ := json.Marshal(reply)
		_ = conn.Write(ctx, websocket.MessageText, data)
	}
	a, _ := setup(t, gateway)
	a.Platform = accountPlatform{a.Platform.(fakePlatform)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	var first, second protocol.InventorySnapshot
	if err := json.Unmarshal(waitFor(t, gateway.received, "inventory.snapshot").Payload, &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(waitFor(t, gateway.received, "inventory.snapshot").Payload, &second); err != nil {
		t.Fatal(err)
	}
	if first.Seq != second.Seq || first.Data != second.Data {
		t.Fatal("the refused snapshot was not sent again unchanged")
	}
	sum := sha256.Sum256([]byte(first.Data))
	if first.Hash != hex.EncodeToString(sum[:]) || first.PreviousHash != "" {
		t.Fatalf("hash %s previous %q", first.Hash, first.PreviousHash)
	}
	signature, _ := base64.RawURLEncoding.DecodeString(first.Signature)
	if !ed25519.Verify(gateway.agentKey, []byte(protocol.InventorySignaturePayload("agent-1", first)), signature) {
		t.Fatal("the snapshot signature does not verify")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, waiting := a.inventory.Next(); !waiting {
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
