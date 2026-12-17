package removal

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

// The fixture is produced by the platform's own TypeScript code (buildRevoked and buildRemovalOrder in
// the gateway, with a fixed key and time), so these tests fail when the two sides drift apart: the text
// that is signed, the key encodings or the form of the frames.
type platformFixture struct {
	ConfigSigningKey string `json:"configSigningKey"`
	AgentID          string `json:"agentId"`
	AgentPublicKey   string `json:"agentPublicKey"`
	Now              int64  `json:"now"`
	RevokedFrame     string `json:"revokedFrame"`
	OrderFrame       string `json:"orderFrame"`
}

func loadPlatformFixture(t *testing.T) (platformFixture, Identity, time.Time) {
	t.Helper()
	raw, err := os.ReadFile("testdata/removal_fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	var f platformFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	who := Identity{AgentID: f.AgentID, PublicKey: f.AgentPublicKey, SigningKey: f.ConfigSigningKey}
	return f, who, time.UnixMilli(f.Now).Add(time.Minute)
}

func TestARevokedMessageFromThePlatformVerifies(t *testing.T) {
	f, who, now := loadPlatformFixture(t)
	var envelope protocol.Envelope
	if err := json.Unmarshal([]byte(f.RevokedFrame), &envelope); err != nil {
		t.Fatal(err)
	}
	var message protocol.Revoked
	if err := json.Unmarshal(envelope.Payload, &message); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRevoked(&message, who, now); err != nil {
		t.Fatalf("the platform's revoked message is refused: %v", err)
	}
	other := who
	other.PublicKey = "CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo"
	if err := VerifyRevoked(&message, other, now); err == nil {
		t.Fatal("the message is accepted for another key of the same agent")
	}
	if err := VerifyRevoked(&message, who, time.UnixMilli(f.Now).Add(time.Hour)); err == nil {
		t.Fatal("the message is accepted after it ran out")
	}
}

func TestARemovalOrderFromThePlatformVerifies(t *testing.T) {
	f, who, now := loadPlatformFixture(t)
	var envelope protocol.Envelope
	if err := json.Unmarshal([]byte(f.OrderFrame), &envelope); err != nil {
		t.Fatal(err)
	}
	var order protocol.ActionOrder
	if err := json.Unmarshal(envelope.Payload, &order); err != nil {
		t.Fatal(err)
	}
	if order.Action != ActionRemove {
		t.Fatalf("the platform names the order %q, the agent expects %q", order.Action, ActionRemove)
	}
	approval := Approval{Kind: KindOrder, Order: &order, Purge: true}
	if err := VerifyApproval(approval, who, "req-fixture", now); err != nil {
		t.Fatalf("the platform's removal order is refused: %v", err)
	}
	if err := VerifyApproval(approval, who, "req-other", now); err == nil {
		t.Fatal("the order is accepted for another request")
	}
	if err := VerifyApproval(Approval{Kind: KindOrder, Order: &order, Purge: false}, who, "req-fixture", now); err == nil {
		t.Fatal("the order is accepted without the purge it was issued for")
	}
}
