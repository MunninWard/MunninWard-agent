package removal

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

type fixture struct {
	signPrivate ed25519.PrivateKey
	who         Identity
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	signPublic, signPrivate, _ := ed25519.GenerateKey(rand.Reader)
	agentPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	return fixture{signPrivate: signPrivate, who: Identity{
		AgentID:    "agent-1",
		PublicKey:  base64.RawURLEncoding.EncodeToString(agentPublic),
		SigningKey: base64.RawURLEncoding.EncodeToString(signPublic),
	}}
}

func (f fixture) order(requestID string, purge bool, now time.Time) protocol.ActionOrder {
	params, _ := json.Marshal(Params{RequestID: requestID, Purge: purge})
	order := protocol.ActionOrder{ID: "order-12345678", Action: ActionRemove, Params: params, IssuedAt: now.UnixMilli(), ExpiresAt: now.Add(5 * time.Minute).UnixMilli()}
	text, _ := protocol.ActionOrderSignaturePayload(f.who.AgentID, order)
	order.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.signPrivate, []byte(text)))
	return order
}

func (f fixture) revoked(issued, expires time.Time) protocol.Revoked {
	text := protocol.RevokedSignaturePayload(f.who.AgentID, f.who.PublicKey, issued.UnixMilli(), expires.UnixMilli())
	return protocol.Revoked{IssuedAt: issued.UnixMilli(), ExpiresAt: expires.UnixMilli(), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.signPrivate, []byte(text)))}
}

func TestAnOrderIsAnApprovalOnlyForTheRequestAndPurgeItWasIssuedFor(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	order := f.order("req-1", true, now)
	good := Approval{Kind: KindOrder, Order: &order, Purge: true}
	if err := VerifyApproval(good, f.who, "req-1", now); err != nil {
		t.Fatalf("a good order is refused: %v", err)
	}
	if err := VerifyApproval(good, f.who, "req-2", now); err == nil {
		t.Fatal("an order for another request is accepted")
	}
	if err := VerifyApproval(Approval{Kind: KindOrder, Order: &order, Purge: false}, f.who, "req-1", now); err == nil {
		t.Fatal("an order for a purge approves a removal without one")
	}
	if err := VerifyApproval(good, f.who, "", now); err == nil {
		t.Fatal("an order is accepted without a request to answer")
	}
	if err := VerifyApproval(good, f.who, "req-1", now.Add(time.Hour)); err == nil {
		t.Fatal("an expired order is accepted")
	}
	other := newFixture(t)
	forged := f.order("req-1", true, now)
	forged.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(other.signPrivate, []byte("anything")))
	if err := VerifyApproval(Approval{Kind: KindOrder, Order: &forged, Purge: true}, f.who, "req-1", now); err == nil {
		t.Fatal("an order signed with another key is accepted")
	}
	isolate := f.order("req-1", true, now)
	isolate.Action = "isolate"
	text, _ := protocol.ActionOrderSignaturePayload(f.who.AgentID, isolate)
	isolate.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.signPrivate, []byte(text)))
	if err := VerifyApproval(Approval{Kind: KindOrder, Order: &isolate, Purge: true}, f.who, "req-1", now); err == nil {
		t.Fatal("another signed order passes as a removal order")
	}
}

func TestARevokedMessageMustBeSignedForThisAgentAndKeyAndBeCurrent(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	good := f.revoked(now, now.Add(10*time.Minute))
	if err := VerifyRevoked(&good, f.who, now); err != nil {
		t.Fatalf("a good message is refused: %v", err)
	}
	if err := VerifyRevoked(nil, f.who, now); err == nil {
		t.Fatal("no message is accepted")
	}
	otherAgent := f.who
	otherAgent.AgentID = "agent-2"
	if err := VerifyRevoked(&good, otherAgent, now); err == nil {
		t.Fatal("a message for another agent is accepted")
	}
	reinstalled := f.who
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	reinstalled.PublicKey = base64.RawURLEncoding.EncodeToString(pub)
	if err := VerifyRevoked(&good, reinstalled, now); err == nil {
		t.Fatal("a message for the same agent id with another key is accepted")
	}
	if err := VerifyRevoked(&good, f.who, now.Add(time.Hour)); err == nil {
		t.Fatal("an out of date message is accepted")
	}
	long := f.revoked(now, now.Add(2*time.Hour))
	if err := VerifyRevoked(&long, f.who, now); err == nil {
		t.Fatal("a message that lives too long is accepted")
	}
	future := f.revoked(now.Add(time.Hour), now.Add(time.Hour+time.Minute))
	if err := VerifyRevoked(&future, f.who, now); err == nil {
		t.Fatal("a message from the future is accepted")
	}
	forged := good
	forged.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	if err := VerifyRevoked(&forged, f.who, now); err == nil {
		t.Fatal("a forged signature is accepted")
	}
}

func TestTheRequestWithTheCodeLeavesTheDiskWhenItIsTaken(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := TakeRequest(dir); ok || err != nil {
		t.Fatalf("nothing is waiting: %v %v", ok, err)
	}
	if err := WriteRequest(dir, Request{ID: "r1", Code: "SECRET", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	request, ok, err := TakeRequest(dir)
	if err != nil || !ok || request.Code != "SECRET" {
		t.Fatalf("the request was not taken: %+v %v %v", request, ok, err)
	}
	if _, ok, _ := TakeRequest(dir); ok {
		t.Fatal("the request stayed after it was taken")
	}
}

func TestAStopIsApprovedOnlyByAProofThatVerifiesAndHasNotRunOut(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	now := time.Now()
	if Approved(dir, f.who, now) {
		t.Fatal("a stop is approved without any proof")
	}

	order := f.order("req-1", true, now)
	if err := WriteApproval(dir, Approval{Kind: KindOrder, Order: &order, Purge: true}); err != nil {
		t.Fatal(err)
	}
	if !Approved(dir, f.who, now.Add(time.Minute)) {
		t.Fatal("a removal order from the platform is not enough")
	}
	if Approved(dir, f.who, now.Add(time.Hour)) {
		t.Fatal("an order that ran out still approves a stop")
	}
	other := newFixture(t)
	if Approved(dir, other.who, now) {
		t.Fatal("an order signed for another platform key approves a stop")
	}

	// A file made by hand, or an order signed with another key, is no approval.
	forged := f.order("req-2", true, now)
	forged.Signature = other.order("req-2", true, now).Signature
	if err := WriteApproval(dir, Approval{Kind: KindOrder, Order: &forged, Purge: true}); err != nil {
		t.Fatal(err)
	}
	if Approved(dir, f.who, now) {
		t.Fatal("a forged order approves a stop")
	}

	revoked := f.revoked(now, now.Add(10*time.Minute))
	if err := WriteApproval(dir, Approval{Kind: KindRevoked, Revoked: &revoked, Purge: true}); err != nil {
		t.Fatal(err)
	}
	if !Approved(dir, f.who, now) {
		t.Fatal("a revoked message from the platform is not enough")
	}
}
