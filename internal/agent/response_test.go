package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/inventory"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/response"
)

// recordingResponder notes the orders that were carried out.
type recordingResponder struct {
	response.Unsupported
	mu      sync.Mutex
	blocked []string
}

func (r *recordingResponder) BlockIP(_ context.Context, target netip.Prefix, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blocked = append(r.blocked, target.String())
	return nil
}

// Supported: this machine can do all three.
func (r *recordingResponder) Supported() []string {
	return []string{response.PermLockAccount, response.PermKillSession, response.PermBlockIP}
}

func (r *recordingResponder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.blocked)
}

// responsePlatform can carry out orders.
type responsePlatform struct {
	fakePlatform
	responder response.Responder
}

func (p responsePlatform) Responder() response.Responder { return p.responder }
func (p responsePlatform) Accounts(context.Context) (inventory.Snapshot, error) {
	return inventory.Snapshot{Complete: true, Accounts: []inventory.Account{{ID: "1000", Name: "alice"}}}, nil
}

func signedOrder(g *fakeGateway, id, action string, params any, valid time.Duration) protocol.ActionOrder {
	raw, _ := json.Marshal(params)
	now := time.Now()
	order := protocol.ActionOrder{ID: id, Action: action, Params: raw, IssuedAt: now.UnixMilli(), ExpiresAt: now.Add(valid).UnixMilli()}
	text, _ := protocol.ActionOrderSignaturePayload(g.agentID, order)
	order.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(g.signKey, []byte(text)))
	return order
}

func sendOrder(g *fakeGateway, ctx context.Context, conn *websocket.Conn, order protocol.ActionOrder) {
	envelope, _ := protocol.NewEnvelope("action.order", order.ID, order)
	data, _ := json.Marshal(envelope)
	_ = conn.Write(ctx, websocket.MessageText, data)
}

func resultFor(t *testing.T, frames chan protocol.Envelope, id string) protocol.ActionResult {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case frame := <-frames:
			if frame.Type != "action.result" || frame.ID != id {
				continue
			}
			var result protocol.ActionResult
			if err := json.Unmarshal(frame.Payload, &result); err != nil {
				t.Fatal(err)
			}
			return result
		case <-timeout:
			t.Fatalf("no result for order %s", id)
		}
	}
}

// resultsFor collects the results of several orders. They are handled at the same time, so they
// can arrive in any order.
func resultsFor(t *testing.T, frames chan protocol.Envelope, ids ...string) map[string]protocol.ActionResult {
	t.Helper()
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	got := map[string]protocol.ActionResult{}
	timeout := time.After(10 * time.Second)
	for len(got) < len(ids) {
		select {
		case frame := <-frames:
			if frame.Type != "action.result" || !want[frame.ID] {
				continue
			}
			var result protocol.ActionResult
			if err := json.Unmarshal(frame.Payload, &result); err != nil {
				t.Fatal(err)
			}
			got[frame.ID] = result
		case <-timeout:
			t.Fatalf("results so far: %v, wanted %v", got, ids)
		}
	}
	return got
}

func TestHeartbeatSaysWhichActionsTheMachineAllows(t *testing.T) {
	for name, c := range map[string]struct {
		features []string
		allow    []string
		want     *[]string
	}{
		"the gateway does not know actions": {nil, []string{response.PermBlockIP}, nil},
		"nothing allowed":                   {[]string{protocol.FeatureResponse}, nil, &[]string{}},
		"two allowed":                       {[]string{protocol.FeatureResponse}, []string{response.PermBlockIP, response.PermKillSession}, &[]string{"kill_session", "block_ip"}},
	} {
		gateway := &fakeGateway{features: c.features}
		a, store := setup(t, gateway)
		a.Platform = responsePlatform{fakePlatform: fakePlatform{dir: store.Dir}, responder: &recordingResponder{}}
		a.modeForActions = func() string { return identity.ModeProd }
		if c.allow != nil {
			if err := response.SavePolicy(store.Dir, response.Policy{Allowed: c.allow}); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() { _ = a.Run(ctx) }()
		var beat protocol.Heartbeat
		_ = json.Unmarshal(waitFor(t, gateway.received, "heartbeat").Payload, &beat)
		cancel()
		a.running.Wait()
		switch {
		case c.want == nil && beat.Actions != nil:
			t.Errorf("%s: actions must not be sent: %v", name, *beat.Actions)
		case c.want != nil && (beat.Actions == nil || !equalLists(*beat.Actions, *c.want)):
			t.Errorf("%s: actions = %v, want %v", name, beat.Actions, *c.want)
		}
	}
}

func TestAMachineOnlyReportsWhatItCanDo(t *testing.T) {
	gateway := &fakeGateway{features: []string{protocol.FeatureResponse}}
	a, store := setup(t, gateway)
	// A platform that cannot do anything (an operating system without support yet).
	a.modeForActions = func() string { return identity.ModeProd }
	if err := response.SavePolicy(store.Dir, response.Policy{Allowed: response.Permissions}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	var beat protocol.Heartbeat
	_ = json.Unmarshal(waitFor(t, gateway.received, "heartbeat").Payload, &beat)
	if beat.Actions == nil || len(*beat.Actions) != 0 {
		t.Fatalf("a machine that cannot do an action must not report it as allowed: %v", beat.Actions)
	}
}

func equalLists(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestAnOrderIsCarriedOutAnswerAndRecorded(t *testing.T) {
	responder := &recordingResponder{}
	gateway := &fakeGateway{features: []string{protocol.FeatureResponse}}
	gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) {
		time.Sleep(300 * time.Millisecond)
		sendOrder(gateway, ctx, conn, signedOrder(gateway, "order-allowed", response.BlockIP, response.Params{IP: "203.0.113.9", Seconds: 600}, 5*time.Minute))
		sendOrder(gateway, ctx, conn, signedOrder(gateway, "order-unknown", "format_disk", struct{}{}, 5*time.Minute))
		forged := signedOrder(gateway, "order-forged", response.BlockIP, response.Params{IP: "203.0.113.10"}, 5*time.Minute)
		forged.Params = json.RawMessage(`{"ip":"203.0.113.11"}`)
		sendOrder(gateway, ctx, conn, forged)
		sendOrder(gateway, ctx, conn, signedOrder(gateway, "order-expired", response.BlockIP, response.Params{IP: "203.0.113.12"}, -time.Minute))
	}
	a, store := setup(t, gateway)
	a.Platform = responsePlatform{fakePlatform: fakePlatform{dir: store.Dir}, responder: responder}
	a.modeForActions = func() string { return identity.ModeProd }
	if err := response.SavePolicy(store.Dir, response.Policy{Allowed: []string{response.PermBlockIP}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	results := resultsFor(t, gateway.received, "order-allowed", "order-unknown", "order-forged", "order-expired")
	if got := results["order-allowed"]; got.State != response.StateDone || got.Code != response.CodeOK {
		t.Fatalf("allowed order: %+v", got)
	}
	if got := results["order-unknown"]; got.State != response.StateRefused || got.Code != response.CodeUnknown {
		t.Fatalf("unknown action: %+v", got)
	}
	if got := results["order-forged"]; got.State != response.StateRefused || got.Code != response.CodeSignature {
		t.Fatalf("forged order: %+v", got)
	}
	if got := results["order-expired"]; got.State != response.StateRefused || got.Code != response.CodeParams {
		t.Fatalf("expired order: %+v", got)
	}
	if responder.count() != 1 {
		t.Fatalf("only the one valid order may be carried out, got %d", responder.count())
	}
}

func TestAnAgentThatAllowsNothingRefusesEveryOrder(t *testing.T) {
	responder := &recordingResponder{}
	gateway := &fakeGateway{features: []string{protocol.FeatureResponse}}
	gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) {
		time.Sleep(300 * time.Millisecond)
		sendOrder(gateway, ctx, conn, signedOrder(gateway, "order-one", response.BlockIP, response.Params{IP: "203.0.113.9"}, 5*time.Minute))
	}
	a, store := setup(t, gateway)
	a.Platform = responsePlatform{fakePlatform: fakePlatform{dir: store.Dir}, responder: responder}
	a.modeForActions = func() string { return identity.ModeProd }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	if got := resultFor(t, gateway.received, "order-one"); got.State != response.StateRefused || got.Code != response.CodeNotAllowed {
		t.Fatalf("result: %+v", got)
	}
	if responder.count() != 0 {
		t.Fatal("nothing may be carried out when the machine allows nothing")
	}
}
