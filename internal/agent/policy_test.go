package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"crypto/ed25519"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/config"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/response"
)

func TestAConfigurationWithoutAResponseSettingAllowsEveryOrder(t *testing.T) {
	if got := policyOf(config.Default()); len(got.Allowed) != len(response.Permissions) || got.Checkin() != 0 {
		t.Fatalf("policy = %+v", got)
	}
	cfg := config.Default()
	cfg.Response = &config.Response{Allowed: []string{"block_ip", "format_disk"}, CheckinMinutes: 45}
	got := policyOf(cfg)
	if len(got.Allowed) != 1 || got.Allowed[0] != response.PermBlockIP || got.Checkin() != 45*time.Minute {
		t.Fatalf("policy = %+v", got)
	}
	cfg.Response = &config.Response{}
	if got := policyOf(cfg); len(got.Allowed) != 0 {
		t.Fatalf("an empty list allows nothing: %+v", got)
	}
}

// What the platform sets in the configuration decides which orders are carried out, and a later
// configuration changes it at once.
func TestThePlatformSetsWhichOrdersTheMachineAccepts(t *testing.T) {
	responder := &recordingResponder{}
	gateway := &fakeGateway{
		features:     []string{protocol.FeatureResponse},
		responseJSON: `,"response":{"allowed":["block_ip"],"checkinMinutes":0}`,
	}
	gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) {
		time.Sleep(300 * time.Millisecond)
		sendOrder(gateway, ctx, conn, signedOrder(gateway, "order-lock", response.LockAccount, response.Params{Account: "alice"}, 5*time.Minute))
		sendOrder(gateway, ctx, conn, signedOrder(gateway, "order-block", response.BlockIP, response.Params{IP: "203.0.113.9", Seconds: 600}, 5*time.Minute))
	}
	a, store := setup(t, gateway)
	a.Platform = responsePlatform{fakePlatform: fakePlatform{dir: store.Dir}, responder: responder}
	a.modeForActions = func() string { return identity.ModeProd }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	results := resultsFor(t, gateway.received, "order-lock", "order-block")
	if got := results["order-lock"]; got.State != response.StateRefused || got.Code != response.CodeNotAllowed {
		t.Fatalf("an order the platform did not allow must be refused: %+v", got)
	}
	if got := results["order-block"]; got.State != response.StateDone {
		t.Fatalf("an allowed order must be carried out: %+v", got)
	}
}

func TestTheCachedConfigurationGivesThePolicyForStatus(t *testing.T) {
	gateway := &fakeGateway{responseJSON: `,"response":{"allowed":["isolate","kill_session"],"checkinMinutes":120}`}
	a, store := setup(t, gateway)
	_, state, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := CachedPolicy(store, state); err != nil || found {
		t.Fatalf("no cache yet: found=%v err=%v", found, err)
	}
	raw := json.RawMessage(`{"schemaVersion":1,"reporting":{"metricsIntervalSec":60,"heartbeatIntervalSec":30},"monitoring":{"cpu":{"enabled":true,"threshold":75,"durationSec":60,"cooldownSec":900}}` + gateway.responseJSON + `}`)
	text, _ := protocol.ConfigSignaturePayload(gateway.agentID, 3, raw)
	signed := config.Signed{Version: 3, Raw: raw, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(gateway.signKey, []byte(text)))}
	encoded, _ := json.Marshal(signed)
	if err := store.WriteFile(configCacheFile, encoded); err != nil {
		t.Fatal(err)
	}
	policy, found, err := CachedPolicy(store, state)
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if !policy.Allows(response.PermIsolate) || !policy.Allows(response.PermKillSession) || policy.Allows(response.PermBlockIP) || policy.Checkin() != 2*time.Hour {
		t.Fatalf("policy = %+v", policy)
	}
	// A cache somebody changed is not believed.
	signed.Raw = json.RawMessage(`{"schemaVersion":1,"reporting":{"metricsIntervalSec":60,"heartbeatIntervalSec":30},"monitoring":{"cpu":{"enabled":true,"threshold":75,"durationSec":60,"cooldownSec":900}},"response":{"allowed":["lock_account"],"checkinMinutes":0}}`)
	encoded, _ = json.Marshal(signed)
	if err := store.WriteFile(configCacheFile, encoded); err != nil {
		t.Fatal(err)
	}
	if _, found, err := CachedPolicy(store, state); err == nil || found || !errors.Is(err, config.ErrBadSignature) {
		t.Fatalf("a changed cache must be refused: found=%v err=%v", found, err)
	}
	_ = a
}

// earlyLockPlatform records the firewall lock that comes back at boot.
type earlyLockPlatform struct {
	responsePlatform
	mu    *sync.Mutex
	calls *[]string
}

func (p earlyLockPlatform) InstallEarlyLock(string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	*p.calls = append(*p.calls, "install")
	return nil
}

func (p earlyLockPlatform) RemoveEarlyLock() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	*p.calls = append(*p.calls, "remove")
	return nil
}

func TestTheBootTimeFirewallLockFollowsWhetherIsolationIsAllowed(t *testing.T) {
	var (
		mu    sync.Mutex
		calls []string
		allow = []string{response.PermIsolate}
	)
	gateway := &fakeGateway{}
	a, store := setup(t, gateway)
	a.Platform = earlyLockPlatform{responsePlatform{fakePlatform: fakePlatform{dir: store.Dir}, responder: response.Unsupported{}}, &mu, &calls}
	a.modeForActions = func() string { return identity.ModeProd }
	a.policyOverride = func() response.Policy { return response.NewPolicy(allow, 0) }
	a.responder = &response.Executor{Mode: a.modeForActions}
	seen := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), calls...)
	}
	a.syncEarlyLock()
	a.syncEarlyLock() // nothing changed: nothing is done again
	if got := seen(); len(got) != 1 || got[0] != "install" {
		t.Fatalf("calls = %v", got)
	}
	mu.Lock()
	allow = nil
	mu.Unlock()
	a.syncEarlyLock()
	if got := seen(); len(got) != 2 || got[1] != "remove" {
		t.Fatalf("calls = %v", got)
	}
	// A dev agent isolates like any other, so it installs the lock too.
	mu.Lock()
	allow = []string{response.PermIsolate}
	mu.Unlock()
	a.modeForActions = func() string { return identity.ModeDev }
	a.responder = &response.Executor{Mode: a.modeForActions}
	a.syncEarlyLock()
	if got := seen(); len(got) != 3 || got[2] != "install" {
		t.Fatalf("a dev agent installs the lock as well: %v", got)
	}
}
