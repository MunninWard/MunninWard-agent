package response

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/inventory"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

const testAgent = "agent-1"

// fakeResponder records what it was asked to do.
type fakeResponder struct {
	mu        sync.Mutex
	calls     []string
	blocked   map[string]time.Time
	failNext  error
	protected []netip.Addr
}

func (f *fakeResponder) record(call string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	if f.failNext != nil {
		err := f.failNext
		f.failNext = nil
		return err
	}
	return nil
}
func (f *fakeResponder) LockAccount(_ context.Context, name string) (string, error) {
	return "was-active", f.record("lock " + name)
}
func (f *fakeResponder) UnlockAccount(_ context.Context, name, previous string) error {
	return f.record("unlock " + name + " " + previous)
}
func (f *fakeResponder) EndSession(_ context.Context, account, session string) error {
	return f.record("kill " + account + " " + session)
}
func (f *fakeResponder) BlockIP(_ context.Context, target netip.Prefix, until time.Time) error {
	if f.blocked == nil {
		f.blocked = map[string]time.Time{}
	}
	f.blocked[target.String()] = until
	return f.record("block " + target.String())
}
func (f *fakeResponder) UnblockIP(_ context.Context, target netip.Prefix) error {
	delete(f.blocked, target.String())
	return f.record("unblock " + target.String())
}
func (f *fakeResponder) ProtectedAddrs(context.Context) []netip.Addr { return f.protected }
func (f *fakeResponder) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type harness struct {
	t         *testing.T
	dir       string
	pub       string
	priv      ed25519.PrivateKey
	now       time.Time
	responder *fakeResponder
	executor  *Executor
	snapshot  inventory.Snapshot
	mode      string
	policy    Policy
	counter   int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{
		t: t, dir: t.TempDir(), priv: priv, pub: base64.RawURLEncoding.EncodeToString(pub),
		now: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC), responder: &fakeResponder{}, mode: identity.ModeProd,
	}
	h.snapshot = inventory.Snapshot{
		Complete: true,
		Accounts: []inventory.Account{
			{ID: "0", Name: "root", Admin: true},
			{ID: "1000", Name: "alice", Admin: true},
			{ID: "1001", Name: "bob"},
			{ID: "1002", Name: "carol", Admin: true},
			{ID: "1003", Name: "svc-agent"},
			{ID: "998", Name: "muninnward"},
		},
		Sessions: []inventory.Session{{User: "bob", ID: "pts/0", Kind: inventory.SessionSSH, From: "198.51.100.7", State: inventory.SessionActive}},
	}
	h.executor = &Executor{
		Dir:       h.dir,
		Policy:    func() Policy { return h.policy },
		Mode:      func() string { return h.mode },
		Verifier:  Verifier{AgentID: testAgent, SigningKey: func() string { return h.pub }, Now: func() time.Time { return h.now }},
		Responder: h.responder,
		Accounts:  func(context.Context) (inventory.Snapshot, error) { return h.snapshot, nil },
		Self:      "svc-agent",
		Now:       func() time.Time { return h.now },
		Logger:    logging.Logger(),
	}
	if err := h.executor.Open(); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) allow(names ...string) {
	h.t.Helper()
	h.policy = NewPolicy(names, 0)
}

// order builds a signed order valid for five minutes.
func (h *harness) order(action string, params any) protocol.ActionOrder {
	h.t.Helper()
	h.counter++
	raw, err := json.Marshal(params)
	if err != nil {
		h.t.Fatal(err)
	}
	order := protocol.ActionOrder{
		ID: fmt.Sprintf("order-%04d", h.counter), Action: action, Params: raw,
		IssuedAt: h.now.UnixMilli(), ExpiresAt: h.now.Add(5 * time.Minute).UnixMilli(),
	}
	h.sign(&order)
	return order
}

func (h *harness) sign(order *protocol.ActionOrder) {
	text, err := protocol.ActionOrderSignaturePayload(testAgent, *order)
	if err != nil {
		h.t.Fatal(err)
	}
	order.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(h.priv, []byte(text)))
}

func (h *harness) run(action string, params any) protocol.ActionResult {
	return h.executor.Handle(context.Background(), h.order(action, params))
}

func expect(t *testing.T, got protocol.ActionResult, state, code string) {
	t.Helper()
	if got.State != state || got.Code != code {
		t.Fatalf("result = %s/%s, want %s/%s", got.State, got.Code, state, code)
	}
}

func TestNothingIsAllowedUntilTheOwnerSaysSo(t *testing.T) {
	h := newHarness(t)
	expect(t, h.run(KillSession, Params{Account: "bob", Session: "pts/0"}), StateRefused, CodeNotAllowed)
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.9"}), StateRefused, CodeNotAllowed)
	if h.responder.count() != 0 {
		t.Fatal("nothing may be carried out without permission")
	}
	h.allow(PermKillSession)
	expect(t, h.run(KillSession, Params{Account: "bob", Session: "pts/0"}), StateDone, CodeOK)
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.9"}), StateRefused, CodeNotAllowed)
}

func TestADevAgentCarriesOutOrdersLikeAnyOther(t *testing.T) {
	h := newHarness(t)
	h.allow(Permissions...)
	h.mode = identity.ModeDev
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.9"}), StateDone, CodeOK)
	if allowed := h.executor.Allowed(); len(allowed) == 0 {
		t.Fatal("a dev agent reports what it allows, like any other")
	}
}

func TestADevAgentStillRefusesAnUnsignedOrder(t *testing.T) {
	h := newHarness(t)
	h.allow(Permissions...)
	h.mode = identity.ModeDev
	forged := h.order(BlockIP, Params{IP: "203.0.113.9"})
	forged.Params = json.RawMessage(`{"ip":"203.0.113.10"}`)
	expect(t, h.executor.Handle(context.Background(), forged), StateRefused, CodeSignature)
}

func TestOrdersMustBeSignedByThePinnedKeyAndBeCurrent(t *testing.T) {
	h := newHarness(t)
	h.allow(Permissions...)

	forged := h.order(BlockIP, Params{IP: "203.0.113.9"})
	forged.Params = json.RawMessage(`{"ip":"203.0.113.10"}`) // changed after signing
	expect(t, h.executor.Handle(context.Background(), forged), StateRefused, CodeSignature)

	otherAgent := h.order(BlockIP, Params{IP: "203.0.113.9"})
	text, _ := protocol.ActionOrderSignaturePayload("another-agent", otherAgent)
	otherAgent.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(h.priv, []byte(text)))
	expect(t, h.executor.Handle(context.Background(), otherAgent), StateRefused, CodeSignature)

	old := h.order(BlockIP, Params{IP: "203.0.113.9"})
	h.now = h.now.Add(6 * time.Minute)
	expect(t, h.executor.Handle(context.Background(), old), StateRefused, CodeExpired)

	long := h.order(BlockIP, Params{IP: "203.0.113.9"})
	long.ExpiresAt = h.now.Add(time.Hour).UnixMilli()
	h.sign(&long)
	expect(t, h.executor.Handle(context.Background(), long), StateRefused, CodeParams)

	future := h.order(BlockIP, Params{IP: "203.0.113.9"})
	future.IssuedAt, future.ExpiresAt = h.now.Add(10*time.Minute).UnixMilli(), h.now.Add(15*time.Minute).UnixMilli()
	h.sign(&future)
	expect(t, h.executor.Handle(context.Background(), future), StateRefused, CodeParams)

	if h.responder.count() != 0 {
		t.Fatal("no refused order may be carried out")
	}
}

func TestAnOrderIsCarriedOutOnceAndAnswersTheSameAgain(t *testing.T) {
	h := newHarness(t)
	h.allow(PermBlockIP)
	order := h.order(BlockIP, Params{IP: "203.0.113.9", Seconds: 3600})
	expect(t, h.executor.Handle(context.Background(), order), StateDone, CodeOK)
	expect(t, h.executor.Handle(context.Background(), order), StateDone, CodeOK)
	if h.responder.count() != 1 {
		t.Fatalf("the order was carried out %d times", h.responder.count())
	}
	// Also after a restart: the state is on disk.
	again := &Executor{Dir: h.dir, Mode: h.executor.Mode, Verifier: h.executor.Verifier, Responder: h.responder,
		Accounts: h.executor.Accounts, Now: h.executor.Now, Logger: h.executor.Logger}
	if err := again.Open(); err != nil {
		t.Fatal(err)
	}
	expect(t, again.Handle(context.Background(), order), StateDone, CodeOK)
	if h.responder.count() != 1 {
		t.Fatal("a restarted agent carried out the same order again")
	}
}

func TestAGuardedRefusalIsRememberedToo(t *testing.T) {
	h := newHarness(t)
	h.allow(PermLockAccount)
	order := h.order(LockAccount, Params{Account: "root"})
	expect(t, h.executor.Handle(context.Background(), order), StateRefused, CodeProtected)
	expect(t, h.executor.Handle(context.Background(), order), StateRefused, CodeProtected)
}

func TestLockingAccounts(t *testing.T) {
	h := newHarness(t)
	h.allow(PermLockAccount)

	expect(t, h.run(LockAccount, Params{Account: "root"}), StateRefused, CodeProtected)
	expect(t, h.run(LockAccount, Params{Account: "svc-agent"}), StateRefused, CodeProtected)
	// The relay of the split agent holds the connection to the platform: it is never locked.
	expect(t, h.run(LockAccount, Params{Account: "muninnward"}), StateRefused, CodeProtected)
	expect(t, h.run(LockAccount, Params{Account: "nobody-here"}), StateRefused, CodeNotFound)
	expect(t, h.run(UnlockAccount, Params{Account: "bob"}), StateRefused, CodeNotOurs)
	if h.responder.count() != 0 {
		t.Fatal("a refused order was carried out")
	}

	expect(t, h.run(LockAccount, Params{Account: "bob"}), StateDone, CodeOK)
	if got := h.responder.calls[0]; got != "lock bob" {
		t.Fatalf("call = %q", got)
	}
	expect(t, h.run(UnlockAccount, Params{Account: "bob"}), StateDone, CodeOK)
	if got := h.responder.calls[1]; got != "unlock bob was-active" {
		t.Fatalf("the agent must hand back what it kept, got %q", got)
	}
	// Only what the agent locked can be unlocked.
	expect(t, h.run(UnlockAccount, Params{Account: "bob"}), StateRefused, CodeNotOurs)
}

func TestTheLastActiveAdministratorIsNeverLocked(t *testing.T) {
	h := newHarness(t)
	h.allow(PermLockAccount)
	expect(t, h.run(LockAccount, Params{Account: "alice"}), StateDone, CodeOK) // carol is left
	// root counts as an administrator that can sign in, so carol is not the last one yet.
	h.snapshot.Accounts[1].Disabled = true
	h.snapshot.Accounts[0].Disabled = true
	expect(t, h.run(LockAccount, Params{Account: "carol"}), StateRefused, CodeLastAdmin)
}

func TestAnAlreadyDisabledAccountIsLeftAlone(t *testing.T) {
	h := newHarness(t)
	h.allow(PermLockAccount)
	h.snapshot.Accounts[2].Disabled = true
	expect(t, h.run(LockAccount, Params{Account: "bob"}), StateDone, CodeUnchanged)
	if h.responder.count() != 0 {
		t.Fatal("nothing should be changed on an account that is already disabled")
	}
	expect(t, h.run(UnlockAccount, Params{Account: "bob"}), StateRefused, CodeNotOurs)
}

func TestEndingASessionNeedsTheSessionToExist(t *testing.T) {
	h := newHarness(t)
	h.allow(PermKillSession)
	expect(t, h.run(KillSession, Params{Account: "bob", Session: "pts/9"}), StateRefused, CodeNotFound)
	expect(t, h.run(KillSession, Params{Account: "alice", Session: "pts/0"}), StateRefused, CodeNotFound)
	h.snapshot.Sessions = nil
	expect(t, h.run(KillSession, Params{Account: "bob", Session: "pts/0"}), StateRefused, CodeCannotVerify)
	h.snapshot.Sessions = []inventory.Session{{User: "bob", ID: "pts/0"}}
	expect(t, h.run(KillSession, Params{Account: "bob", Session: "pts/0"}), StateDone, CodeOK)
	if h.responder.calls[len(h.responder.calls)-1] != "kill bob pts/0" {
		t.Fatalf("calls = %v", h.responder.calls)
	}
}

func TestBlockingAndChangingAndLiftingABlock(t *testing.T) {
	h := newHarness(t)
	h.allow(PermBlockIP)
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.9", Seconds: 3600}), StateDone, CodeOK)
	if until := h.responder.blocked["203.0.113.9/32"]; !until.Equal(h.now.Add(time.Hour)) {
		t.Fatalf("until = %v", until)
	}
	// The same address again changes the end; no seconds means until it is lifted.
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.9"}), StateDone, CodeOK)
	if until := h.responder.blocked["203.0.113.9/32"]; !until.IsZero() {
		t.Fatalf("a block without a time stays until it is lifted, got %v", until)
	}
	expect(t, h.run(UnblockIP, Params{IP: "203.0.113.9"}), StateDone, CodeOK)
	expect(t, h.run(UnblockIP, Params{IP: "203.0.113.9"}), StateRefused, CodeNotOurs)
	expect(t, h.run(UnblockIP, Params{IP: "203.0.113.77"}), StateRefused, CodeNotOurs)
}

func TestWhatMustNeverBeBlocked(t *testing.T) {
	h := newHarness(t)
	h.allow(PermBlockIP)
	h.responder.protected = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	h.executor.Protected = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("198.51.100.20")} }

	expect(t, h.run(BlockIP, Params{IP: "127.0.0.1"}), StateRefused, CodeProtected)
	expect(t, h.run(BlockIP, Params{IP: "::1"}), StateRefused, CodeProtected)
	expect(t, h.run(BlockIP, Params{IP: "0.0.0.0"}), StateRefused, CodeProtected)
	expect(t, h.run(BlockIP, Params{IP: "169.254.1.1"}), StateRefused, CodeProtected)
	expect(t, h.run(BlockIP, Params{IP: "224.0.0.1"}), StateRefused, CodeProtected)
	expect(t, h.run(BlockIP, Params{IP: "10.0.0.0/8"}), StateRefused, CodeTooWide)
	expect(t, h.run(BlockIP, Params{IP: "2001:db8::/32"}), StateRefused, CodeTooWide)
	expect(t, h.run(BlockIP, Params{IP: "0.0.0.0/0"}), StateRefused, CodeProtected)
	expect(t, h.run(BlockIP, Params{IP: "192.0.2.1"}), StateRefused, CodeOwnAddress)
	expect(t, h.run(BlockIP, Params{IP: "198.51.100.0/24"}), StateRefused, CodeOwnAddress) // covers the gateway
	expect(t, h.run(BlockIP, Params{IP: "::ffff:192.0.2.1"}), StateRefused, CodeOwnAddress)
	if h.responder.count() != 0 {
		t.Fatalf("nothing may be blocked: %v", h.responder.calls)
	}
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.0/24", Seconds: 600}), StateDone, CodeOK)
}

func TestParametersAreChecked(t *testing.T) {
	h := newHarness(t)
	h.allow(Permissions...)
	cases := []struct {
		action string
		params string
	}{
		{BlockIP, `{"ip":"not an address"}`},
		{BlockIP, `{"ip":"203.0.113.9","seconds":5}`},
		{BlockIP, `{"ip":"203.0.113.9","seconds":99999999999}`},
		{BlockIP, `{"ip":"203.0.113.9","account":"bob"}`},
		{BlockIP, `{"ip":"203.0.113.9","extra":1}`},
		{BlockIP, `{"ip":"203.0.113.9"} {"ip":"203.0.113.10"}`},
		{LockAccount, `{"account":""}`},
		{LockAccount, `{"account":"bob\u0000x"}`},
		{LockAccount, `{"account":"bob","ip":"203.0.113.9"}`},
		{KillSession, `{"account":"bob"}`},
		{UnblockIP, `{"ip":"203.0.113.9","seconds":60}`},
	}
	for _, c := range cases {
		order := h.order(c.action, nil)
		order.Params = json.RawMessage(c.params)
		h.sign(&order)
		got := h.executor.Handle(context.Background(), order)
		if got.State != StateRefused || got.Code != CodeParams {
			t.Errorf("%s %s = %s/%s, want refused/bad_params", c.action, c.params, got.State, got.Code)
		}
	}
	unknown := h.order("format_disk", map[string]string{})
	expect(t, h.executor.Handle(context.Background(), unknown), StateRefused, CodeUnknown)
	if h.responder.count() != 0 {
		t.Fatal("nothing may be carried out for bad parameters")
	}
}

func TestTooManyOrdersAreRefused(t *testing.T) {
	h := newHarness(t)
	h.allow(PermBlockIP)
	for i := 0; i < maxPerWindow; i++ {
		expect(t, h.run(BlockIP, Params{IP: fmt.Sprintf("203.0.113.%d", i+1)}), StateDone, CodeOK)
	}
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.99"}), StateRefused, CodeRateLimited)
	h.now = h.now.Add(window + time.Minute)
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.99"}), StateDone, CodeOK)
}

func TestAFailingActionIsReportedAsFailedAndNotRemembered(t *testing.T) {
	h := newHarness(t)
	h.allow(PermBlockIP)
	h.responder.failNext = errors.New("nft: boom")
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.9"}), StateFailed, CodeFailed)
	if _, tracked := h.executor.state.Blocked["203.0.113.9/32"]; tracked {
		t.Fatal("a block that failed must not be tracked")
	}
	h.responder.failNext = ErrUnsupported
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.10"}), StateRefused, CodeUnsupported)
}

type fakeIsolation struct {
	isolated bool
	begun    int
	released int
	gateway  []netip.Addr
	port     int
}

func (f *fakeIsolation) Begin(_ context.Context, gateway []netip.Addr, port int) error {
	f.begun++
	f.isolated, f.gateway, f.port = true, gateway, port
	return nil
}
func (f *fakeIsolation) Release(context.Context) error { f.released++; f.isolated = false; return nil }
func (f *fakeIsolation) Isolated() bool                { return f.isolated }

func TestIsolatingAndReleasing(t *testing.T) {
	h := newHarness(t)
	h.allow(PermIsolate)
	// Without isolation support in the operating system the order is refused.
	expect(t, h.run(Isolate, struct{}{}), StateRefused, CodeUnsupported)

	iso := &fakeIsolation{}
	h.executor.Isolation = iso
	h.executor.Gateway = func() ([]netip.Addr, int) { return []netip.Addr{netip.MustParseAddr("198.51.100.20")}, 443 }
	expect(t, h.run(Isolate, struct{}{}), StateDone, CodeOK)
	if !iso.isolated || iso.port != 443 || len(iso.gateway) != 1 {
		t.Fatalf("isolation = %+v", iso)
	}
	// The platform orders it again when an isolated machine connects: the network is cut again.
	expect(t, h.run(Isolate, struct{}{}), StateDone, CodeOK)
	if iso.begun != 2 {
		t.Fatalf("begun = %d", iso.begun)
	}
	expect(t, h.run(Release, struct{}{}), StateDone, CodeOK)
	if iso.isolated || iso.released != 1 {
		t.Fatalf("isolation = %+v", iso)
	}
	// A machine that is not isolated is left as it is.
	expect(t, h.run(Release, struct{}{}), StateDone, CodeUnchanged)
	if iso.released != 1 {
		t.Fatal("nothing to release")
	}
	// Without the platform's address the machine is not isolated: it could never be released.
	h.executor.Gateway = func() ([]netip.Addr, int) { return nil, 0 }
	expect(t, h.run(Isolate, struct{}{}), StateRefused, CodeNoGateway)
	if iso.isolated {
		t.Fatal("must not isolate without a gateway")
	}
}

func TestIsolationNeedsItsOwnPermission(t *testing.T) {
	h := newHarness(t)
	h.executor.Isolation = &fakeIsolation{}
	h.allow(PermBlockIP, PermKillSession, PermLockAccount)
	expect(t, h.run(Isolate, struct{}{}), StateRefused, CodeNotAllowed)
	expect(t, h.run(Release, struct{}{}), StateRefused, CodeNotAllowed)
}

func TestIsolationHasNoParameters(t *testing.T) {
	h := newHarness(t)
	h.allow(PermIsolate)
	h.executor.Isolation = &fakeIsolation{}
	expect(t, h.run(Isolate, Params{IP: "203.0.113.9"}), StateRefused, CodeParams)
}

func TestRestoreAndSweepBlocks(t *testing.T) {
	h := newHarness(t)
	h.allow(PermBlockIP)
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.9", Seconds: 600}), StateDone, CodeOK)
	expect(t, h.run(BlockIP, Params{IP: "203.0.113.10"}), StateDone, CodeOK)

	// A restart that finds the rules gone puts both back.
	h.responder.blocked = map[string]time.Time{}
	h.executor.Restore(context.Background())
	if len(h.responder.blocked) != 2 {
		t.Fatalf("restored = %v", h.responder.blocked)
	}
	// When the time has passed the finite block ends and the other stays.
	h.now = h.now.Add(11 * time.Minute)
	h.executor.Sweep(context.Background())
	if _, still := h.responder.blocked["203.0.113.9/32"]; still {
		t.Fatal("the block that ended must be lifted")
	}
	if _, still := h.responder.blocked["203.0.113.10/32"]; !still {
		t.Fatal("the block without an end must stay")
	}
	if len(h.executor.state.Blocked) != 1 {
		t.Fatalf("state = %v", h.executor.state.Blocked)
	}
}

func TestThePolicyComesFromTheConfiguration(t *testing.T) {
	policy := NewPolicy([]string{"block_ip", "format_disk", "kill_session"}, 100000)
	if got := strings.Join(policy.Allowed, ","); got != "kill_session,block_ip" {
		t.Fatalf("only known permissions are kept: %s", got)
	}
	if policy.Checkin() != MaxCheckin {
		t.Fatalf("checkin = %v", policy.Checkin())
	}
	if NewPolicy(nil, -5).Checkin() != 0 {
		t.Fatal("a negative check-in means never")
	}
	if got := strings.Join(AllowAll().Allowed, ","); got != strings.Join(Permissions, ",") {
		t.Fatalf("with nothing set every order is allowed: %s", got)
	}
}

func TestWithoutAPolicySourceNothingIsAccepted(t *testing.T) {
	h := newHarness(t)
	h.executor.Policy = nil
	result := h.run(BlockIP, Params{IP: "203.0.113.9"})
	if result.State != StateRefused || result.Code != CodeNotAllowed {
		t.Fatalf("result = %+v", result)
	}
	if got := h.executor.Allowed(); len(got) != 0 {
		t.Fatalf("allowed = %v", got)
	}
}

func TestTheCLIOnlyShowsAndNeverSets(t *testing.T) {
	var out strings.Builder
	for _, command := range [][]string{{"allow", "isolate"}, {"deny", "all"}} {
		if err := RunCLI(identity.ModeProd, command, &out, Hooks{}); !errors.Is(err, ErrSetInPlatform) {
			t.Fatalf("%v must be refused: %v", command, err)
		}
	}
	if err := RunCLI(identity.ModeProd, []string{"reboot"}, &out, Hooks{}); err == nil {
		t.Fatal("an unknown command must be refused")
	}
	hooks := Hooks{Current: func() (Policy, bool, error) { return NewPolicy([]string{"block_ip", "isolate"}, 30), true, nil }}
	out.Reset()
	if err := RunCLI(identity.ModeProd, []string{"status"}, &out, hooks); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"block_ip, isolate", "every 30m0s"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("status = %q, missing %q", out.String(), want)
		}
	}
	out.Reset()
	if err := RunCLI(identity.ModeDev, []string{"status"}, &out, Hooks{}); err != nil || !strings.Contains(out.String(), "dev mode") {
		t.Fatalf("status = %q %v", out.String(), err)
	}
	out.Reset()
	none := Hooks{Current: func() (Policy, bool, error) { return Policy{}, false, nil }}
	if err := RunCLI(identity.ModeProd, nil, &out, none); err != nil || !strings.Contains(out.String(), "No configuration from the platform yet") {
		t.Fatalf("status without a configuration = %q %v", out.String(), err)
	}
}

func TestTheLocalLogNeverNamesTheTarget(t *testing.T) {
	h := newHarness(t)
	h.allow(PermBlockIP, PermLockAccount)
	h.run(BlockIP, Params{IP: "203.0.113.9"})
	h.run(LockAccount, Params{Account: "bob"})
	raw, err := os.ReadFile(filepath.Join(h.dir, logFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"203.0.113.9", "bob"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("the action log names %q: %s", secret, raw)
		}
	}
	if lines := strings.Count(string(raw), "\n"); lines != 2 {
		t.Fatalf("log lines = %d", lines)
	}
}
