package isolation

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
)

// fakeNetwork keeps the state of a pretend machine.
type fakeNetwork struct {
	mu       sync.Mutex
	locked   bool
	gateway  []netip.Addr
	port     int
	up       []string
	failLock error
	calls    []string
}

func (f *fakeNetwork) Lock(_ context.Context, gateway []netip.Addr, port int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failLock != nil {
		return f.failLock
	}
	f.locked, f.gateway, f.port = true, gateway, port
	f.calls = append(f.calls, "lock")
	return nil
}
func (f *fakeNetwork) Unlock(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.locked = false
	f.calls = append(f.calls, "unlock")
	return nil
}
func (f *fakeNetwork) Up(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.up), nil
}
func (f *fakeNetwork) Down(_ context.Context, names []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.up = slices.DeleteFunc(f.up, func(n string) bool { return slices.Contains(names, n) })
	f.calls = append(f.calls, "down")
	return nil
}
func (f *fakeNetwork) Raise(_ context.Context, names []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range names {
		if !slices.Contains(f.up, n) {
			f.up = append(f.up, n)
		}
	}
	f.calls = append(f.calls, "raise")
	return nil
}
func (f *fakeNetwork) isUp(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.up, name)
}
func (f *fakeNetwork) nothingUp() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.up) == 0
}

type events struct {
	mu         sync.Mutex
	list       []string
	bySeverity map[string]string
}

func (e *events) add(action, severity, _ string, _ map[string]any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, action)
	if e.bySeverity == nil {
		e.bySeverity = map[string]string{}
	}
	e.bySeverity[action] = severity
}
func (e *events) has(action string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Contains(e.list, action)
}

type rig struct {
	t       *testing.T
	dir     string
	now     time.Time
	network *fakeNetwork
	events  *events
	c       *Controller
	checkin time.Duration
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, dir: t.TempDir(), now: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC),
		network: &fakeNetwork{up: []string{"eth0", "wlan0"}}, events: &events{}}
	r.c = r.controller()
	return r
}

func (r *rig) controller() *Controller {
	c := &Controller{Dir: r.dir, Network: r.network, Logger: logging.Logger(), Event: r.events.add,
		Now: func() time.Time { return r.now }, Checkin: func() time.Duration { return r.checkin }}
	if err := c.Open(); err != nil {
		r.t.Logf("open: %v", err)
	}
	return c
}

func (r *rig) advance(d time.Duration) { r.now = r.now.Add(d); r.c.step(context.Background()) }

var gateway = []netip.Addr{netip.MustParseAddr("198.51.100.20")}

func TestIsolatingLocksFirstAndCutsEveryAdapterAfterTheAnswerHasLeft(t *testing.T) {
	r := newRig(t)
	if err := r.c.Begin(context.Background(), gateway, 443); err != nil {
		t.Fatal(err)
	}
	if !r.network.locked || r.network.port != 443 || r.network.gateway[0] != gateway[0] {
		t.Fatal("the firewall must be locked at once, to the gateway only")
	}
	if r.network.nothingUp() {
		t.Fatal("the adapters must stay up until the answer has been sent")
	}
	r.c.step(context.Background())
	if r.network.nothingUp() {
		t.Fatal("too early")
	}
	r.advance(cutDelay + time.Millisecond)
	if !r.network.nothingUp() {
		t.Fatalf("all adapters must be down, up: %v", r.network.up)
	}
	if !r.events.has("agent.isolation.cut") || !r.c.Isolated() {
		t.Fatal("the cut must be recorded")
	}
	raw, _ := os.ReadFile(filepath.Join(r.dir, StateFile))
	if !strings.Contains(string(raw), `"isolated":true`) || strings.Contains(string(raw), `"cutPending":true`) {
		t.Fatalf("state = %s", raw)
	}
}

func TestAnAdapterThatComesUpGetsAWindowAndIsClosedAgain(t *testing.T) {
	r := newRig(t)
	_ = r.c.Begin(context.Background(), gateway, 443)
	r.advance(cutDelay + time.Millisecond)

	r.network.Raise(context.Background(), []string{"eth0"})
	r.advance(time.Second)
	if !r.events.has("agent.isolation.network_up") {
		t.Fatal("an adapter that comes up must be reported")
	}
	r.advance(VerifyWindow - 5*time.Second)
	if !r.network.isUp("eth0") {
		t.Fatal("the adapter is left alone during the window, so that the agent can ask the platform")
	}
	r.advance(10 * time.Second)
	if !r.network.nothingUp() {
		t.Fatal("the adapter must be taken down when the window is over and the platform did not lift the isolation")
	}
	if !r.events.has("agent.isolation.closed_again") || r.events.bySeverity["agent.isolation.closed_again"] != "error" {
		t.Fatal("closing it again must be an error event")
	}
}

func TestTheAgentIsToldToReconnectWhenTheNetworkGoesDownOrComesUp(t *testing.T) {
	r := newRig(t)
	told := 0
	r.c.Changed = func() { told++ }
	if err := r.c.Begin(context.Background(), gateway, 443); err != nil {
		t.Fatal(err)
	}
	r.advance(cutDelay + time.Second)
	if told != 1 {
		t.Fatalf("after the cut: told %d times", told)
	}
	if err := r.network.Raise(context.Background(), []string{"eth0"}); err != nil {
		t.Fatal(err)
	}
	r.advance(time.Second)
	if told != 2 {
		t.Fatalf("when the window opens: told %d times", told)
	}
	r.advance(VerifyWindow + time.Second)
	if told != 3 {
		t.Fatalf("when the window closes: told %d times", told)
	}
}

func TestThePlatformIsolatingAgainClosesTheWindowAtOnce(t *testing.T) {
	r := newRig(t)
	_ = r.c.Begin(context.Background(), gateway, 443)
	r.advance(cutDelay + time.Millisecond)
	r.network.Raise(context.Background(), []string{"eth0"})
	r.advance(time.Second)

	// The platform's answer to the agent that connected: isolate (again).
	if err := r.c.Begin(context.Background(), gateway, 443); err != nil {
		t.Fatal(err)
	}
	r.advance(cutDelay + time.Millisecond)
	if !r.network.nothingUp() {
		t.Fatal("the adapter must go down again as soon as the platform says so")
	}
}

func TestReleaseBringsTheNetworkBackAndClearsTheState(t *testing.T) {
	r := newRig(t)
	_ = r.c.Begin(context.Background(), gateway, 443)
	r.advance(cutDelay + time.Millisecond)
	r.network.Raise(context.Background(), []string{"eth0"}) // someone brought one up
	r.advance(time.Second)

	if err := r.c.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.network.locked {
		t.Fatal("the firewall lock must be removed")
	}
	if !r.network.isUp("eth0") || !r.network.isUp("wlan0") {
		t.Fatalf("the adapters the agent took down must come back: %v", r.network.up)
	}
	if r.c.Isolated() {
		t.Fatal("the machine is no longer isolated")
	}
	r.advance(2 * VerifyWindow)
	if r.network.nothingUp() {
		t.Fatal("a released machine must not be cut again")
	}
	raw, _ := os.ReadFile(filepath.Join(r.dir, StateFile))
	if strings.Contains(string(raw), `"isolated":true`) {
		t.Fatalf("state = %s", raw)
	}
}

func TestReleasingAMachineThatIsNotIsolatedChangesNothing(t *testing.T) {
	r := newRig(t)
	if err := r.c.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.network.calls) != 0 {
		t.Fatalf("calls = %v", r.network.calls)
	}
}

func TestAfterARestartTheIsolationComesBackBeforeAnythingElse(t *testing.T) {
	r := newRig(t)
	_ = r.c.Begin(context.Background(), gateway, 443)
	r.advance(cutDelay + time.Millisecond)

	// The machine restarts: the firewall is empty and the adapters come up by themselves.
	r.network.locked = false
	r.network.up = []string{"eth0"}
	r.c = r.controller()
	if !r.c.Isolated() {
		t.Fatal("the isolation must survive a restart")
	}
	r.c.Resume(context.Background())
	if !r.network.locked || r.network.gateway[0] != gateway[0] || r.network.port != 443 {
		t.Fatal("the lock must be back before the agent connects")
	}
	// The adapter that came up gets the window so that a release reaches the machine; then it is cut.
	r.c.step(context.Background())
	if !r.network.isUp("eth0") {
		t.Fatal("the window must not cut at once")
	}
	r.advance(VerifyWindow + time.Second)
	if !r.network.nothingUp() {
		t.Fatal("the adapter must go down when the platform does not lift the isolation")
	}
}

func TestACutThatHadNotHappenedYetIsCarriedOutAtOnceAfterARestart(t *testing.T) {
	r := newRig(t)
	_ = r.c.Begin(context.Background(), gateway, 443) // never reaches the cut
	r.c = r.controller()
	r.c.Resume(context.Background())
	r.c.step(context.Background())
	if !r.network.nothingUp() {
		t.Fatal("a pending cut must not wait for a window")
	}
}

func TestADamagedStateKeepsTheMachineIsolated(t *testing.T) {
	r := newRig(t)
	if err := os.WriteFile(filepath.Join(r.dir, StateFile), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.c = r.controller()
	if !r.c.Isolated() {
		t.Fatal("a machine must never come back because a file could not be read")
	}
}

func TestIsolatingNeedsToKnowTheGatewayOrTheMachineCouldNeverBeReleased(t *testing.T) {
	r := newRig(t)
	if err := r.c.Begin(context.Background(), nil, 443); err == nil {
		t.Fatal("without the platform's address nothing may be locked")
	}
	if r.network.locked || !r.network.isUp("eth0") {
		t.Fatal("nothing may have changed")
	}
	// After an isolation the stored address is used when it is not known any more.
	_ = r.c.Begin(context.Background(), gateway, 443)
	if err := r.c.Begin(context.Background(), nil, 0); err != nil {
		t.Fatalf("the stored address must be reused: %v", err)
	}
	if r.network.port != 443 {
		t.Fatalf("port = %d", r.network.port)
	}
}

func TestAFailingLockDoesNotCutTheNetwork(t *testing.T) {
	r := newRig(t)
	r.network.failLock = os.ErrPermission
	if err := r.c.Begin(context.Background(), gateway, 443); err == nil {
		t.Fatal("a lock that failed must fail the order")
	}
	r.advance(time.Minute)
	if r.network.nothingUp() || r.c.Isolated() {
		t.Fatal("a machine that could not be locked must not be cut off")
	}
}

func TestACheckinAsksThePlatformAndThenClosesAgainWithoutAlarm(t *testing.T) {
	r := newRig(t)
	r.checkin = 15 * time.Minute
	_ = r.c.Begin(context.Background(), gateway, 443)
	r.advance(cutDelay + time.Millisecond)
	r.advance(10 * time.Minute)
	if !r.network.nothingUp() {
		t.Fatal("no check-in yet")
	}
	r.advance(6 * time.Minute)
	if !r.network.isUp("eth0") {
		t.Fatal("the machine must ask the platform when its owner chose check-ins")
	}
	r.advance(VerifyWindow + time.Second)
	if !r.network.nothingUp() {
		t.Fatal("the network must be closed after the check-in")
	}
	if r.events.has("agent.isolation.closed_again") {
		t.Fatal("a check-in that found the isolation still on is not an alarm")
	}
	if !r.events.has("agent.isolation.checkin") {
		t.Fatal("the check-in must be recorded")
	}
}

func TestWithoutCheckinsTheMachineNeverRaisesTheNetworkItself(t *testing.T) {
	r := newRig(t)
	_ = r.c.Begin(context.Background(), gateway, 443)
	r.advance(cutDelay + time.Millisecond)
	r.advance(24 * time.Hour)
	if !r.network.nothingUp() {
		t.Fatal("the network must stay down")
	}
}
