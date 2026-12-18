package guard

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/removal"
)

type fakeService struct {
	state    ServiceState
	started  int
	repaired int
	failure  error
}

func (f *fakeService) State() (ServiceState, error) { return f.state, f.failure }
func (f *fakeService) Start() error {
	f.started++
	f.state.Running, f.state.Enabled = true, true
	return f.failure
}
func (f *fakeService) Repair(string) error {
	f.repaired++
	f.state = ServiceState{Present: true, Running: true, Enabled: true}
	return f.failure
}

type setup struct {
	store   identity.Store
	signing ed25519.PrivateKey
	who     removal.Identity
}

func newSetup(t *testing.T) setup {
	t.Helper()
	dir := t.TempDir()
	store := identity.Store{Dir: dir}
	_, agentKey, _ := ed25519.GenerateKey(rand.Reader)
	signPublic, signPrivate, _ := ed25519.GenerateKey(rand.Reader)
	state := identity.State{EnrolledAt: time.Now()}
	state.AgentID = "agent-1"
	state.OrganizationID, state.ProjectID = "org-1", "project-1"
	state.ConnectURL = "wss://agent.example.test/v1/connect"
	state.ProtocolVersion = 1
	state.ConfigSigningKey = base64.RawURLEncoding.EncodeToString(signPublic)
	if err := store.Save(agentKey, state); err != nil {
		t.Fatal(err)
	}
	return setup{store: store, signing: signPrivate, who: removal.Identity{
		AgentID: "agent-1", PublicKey: identity.PublicKey(agentKey), SigningKey: state.ConfigSigningKey,
	}}
}

func (s setup) approve(t *testing.T, now time.Time) {
	t.Helper()
	params, _ := json.Marshal(removal.Params{RequestID: "req-1", Purge: false})
	order := protocol.ActionOrder{ID: "order-12345678", Action: removal.ActionRemove, Params: params, IssuedAt: now.UnixMilli(), ExpiresAt: now.Add(5 * time.Minute).UnixMilli()}
	text, _ := protocol.ActionOrderSignaturePayload(s.who.AgentID, order)
	order.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.signing, []byte(text)))
	if err := removal.WriteApproval(s.store.Dir, removal.Approval{Kind: removal.KindOrder, Order: &order}); err != nil {
		t.Fatal(err)
	}
}

func TestARunningServiceIsLeftAlone(t *testing.T) {
	s, svc := newSetup(t), &fakeService{state: ServiceState{Present: true, Running: true, Enabled: true}}
	out, err := Pass(s.store, svc, "/bin/agent", time.Now())
	if err != nil || out.Alarm || out.Action != "" || svc.started != 0 {
		t.Fatalf("a running service was touched: %+v %v started=%d", out, err, svc.started)
	}
	if _, ok, _ := TakeMarker(s.store.Dir); ok {
		t.Fatal("a note was left for a running service")
	}
}

func TestAStoppedServiceIsStartedAndReportedWhenNobodyApprovedIt(t *testing.T) {
	now := time.Now()
	s, svc := newSetup(t), &fakeService{state: ServiceState{Present: true, Enabled: true}}
	out, err := Pass(s.store, svc, "/bin/agent", now)
	if err != nil || !out.Alarm || out.Action != "started" || svc.started != 1 {
		t.Fatalf("the stopped service was not started and reported: %+v %v", out, err)
	}
	marker, ok, err := TakeMarker(s.store.Dir)
	if err != nil || !ok || marker.How != HowStopped || marker.Count != 1 {
		t.Fatalf("no note was left: %+v %v %v", marker, ok, err)
	}
	if _, ok, _ := TakeMarker(s.store.Dir); ok {
		t.Fatal("the note was not removed when it was taken")
	}
}

func TestADisabledServiceIsEnabledAgainAndReported(t *testing.T) {
	s := newSetup(t)
	for name, state := range map[string]ServiceState{
		"stopped and disabled": {Present: true},
		"running but disabled": {Present: true, Running: true},
	} {
		svc := &fakeService{state: state}
		out, err := Pass(s.store, svc, "/bin/agent", time.Now())
		if err != nil || !out.Alarm || svc.started != 1 {
			t.Fatalf("%s: %+v %v", name, out, err)
		}
		marker, ok, _ := TakeMarker(s.store.Dir)
		if !ok || marker.How != HowDisabled {
			t.Fatalf("%s: wrong note %+v", name, marker)
		}
	}
}

func TestAServiceThatWasRemovedIsRegisteredAgain(t *testing.T) {
	s, svc := newSetup(t), &fakeService{}
	out, err := Pass(s.store, svc, "/bin/agent", time.Now())
	if err != nil || !out.Alarm || out.Action != "repaired" || svc.repaired != 1 {
		t.Fatalf("the removed service was not put back: %+v %v", out, err)
	}
	if marker, ok, _ := TakeMarker(s.store.Dir); !ok || marker.How != HowRemoved {
		t.Fatalf("wrong note %+v", marker)
	}
}

func TestAStopTheAgentExplainedIsNotAnAlarm(t *testing.T) {
	now := time.Now()
	for _, reason := range []string{"update", "system_shutdown"} {
		s, svc := newSetup(t), &fakeService{state: ServiceState{Present: true, Enabled: true}}
		if err := WriteLastStop(s.store.Dir, reason, now.Add(-30*time.Second)); err != nil {
			t.Fatal(err)
		}
		out, err := Pass(s.store, svc, "/bin/agent", now)
		if err != nil || out.Alarm || svc.started != 1 {
			t.Fatalf("%s: %+v %v started=%d", reason, out, err, svc.started)
		}
	}
	// A stop somebody made, or an old one, or one with no word from the agent at all, is an alarm.
	for name, write := range map[string]func(dir string) error{
		"service_stop": func(dir string) error { return WriteLastStop(dir, "service_stop", now.Add(-10*time.Second)) },
		"old update":   func(dir string) error { return WriteLastStop(dir, "update", now.Add(-time.Hour)) },
		"nothing":      func(string) error { return nil },
	} {
		s, svc := newSetup(t), &fakeService{state: ServiceState{Present: true, Enabled: true}}
		if err := write(s.store.Dir); err != nil {
			t.Fatal(err)
		}
		if out, err := Pass(s.store, svc, "/bin/agent", now); err != nil || !out.Alarm {
			t.Fatalf("%s was not an alarm: %+v %v", name, out, err)
		}
	}
}

func TestAnApprovedRemovalIsNotFoughtButAForgedOneIs(t *testing.T) {
	now := time.Now()
	s, svc := newSetup(t), &fakeService{state: ServiceState{Present: true, Enabled: true}}
	s.approve(t, now)
	out, err := Pass(s.store, svc, "/bin/agent", now.Add(time.Minute))
	if err != nil || out.Action != "skipped" || svc.started != 0 {
		t.Fatalf("an approved removal was fought: %+v %v", out, err)
	}
	// The approval runs out: the guard is back on duty.
	if out, _ := Pass(s.store, svc, "/bin/agent", now.Add(time.Hour)); !out.Alarm || svc.started != 1 {
		t.Fatalf("an old approval still shields a stop: %+v", out)
	}

	// Somebody writes a file of their own instead of a signed approval.
	other, svc2 := newSetup(t), &fakeService{state: ServiceState{Present: true, Enabled: true}}
	other.signing = s.signing
	other.approve(t, now)
	if out, _ := Pass(other.store, svc2, "/bin/agent", now); !out.Alarm || svc2.started != 1 {
		t.Fatalf("an approval signed with another key shields a stop: %+v", out)
	}
}

func TestThereIsNothingToKeepRunningWithoutAnIdentity(t *testing.T) {
	svc := &fakeService{state: ServiceState{Present: true}}
	out, err := Pass(identity.Store{Dir: t.TempDir()}, svc, "/bin/agent", time.Now())
	if err != nil || out.Action != "skipped" || svc.started != 0 {
		t.Fatalf("a machine without an agent was started: %+v %v", out, err)
	}
}

func TestAFailureToStartIsReportedAndStillLeavesTheNote(t *testing.T) {
	s := newSetup(t)
	svc := &fakeService{state: ServiceState{Present: true, Enabled: true}}
	broken := &brokenStart{fakeService: svc, err: errors.New("boom")}
	out, err := Pass(s.store, broken, "/bin/agent", time.Now())
	if err == nil || !out.Alarm {
		t.Fatalf("a failure to start was swallowed: %+v %v", out, err)
	}
	if _, ok, _ := TakeMarker(s.store.Dir); !ok {
		t.Fatal("the note was not left although the service could not be started")
	}
}

type brokenStart struct {
	*fakeService
	err error
}

func (b *brokenStart) Start() error { return b.err }

func TestNotesAreCountedUntilTheAgentTakesThem(t *testing.T) {
	dir := t.TempDir()
	first := time.Now().Add(-time.Minute)
	if err := RecordMarker(dir, HowStopped, "a", first); err != nil {
		t.Fatal(err)
	}
	if err := RecordMarker(dir, HowStopped, "b", first.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	marker, ok, err := TakeMarker(dir)
	if err != nil || !ok || marker.Count != 2 || marker.FirstAt.Sub(first) > time.Millisecond || marker.LastAt.Sub(first) < 29*time.Second {
		t.Fatalf("the note does not count the interventions: %+v %v %v", marker, ok, err)
	}
}

type splitService struct {
	fakeService
	relay        ServiceState
	relayStarted int
}

func (s *splitService) RelayState() (ServiceState, error) { return s.relay, nil }
func (s *splitService) StartRelay() error {
	s.relayStarted++
	s.relay.Running, s.relay.Enabled = true, true
	return nil
}

func TestAStoppedRelayIsStartedAgainWithoutAnAlarm(t *testing.T) {
	s := newSetup(t)
	svc := &splitService{
		fakeService: fakeService{state: ServiceState{Present: true, Running: true, Enabled: true}},
		relay:       ServiceState{Present: true, Running: false, Enabled: true},
	}
	outcome, err := Pass(s.store, svc, "/bin/agent", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The agent itself was never down: nobody stopped it, so there is no note about an unauthorized stop.
	if svc.relayStarted != 1 || outcome.Alarm || svc.started != 0 {
		t.Fatalf("relay started %d times, alarm %v, core started %d", svc.relayStarted, outcome.Alarm, svc.started)
	}
	if _, ok, _ := TakeMarker(s.store.Dir); ok {
		t.Fatal("a stopped relay left the note of a stopped agent")
	}
}

func TestARelayThatRunsOrIsNotThereIsLeftAlone(t *testing.T) {
	s := newSetup(t)
	running := &splitService{
		fakeService: fakeService{state: ServiceState{Present: true, Running: true, Enabled: true}},
		relay:       ServiceState{Present: true, Running: true, Enabled: true},
	}
	if _, err := Pass(s.store, running, "/bin/agent", time.Now()); err != nil || running.relayStarted != 0 {
		t.Fatalf("a running relay was started: %v", err)
	}
	whole := &splitService{
		fakeService: fakeService{state: ServiceState{Present: true, Running: true, Enabled: true}},
	}
	if _, err := Pass(s.store, whole, "/bin/agent", time.Now()); err != nil || whole.relayStarted != 0 {
		t.Fatalf("a machine that does not run split got a relay: %v", err)
	}
}
