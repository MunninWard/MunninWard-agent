package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/isolation"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/response"
)

// stubNetwork is a pretend machine's network.
type stubNetwork struct {
	mu      sync.Mutex
	locked  bool
	gateway []netip.Addr
	port    int
	up      []string
}

func (n *stubNetwork) Lock(_ context.Context, gateway []netip.Addr, port int) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.locked, n.gateway, n.port = true, gateway, port
	return nil
}
func (n *stubNetwork) Unlock(context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.locked = false
	return nil
}
func (n *stubNetwork) Up(context.Context) ([]string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.up), nil
}
func (n *stubNetwork) Down(_ context.Context, names []string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.up = slices.DeleteFunc(n.up, func(name string) bool { return slices.Contains(names, name) })
	return nil
}
func (n *stubNetwork) Raise(_ context.Context, names []string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.up = append(n.up, names...)
	return nil
}
func (n *stubNetwork) state() (locked bool, up int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.locked, len(n.up)
}

type isolatingPlatform struct {
	responsePlatform
	network *stubNetwork
}

func (p isolatingPlatform) Network() isolation.Network { return p.network }

func TestAnIsolationOrderLocksAnswersAndThenCutsTheNetwork(t *testing.T) {
	network := &stubNetwork{up: []string{"eth0", "wlan0"}}
	gateway := &fakeGateway{features: []string{protocol.FeatureResponse}}
	gateway.afterAuth = func(ctx context.Context, conn *websocket.Conn) {
		time.Sleep(300 * time.Millisecond)
		sendOrder(gateway, ctx, conn, signedOrder(gateway, "order-isolate", response.Isolate, struct{}{}, 5*time.Minute))
	}
	a, store := setup(t, gateway)
	a.Platform = isolatingPlatform{responsePlatform{fakePlatform: fakePlatform{dir: store.Dir}, responder: response.Unsupported{}}, network}
	a.modeForActions = func() string { return identity.ModeProd }
	if err := response.SavePolicy(store.Dir, response.Policy{Allowed: []string{response.PermIsolate}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	if got := resultFor(t, gateway.received, "order-isolate"); got.State != response.StateDone || got.Code != response.CodeOK {
		t.Fatalf("result: %+v", got)
	}
	locked, _ := network.state()
	if !locked || network.port == 0 || len(network.gateway) == 0 {
		t.Fatalf("the firewall must be locked to the platform's gateway: %+v", network)
	}
	// The adapters go down a moment after the answer has been sent.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, up := network.state(); up == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the network adapters were not taken down")
		}
		time.Sleep(100 * time.Millisecond)
	}
	raw, err := os.ReadFile(filepath.Join(store.Dir, isolation.StateFile))
	if err != nil || !strings.Contains(string(raw), `"isolated":true`) {
		t.Fatalf("the isolation must be written to disk: %s %v", raw, err)
	}
}

func TestAMachineThatWasIsolatedStartsIsolatedAndSaysSo(t *testing.T) {
	network := &stubNetwork{up: []string{"eth0"}}
	gateway := &fakeGateway{features: []string{protocol.FeatureResponse}}
	a, store := setup(t, gateway)
	a.Platform = isolatingPlatform{responsePlatform{fakePlatform: fakePlatform{dir: store.Dir}, responder: response.Unsupported{}}, network}
	a.modeForActions = func() string { return identity.ModeProd }
	// The test gateway listens on a port of its own: that is what an isolated agent connects to.
	_, identityState, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(identityState.ConnectURL)
	if err != nil {
		t.Fatal(err)
	}
	state := `{"isolated":true,"since":"2026-12-15T10:00:00Z","gateway":["127.0.0.1"],"port":` + parsed.Port() + `}`
	if err := os.WriteFile(filepath.Join(store.Dir, isolation.StateFile), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	var beat protocol.Heartbeat
	_ = json.Unmarshal(waitFor(t, gateway.received, "heartbeat").Payload, &beat)
	if beat.Isolated == nil || !*beat.Isolated {
		t.Fatalf("the heartbeat must say that the machine is isolated: %+v", beat.Isolated)
	}
	if locked, _ := network.state(); !locked {
		t.Fatal("the firewall lock must be back before the agent connects")
	}
	if strconv.Itoa(network.port) != parsed.Port() {
		t.Fatalf("port = %d", network.port)
	}
}

func TestAMachineThatIsNotIsolatedSaysSo(t *testing.T) {
	gateway := &fakeGateway{features: []string{protocol.FeatureResponse}}
	a, store := setup(t, gateway)
	a.Platform = isolatingPlatform{responsePlatform{fakePlatform: fakePlatform{dir: store.Dir}, responder: response.Unsupported{}}, &stubNetwork{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	var beat protocol.Heartbeat
	_ = json.Unmarshal(waitFor(t, gateway.received, "heartbeat").Payload, &beat)
	if beat.Isolated == nil || *beat.Isolated {
		t.Fatalf("isolated = %v", beat.Isolated)
	}
}

func TestAnIsolatedAgentConnectsToTheAddressTheLockLetsThrough(t *testing.T) {
	a := &Agent{}
	a.isolation = &isolation.Controller{Dir: t.TempDir(), Network: &stubNetwork{}}
	if err := a.isolation.Open(); err != nil {
		t.Fatal(err)
	}
	if len(a.pinnedAddrs()) != 0 {
		t.Fatal("a machine that is not isolated connects the normal way")
	}
	if err := a.isolation.Begin(context.Background(), []netip.Addr{netip.MustParseAddr("198.51.100.20")}, 8443); err != nil {
		t.Fatal(err)
	}
	if pins := a.pinnedAddrs(); len(pins) != 1 || pins[0] != "198.51.100.20:8443" {
		t.Fatalf("an isolated machine must not depend on a name server: %v", pins)
	}
}
