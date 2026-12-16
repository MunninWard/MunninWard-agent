// Package isolation cuts a machine off from the network when the platform orders it, and keeps
// it cut.
//
// Isolating takes three steps: a firewall lock that lets nothing through except the agent's own
// connection to the platform, then every network adapter is taken down, and the state is written
// to disk so that a restart of the agent (or the machine) starts isolated again before anything
// else. A guard watches the adapters: one that comes up is allowed a short verification window
// (behind the firewall lock, so only the platform can be reached) for the agent to ask the
// platform what is the case, and is taken down again when the platform does not say that the
// isolation is lifted. Only the platform's order (given by a person who lifted the isolation
// there) or `muninnward-agent actions release-isolation` on the machine ends it.
//
// Nothing here logs an address or an interface name.
package isolation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// StateFile holds whether the machine is isolated, in the agent's state directory.
const StateFile = "isolation.json"

const (
	// cutDelay lets the agent send the answer to the order before the network goes down.
	cutDelay = 2 * time.Second
	// VerifyWindow is how long an adapter that came up is left alone, so that the agent can reach
	// the platform and ask whether the isolation is lifted.
	VerifyWindow = 30 * time.Second
	// checkEvery is how often the guard looks at the adapters.
	checkEvery = 5 * time.Second
	// minCheckin is the shortest time between the machine's own check-ins.
	minCheckin = time.Minute
)

// Network is what an operating system does to isolate a machine. Lock and Unlock must be safe
// to repeat; Lock must also work before the network is configured (at boot).
type Network interface {
	// Lock restricts all traffic to the platform's gateway: only connections to the given
	// addresses and port, plus the machine's own loopback and what an adapter needs to get an
	// address. It stays in force until Unlock, also across a restart of the agent.
	Lock(ctx context.Context, gateway []netip.Addr, port int) error
	Unlock(ctx context.Context) error
	// Up lists the network adapters that are up, loopback excluded.
	Up(ctx context.Context) ([]string, error)
	// Down takes adapters down; Raise brings them up again.
	Down(ctx context.Context, adapters []string) error
	Raise(ctx context.Context, adapters []string) error
}

// State is what is kept on disk.
type State struct {
	Isolated bool      `json:"isolated"`
	Since    time.Time `json:"since"`
	// Gateway and Port are what the firewall lock lets through (resolved when the isolation
	// began, so that it never depends on a name server).
	Gateway []string `json:"gateway,omitempty"`
	Port    int      `json:"port,omitempty"`
	// Adapters are the ones the agent took down, so that lifting the isolation brings the same back.
	Adapters []string `json:"adapters,omitempty"`
	// CutPending: the adapters are to be taken down (a moment after the order was answered).
	CutPending bool `json:"cutPending,omitempty"`
}

// Controller isolates and releases a machine.
type Controller struct {
	// Dir is the agent's state directory.
	Dir     string
	Network Network
	Logger  *slog.Logger
	// Event records something worth showing in the platform (an agent event).
	Event func(action, severity, message string, fields map[string]any)
	// Checkin is how often an isolated machine asks the platform whether the isolation is lifted
	// (zero: never); read each time.
	Checkin func() time.Duration
	Now     func() time.Time
	// Changed is called when the guard took the network down or found or made it up. A connection
	// from before is dead then, even though nothing has told the program that. It must not block.
	Changed func()

	mu       sync.Mutex
	state    State
	cutAt    time.Time // when a pending cut may happen
	verifyAt time.Time // when the verification window started (zero: none)
	lastAsk  time.Time // the last check-in
	selfOpen bool      // the verification window is one the machine itself opened (a check-in)
	wake     chan struct{}
}

// Open reads the state. A damaged file counts as isolated: a machine that was cut off must never
// come back because a file could not be read.
func (c *Controller) Open() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Now == nil {
		c.Now = time.Now
	}
	c.wake = make(chan struct{}, 1)
	raw, err := os.ReadFile(filepath.Join(c.Dir, StateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the isolation state: %w", err)
	}
	if err := json.Unmarshal(raw, &c.state); err != nil {
		c.state = State{Isolated: true, Since: c.Now(), CutPending: true}
		return fmt.Errorf("the isolation state is damaged, so the machine stays isolated: %w", err)
	}
	return nil
}

// Isolated reports whether the machine is isolated (as far as the agent knows).
func (c *Controller) Isolated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.Isolated
}

// Gateway returns the addresses the agent may connect to while isolated, and the port.
func (c *Controller) Gateway() ([]netip.Addr, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return parseAddrs(c.state.Gateway), c.state.Port
}

// Begin isolates the machine: the firewall lock now, the adapters a moment later (the order
// still has to be answered over the connection). Repeating it cuts the network again.
func (c *Controller) Begin(ctx context.Context, gateway []netip.Addr, port int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(gateway) == 0 {
		// Without the platform's address there is nothing to leave open, and a machine that can
		// never be released again is worse than one that cannot be isolated.
		if len(c.state.Gateway) == 0 {
			return errors.New("the platform's address is not known, so the machine cannot be isolated safely")
		}
		gateway, port = parseAddrs(c.state.Gateway), c.state.Port
	}
	if err := c.Network.Lock(ctx, gateway, port); err != nil {
		return fmt.Errorf("lock the firewall: %w", err)
	}
	if !c.state.Isolated {
		c.state.Since = c.Now()
	}
	c.state.Isolated, c.state.CutPending = true, true
	c.state.Gateway, c.state.Port = addrStrings(gateway), port
	c.cutAt = c.Now().Add(cutDelay)
	c.verifyAt, c.selfOpen = time.Time{}, false
	if err := c.save(); err != nil {
		return err
	}
	c.nudge()
	return nil
}

// Release lifts the isolation: the firewall lock goes and the adapters the agent took down are
// brought up again. A machine that is not isolated stays as it is.
func (c *Controller) Release(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Isolated {
		return nil
	}
	if err := c.Network.Unlock(ctx); err != nil {
		return fmt.Errorf("remove the firewall lock: %w", err)
	}
	// Adapters that are up already stay up; the others the agent took down come back.
	if len(c.state.Adapters) > 0 {
		if err := c.Network.Raise(ctx, c.state.Adapters); err != nil {
			c.Logger.Warn("not every network adapter could be brought up again", "err", err)
		}
	}
	c.state = State{}
	c.verifyAt, c.selfOpen = time.Time{}, false
	return c.save()
}

// Resume puts the isolation back at the start of the agent, before it connects to anything: the
// firewall lock first. An isolation whose cut was still pending is carried out at once. Otherwise
// adapters that are up (the machine was restarted) get the verification window, so that a
// release the platform has decided on since reaches the machine without anyone being there.
func (c *Controller) Resume(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Isolated {
		return
	}
	gateway := parseAddrs(c.state.Gateway)
	if err := c.Network.Lock(ctx, gateway, c.state.Port); err != nil {
		c.Logger.Error("could not lock the firewall of an isolated machine", "err", err)
	}
	if c.state.CutPending {
		c.cutAt = c.Now()
	} else {
		c.verifyAt = c.Now()
	}
	c.nudge()
}

// Run is the guard: it takes the adapters down when it is time, keeps them down and lets a
// verification window pass. It runs until ctx ends.
func (c *Controller) Run(ctx context.Context) {
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()
	for {
		c.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-c.wake:
			// A moment for the answer to the order to leave, then look again.
			select {
			case <-ctx.Done():
				return
			case <-time.After(cutDelay + 100*time.Millisecond):
			}
		}
	}
}

// releasedLocally reports whether the isolation was lifted by someone on the machine
// (`muninnward-agent actions release-isolation` writes the state file while the agent runs).
func (c *Controller) releasedLocally() bool {
	raw, err := os.ReadFile(filepath.Join(c.Dir, StateFile))
	if err != nil {
		return false
	}
	var onDisk State
	return json.Unmarshal(raw, &onDisk) == nil && !onDisk.Isolated
}

// step does what the guard has to do now.
func (c *Controller) step(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Isolated {
		return
	}
	if c.releasedLocally() {
		c.state = State{}
		c.verifyAt, c.selfOpen = time.Time{}, false
		c.event("agent.isolation.released_locally", "warning", "The isolation was lifted on the machine itself", nil)
		return
	}
	now := c.Now()
	if c.state.CutPending {
		if now.Before(c.cutAt) {
			return
		}
		c.cut(ctx, cutFirst)
		return
	}
	up, err := c.Network.Up(ctx)
	if err != nil {
		c.Logger.Warn("the network adapters could not be listed", "err", err)
		return
	}
	switch {
	case len(up) > 0 && c.verifyAt.IsZero():
		// An adapter is up: the window begins. The agent connects behind the firewall lock and the
		// platform answers with the isolation order again, or with the release.
		c.verifyAt = now
		c.selfOpen = false
		c.changed()
		c.event("agent.isolation.network_up", "error",
			"A network adapter came up on an isolated machine; the platform is asked whether the isolation is lifted",
			map[string]any{"adapters": len(up), "windowSec": int(VerifyWindow.Seconds())})
	case len(up) > 0 && now.Sub(c.verifyAt) >= VerifyWindow:
		if c.selfOpen {
			c.cut(ctx, cutCheckinEnded)
		} else {
			c.cut(ctx, cutClosedAgain)
		}
	case len(up) == 0 && !c.verifyAt.IsZero():
		c.verifyAt, c.selfOpen = time.Time{}, false
	case len(up) == 0:
		c.checkin(ctx, now)
	}
}

type cutKind int

const (
	cutFirst        cutKind = iota // the isolation just began
	cutClosedAgain                 // an adapter came up and the platform did not lift the isolation
	cutCheckinEnded                // the machine's own check-in is over
)

// cut takes down every adapter that is up.
func (c *Controller) cut(ctx context.Context, kind cutKind) {
	up, err := c.Network.Up(ctx)
	if err != nil {
		c.Logger.Warn("the network adapters could not be listed", "err", err)
		return
	}
	if len(up) > 0 {
		if err := c.Network.Down(ctx, up); err != nil {
			c.Logger.Error("not every network adapter could be taken down", "err", err)
			c.event("agent.isolation.cut_failed", "error", "Not every network adapter could be taken down on an isolated machine", nil)
		}
		for _, name := range up {
			if !slices.Contains(c.state.Adapters, name) {
				c.state.Adapters = append(c.state.Adapters, name)
			}
		}
	}
	c.state.CutPending = false
	c.verifyAt, c.selfOpen = time.Time{}, false
	c.changed()
	// The time to the next check-in counts from the moment the network went down.
	c.lastAsk = c.Now()
	if err := c.save(); err != nil {
		c.Logger.Error("could not save the isolation state", "err", err)
	}
	switch kind {
	case cutFirst:
		c.event("agent.isolation.cut", "warning", "The machine is isolated: the network adapters are down", map[string]any{"adapters": len(up)})
	case cutCheckinEnded:
		c.event("agent.isolation.checkin", "info", "The isolated machine asked the platform whether the isolation is lifted; it is not", nil)
	default:
		c.event("agent.isolation.closed_again", "error",
			"A network adapter was up on an isolated machine and was taken down again", map[string]any{"adapters": len(up)})
	}
}

// checkin brings the adapters up for a moment, behind the firewall lock, so that the agent can
// ask the platform whether the isolation is lifted. Only when the machine's owner asked for it.
func (c *Controller) checkin(ctx context.Context, now time.Time) {
	if c.Checkin == nil {
		return
	}
	every := c.Checkin()
	if every <= 0 || len(c.state.Adapters) == 0 {
		return
	}
	every = max(every, minCheckin)
	if !c.lastAsk.IsZero() && now.Sub(c.lastAsk) < every {
		return
	}
	c.lastAsk = now
	if err := c.Network.Raise(ctx, c.state.Adapters); err != nil {
		c.Logger.Warn("the network could not be raised for a check-in", "err", err)
		return
	}
	c.verifyAt, c.selfOpen = now, true
	c.changed()
}

func (c *Controller) changed() {
	if c.Changed != nil {
		c.Changed()
	}
}

func (c *Controller) event(action, severity, message string, fields map[string]any) {
	if c.Event != nil {
		c.Event(action, severity, message, fields)
	}
}

func (c *Controller) nudge() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Controller) save() error {
	data, err := json.Marshal(c.state)
	if err != nil {
		return fmt.Errorf("encode the isolation state: %w", err)
	}
	return writeAtomic(filepath.Join(c.Dir, StateFile), data)
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, addr.Unmap().String())
	}
	return out
}

func parseAddrs(texts []string) []netip.Addr {
	var out []netip.Addr
	for _, text := range texts {
		if addr, err := netip.ParseAddr(text); err == nil {
			out = append(out, addr)
		}
	}
	return out
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create %s: %w", filepath.Base(path), err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	_ = os.Chmod(name, 0o600)
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("replace %s: %w", filepath.Base(path), err)
	}
	return nil
}
