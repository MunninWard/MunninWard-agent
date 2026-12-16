package agent

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/isolation"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/response"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// isolatedRetry is how often an isolated agent tries to reach the platform: a network adapter
// that comes up only stays up for a short window.
const isolatedRetry = 2 * time.Second

// setupIsolation prepares the isolation where the system can do it, and puts it back at once
// when the machine was isolated before the agent (re)started. It runs before the agent connects
// to anything.
func (a *Agent) setupIsolation(ctx context.Context) {
	_ = logging.Catch("set up the isolation", func() error {
		capable, ok := a.Platform.(platform.IsolationCapable)
		if !ok {
			return nil
		}
		network := capable.Network()
		if network == nil {
			return nil
		}
		a.isolation = &isolation.Controller{
			Dir:     a.Store.Dir,
			Network: network,
			Logger:  a.Logger,
			Event:   a.agentEvent,
			Changed: a.dropConnection,
			Checkin: func() time.Duration {
				policy, err := response.LoadPolicy(a.Store.Dir)
				if err != nil {
					return 0
				}
				return policy.Checkin()
			},
		}
		if err := a.isolation.Open(); err != nil {
			a.Logger.Error("the isolation state could not be read", "err", err)
		}
		// A machine isolated before a restart is locked again before anything else.
		a.isolation.Resume(ctx)
		if a.isolation.Isolated() {
			a.agentEvent("agent.isolation.resumed", "warning", "The agent started on a machine that is isolated; the isolation is back", nil)
		}
		if a.responder != nil {
			a.responder.Isolation = a.isolation
			a.responder.Gateway = a.gatewayTarget
		}
		return nil
	})
}

// dropConnection ends the connection to the platform, if there is one, so that the agent connects
// afresh. When an adapter goes down the TCP connection stays open as far as the system is
// concerned: without this the agent would wait on it through every window in which it could have
// asked whether the isolation is lifted.
func (a *Agent) dropConnection() {
	select {
	case a.reconnectSignal() <- struct{}{}:
	default:
	}
}

func (a *Agent) reconnectSignal() chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.reconnect == nil {
		a.reconnect = make(chan struct{}, 1)
	}
	return a.reconnect
}

// isolationLoop is the guard of the isolation.
func (a *Agent) isolationLoop(ctx context.Context) {
	if a.isolation == nil {
		return
	}
	a.isolation.Run(ctx)
}

// isolated reports whether the agent has isolated the machine.
func (a *Agent) isolated() bool { return a.isolation != nil && a.isolation.Isolated() }

// gatewayTarget is the platform's address and port, as an isolated machine may still reach it.
func (a *Agent) gatewayTarget() ([]netip.Addr, int) {
	parsed, err := url.Parse(a.state.ConnectURL)
	if err != nil {
		return nil, 0
	}
	port := 443
	switch {
	case parsed.Port() != "":
		if value, err := strconv.Atoi(parsed.Port()); err == nil {
			port = value
		}
	case parsed.Scheme == "ws" || parsed.Scheme == "http":
		port = 80
	}
	return a.gatewayAddrs(), port
}

// pinnedDial makes the connection go to the addresses the isolation let through, so that it does
// not depend on a name server (which the firewall lock does not let through). The name in the
// address stays for the certificate check.
func (a *Agent) pinnedDial() func(ctx context.Context, network, addr string) (net.Conn, error) {
	if !a.isolated() {
		return nil
	}
	gateway, port := a.isolation.Gateway()
	if len(gateway) == 0 {
		return nil
	}
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var lastErr error
		var dialer net.Dialer
		for _, addr := range gateway {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), strconv.Itoa(port)))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}
