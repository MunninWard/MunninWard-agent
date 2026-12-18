package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/config"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/inventory"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/removal"
	"github.com/MunninWard/MunninWard-agent/internal/response"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
	"github.com/MunninWard/MunninWard-agent/platform"
)

const (
	// sweepEvery is how often blocks that have ended are lifted.
	sweepEvery = time.Minute
	// maxOrdersInFlight bounds the orders handled at once; more are refused without being run.
	maxOrdersInFlight = 8
)

// setupResponse prepares the part of the agent that carries out the platform's orders. It
// never fails: without it every order is refused.
func (a *Agent) setupResponse() {
	_ = logging.Catch("set up actions", func() error {
		var responder response.Responder = response.Unsupported{}
		if capable, ok := a.Platform.(platform.ResponseCapable); ok {
			responder = capable.Responder()
		}
		a.responder = &response.Executor{
			Dir:    a.Store.Dir,
			Policy: a.responsePolicy,
			Mode: func() string {
				if a.modeForActions != nil {
					return a.modeForActions()
				}
				return a.state.Mode
			},
			Responder: responder,
			Verifier: response.Verifier{
				AgentID:    a.state.AgentID,
				SigningKey: func() string { return a.state.ConfigSigningKey },
				Now:        time.Now,
			},
			Accounts:  a.accountsNow,
			Protected: a.gatewayAddrs,
			Now:       time.Now,
			Logger:    a.Logger,
		}
		if err := a.responder.Open(); err != nil {
			a.Logger.Error("the action state could not be read", "err", err)
		}
		return nil
	})
}

// policyOf is which orders a configuration allows. Without a setting every order is allowed: the
// platform sets it (under Response in the agent's settings) and nothing on the machine can.
func policyOf(cfg config.Config) response.Policy {
	if cfg.Response == nil {
		return response.AllowAll()
	}
	return response.NewPolicy(cfg.Response.Allowed, cfg.Response.CheckinMinutes)
}

// responsePolicy is which orders the platform allows, from the configuration in use right now.
func (a *Agent) responsePolicy() response.Policy {
	if a.policyOverride != nil {
		return a.policyOverride()
	}
	cfg, _ := a.Config()
	return policyOf(cfg)
}

// CachedPolicy is the policy of the last configuration the agent verified and cached, for `actions status`
// on the machine. found is false when there is none yet.
func CachedPolicy(store identity.Store, state identity.State) (response.Policy, bool, error) {
	raw, err := store.ReadFile(configCacheFile)
	if errors.Is(err, os.ErrNotExist) {
		return response.Policy{}, false, nil
	}
	if err != nil {
		return response.Policy{}, false, err
	}
	var signed config.Signed
	if err := json.Unmarshal(raw, &signed); err != nil {
		return response.Policy{}, false, err
	}
	cfg, err := config.Verify(state.ConfigSigningKey, state.AgentID, signed)
	if err != nil {
		return response.Policy{}, false, err
	}
	return policyOf(cfg), true, nil
}

// earlyLockState is whether the firewall lock that comes back at boot is installed.
type earlyLockState int

const (
	earlyLockUnknown earlyLockState = iota
	earlyLockOn
	earlyLockOff
)

// syncEarlyLock installs the unit that puts an isolated machine's firewall lock back before the
// network comes up at boot, while the platform allows isolation (and the agent is not in dev
// mode), and takes it away again when it does not. A failure is tried again at the next change.
func (a *Agent) syncEarlyLock() {
	_ = logging.Catch("sync the early firewall lock", func() error {
		locker, ok := a.Platform.(platform.EarlyLocker)
		if !ok || a.responder == nil {
			return nil
		}
		a.earlyLockMu.Lock()
		defer a.earlyLockMu.Unlock()
		wanted := earlyLockOff
		if !a.devMode() && a.responsePolicy().Allows(response.PermIsolate) {
			wanted = earlyLockOn
		}
		if a.earlyLock == wanted {
			return nil
		}
		var err error
		if wanted == earlyLockOn {
			path, pathErr := os.Executable()
			if pathErr != nil {
				return pathErr
			}
			if resolved, linkErr := filepath.EvalSymlinks(path); linkErr == nil {
				path = resolved
			}
			err = locker.InstallEarlyLock(path)
		} else {
			err = locker.RemoveEarlyLock()
		}
		if err != nil {
			a.Logger.Warn("the early firewall lock could not be set up", "err", err)
			return nil
		}
		a.earlyLock = wanted
		return nil
	})
}

// devMode: a dev agent never carries out an order.
func (a *Agent) devMode() bool {
	return a.responder != nil && a.responder.Mode != nil && a.responder.Mode() == identity.ModeDev
}

// accountsNow takes a fresh account snapshot for the checks before an order.
func (a *Agent) accountsNow(ctx context.Context) (inventory.Snapshot, error) {
	lister, ok := a.Platform.(platform.AccountLister)
	if !ok {
		return inventory.Snapshot{}, platform.ErrNotSupported
	}
	return lister.Accounts(ctx)
}

// gatewayAddrs are the addresses of the platform's gateway: an order can never block them.
func (a *Agent) gatewayAddrs() []netip.Addr {
	parsed, err := url.Parse(a.state.ConnectURL)
	if err != nil || parsed.Hostname() == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(parsed.Hostname()); err == nil {
		return []netip.Addr{addr.Unmap()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var found []netip.Addr
	if a.Resolver != nil {
		// The core has no name server: the relay looks the name up.
		found, err = a.Resolver.Resolve(ctx, parsed.Hostname())
	} else {
		found, err = net.DefaultResolver.LookupNetIP(ctx, "ip", parsed.Hostname())
	}
	if err != nil {
		return nil
	}
	for i := range found {
		found[i] = found[i].Unmap()
	}
	return found
}

// responseLoop puts the blocks back that were in force and then lifts them as they end.
func (a *Agent) responseLoop(ctx context.Context) {
	a.responder.Restore(ctx)
	ticker := time.NewTicker(sweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.responder.Sweep(ctx)
		}
	}
}

// allowedActions are the actions this machine allows, for the heartbeat.
func (a *Agent) allowedActions() []string {
	if a.responder == nil {
		return []string{}
	}
	return a.responder.Allowed()
}

// handleOrder carries out an order in the background and sends the result. The result always goes
// back, whatever happened, so the platform is never left waiting.
func (a *Agent) handleOrder(ctx context.Context, conn transport.Conn, frame protocol.Envelope) {
	var order protocol.ActionOrder
	if err := json.Unmarshal(frame.Payload, &order); err != nil {
		a.Logger.Warn("invalid action.order frame", "err", err)
		return
	}
	if order.Action == removal.ActionRemove {
		a.handleRemovalOrder(ctx, conn, order)
		return
	}
	if a.orders.Add(1) > maxOrdersInFlight {
		a.orders.Add(-1)
		a.sendResult(ctx, conn, order, protocol.ActionResult{ID: order.ID, State: response.StateRefused, Code: response.CodeRateLimited})
		return
	}
	go func() {
		defer a.orders.Add(-1)
		defer logging.Recover("order")
		var result protocol.ActionResult
		if a.responder != nil {
			result = a.responder.Handle(context.WithoutCancel(ctx), order)
		} else {
			result = protocol.ActionResult{ID: order.ID, State: response.StateRefused, Code: response.CodeUnsupported}
		}
		a.sendResult(ctx, conn, order, result)
	}()
}

// sendResult tells the platform what became of an order and records it in the agent's events.
func (a *Agent) sendResult(ctx context.Context, conn transport.Conn, order protocol.ActionOrder, result protocol.ActionResult) {
	_ = logging.Catch("send the order result", func() error {
		severity := "info"
		if result.State != response.StateDone {
			severity = "warning"
		}
		a.agentEvent("agent.response."+eventAction(order.Action), severity,
			"Order "+eventAction(order.Action)+": "+result.State+" ("+result.Code+")",
			map[string]any{"orderId": order.ID, "state": result.State, "code": result.Code})
		if err := a.send(ctx, conn, "action.result", order.ID, result); err != nil {
			a.Logger.Warn("could not send the order result; the platform asks again", "err", err)
		}
		return nil
	})
}

// eventAction is the name of an order's action for an event; one that does not exist is "unknown".
func eventAction(action string) string {
	if _, known := response.PermissionFor(action); known {
		return action
	}
	return "unknown"
}
