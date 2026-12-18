package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// unauthorizedFile remembers when the guard last had to start the agent again, across the restart that
// follows every such stop.
const unauthorizedFile = "unauthorized-stop.txt"

const (
	// guardNotePoll is how often the agent looks for a note from the guard.
	guardNotePoll = 5 * time.Second
	// guardCheckEvery is how often the agent looks at the guard's own job.
	guardCheckEvery = time.Minute
	// firstGuardCheck is how long after it starts the agent first looks at the guard and the lock. An
	// installation starts the service before it has put the guard and the lock in place, and that is no alarm.
	firstGuardCheck = 45 * time.Second
)

// protectionLoop is the agent's half of the guard: it reports what the guard had to do, and puts
// the guard back if somebody took it away.
func (a *Agent) protectionLoop(ctx context.Context) {
	// The agent is up: the reason for its last stop has done its work.
	guard.ClearLastStop(a.Store.Dir)
	if at := a.readUnauthorized(); !at.IsZero() {
		a.unauthorizedAt.Store(at.Unix())
	}
	// The first look is a little after the start: refreshProtection (for the heartbeat) has no alarm in it.
	lastCheck := time.Now().Add(firstGuardCheck - guardCheckEvery)
	a.refreshProtection()
	var guardDegraded, lockDegraded, relayDegraded bool
	for {
		a.reportGuardNote()
		if time.Since(lastCheck) >= guardCheckEvery {
			lastCheck = time.Now()
			guardDegraded = a.checkGuard(guardDegraded)
			lockDegraded = a.checkLock(lockDegraded)
			relayDegraded = a.checkRelay(relayDegraded)
			a.refreshProtection()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(guardNotePoll):
		}
	}
}

// reportGuardNote turns the guard's note (it had to start the agent again) into a critical event.
func (a *Agent) reportGuardNote() {
	_ = logging.Catch("guard note", func() error {
		note, ok, err := guard.TakeMarker(a.Store.Dir)
		if err != nil {
			a.Logger.Warn("the guard's note could not be read", "err", err)
			return nil
		}
		if !ok {
			return nil
		}
		a.Logger.Error("the guard had to start the agent again: nobody had approved the stop", "how", note.How, "times", note.Count)
		a.rememberUnauthorized(note.LastAt)
		a.agentEvent("agent.stopped.unauthorized", "critical", noteMessage(note), map[string]any{
			"how":         note.How,
			"detail":      note.Detail,
			"times":       note.Count,
			"firstSeen":   note.FirstAt.UTC().Format(time.RFC3339),
			"lastSeen":    note.LastAt.UTC().Format(time.RFC3339),
			"downSeconds": int(time.Since(note.FirstAt).Seconds()),
		})
		return nil
	})
}

// readUnauthorized returns when the guard last had to start the agent (zero when it never did).
func (a *Agent) readUnauthorized() time.Time {
	raw, err := a.Store.ReadFile(unauthorizedFile)
	if err != nil {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
	if err != nil {
		return time.Time{}
	}
	return at
}

func (a *Agent) rememberUnauthorized(at time.Time) {
	a.unauthorizedAt.Store(at.Unix())
	if err := a.Store.WriteFile(unauthorizedFile, []byte(at.UTC().Format(time.RFC3339))); err != nil {
		a.Logger.Warn("could not remember when the guard started the agent", "err", err)
	}
	a.refreshProtection()
}

// refreshProtection reads the guard and the lock and keeps the result for the next heartbeat.
func (a *Agent) refreshProtection() {
	_ = logging.Catch("protection status", func() error {
		current := protocol.Protection{}
		if at := a.unauthorizedAt.Load(); at > 0 {
			current.LastUnauthorizedAt = time.Unix(at, 0).UTC().Format(time.RFC3339)
		}
		if keeper, installed := a.installedKeeper(); installed {
			current.Service = true
			if job, err := keeper.GuardState(); err == nil {
				current.Guard = job.Installed && job.Active
			}
			if lockable, ok := a.Platform.(platform.Lockable); ok {
				if locked, err := lockable.Locked(); err == nil {
					current.Locked = locked
				}
			}
		}
		a.protection.Store(&current)
		return nil
	})
}

func noteMessage(note guard.Marker) string {
	switch note.How {
	case guard.HowRemoved:
		return "The monitoring agent's service was removed from this machine without the platform's approval; the guard registered it again"
	case guard.HowDisabled:
		return "The monitoring agent's service was disabled without the platform's approval; the guard enabled it again"
	}
	return "The monitoring agent was stopped without the platform's approval; the guard started it again"
}

// installedKeeper returns the guard's view of this machine when the agent is installed as a service
// here. An agent that runs in a terminal (development) has nothing to protect and must not install a
// guard or a lock.
func (a *Agent) installedKeeper() (guard.Keeper, bool) {
	guarded, ok := a.Platform.(platform.Guarded)
	if !ok || a.Binary == "" {
		return nil, false
	}
	keeper := guarded.Keeper()
	service, err := keeper.State()
	if err != nil || !service.Present {
		return nil, false
	}
	return keeper, true
}

// checkLock looks at the lock on the service and puts it back when somebody lifted it. It reports the
// problem once, when it starts; degraded says whether the last check found one. A system that cannot
// lock is not a problem to report: the agent runs without it.
func (a *Agent) checkLock(degraded bool) bool {
	problem := ""
	_ = logging.Catch("lock check", func() error {
		lockable, ok := a.Platform.(platform.Lockable)
		if !ok {
			return nil
		}
		if _, installed := a.installedKeeper(); !installed {
			return nil
		}
		locked, err := lockable.Locked()
		if err != nil {
			a.Logger.Warn("the lock on the service could not be checked", "err", err)
			return nil
		}
		if locked {
			return nil
		}
		if err := lockable.Lock(); err != nil {
			if errors.Is(err, platform.ErrNotSupported) {
				return nil
			}
			a.Logger.Error("the lock on the service could not be put back", "err", err)
			problem = fmt.Sprintf("The lock on the agent's service was lifted and could not be put back (%v)", err)
			return nil
		}
		a.Logger.Warn("the lock on the service was lifted and has been put back")
		problem = "The lock on the agent's service was lifted; it was put back"
		return nil
	})
	if problem == "" {
		return false
	}
	if !degraded {
		a.agentEvent("agent.protection.degraded", "error", problem+" (somebody changed the service)", map[string]any{"component": "lock"})
	}
	return true
}

// checkRelay looks at the relay of a split agent: the part that holds the connection to the platform. When it is not
// running it is started again (the guard does the same when the core is down too) and the agent says so, once. A machine
// that does not run split has no relay.
func (a *Agent) checkRelay(degraded bool) bool {
	problem := ""
	_ = logging.Catch("relay check", func() error {
		splittable, ok := a.Platform.(platform.Splittable)
		if !ok || !splittable.Split() {
			return nil
		}
		if _, installed := a.installedKeeper(); !installed {
			return nil
		}
		state, err := splittable.RelayState()
		if err != nil {
			a.Logger.Warn("the relay could not be checked", "err", err)
			return nil
		}
		if state.Present && state.Running && state.Enabled {
			return nil
		}
		problem = "The relay that holds the connection to the platform is missing"
		if state.Present {
			problem = "The relay that holds the connection to the platform is not running"
		}
		if err := splittable.StartRelay(); err != nil {
			a.Logger.Error("the relay could not be started again", "err", err)
			problem += fmt.Sprintf(" and could not be started again (%v)", err)
		} else {
			problem += "; it was started again"
		}
		return nil
	})
	if problem == "" {
		return false
	}
	if !degraded {
		a.agentEvent("agent.relay.down", "error", problem, map[string]any{"component": "relay"})
	}
	return true
}

// checkGuard looks at the guard's job and puts it back when it is missing or not running. It
// reports the problem once, when it starts; degraded says whether the last check found one.
func (a *Agent) checkGuard(degraded bool) bool {
	problem := ""
	_ = logging.Catch("guard check", func() error {
		keeper, installed := a.installedKeeper()
		if !installed {
			return nil
		}
		state, err := keeper.GuardState()
		if err != nil {
			a.Logger.Warn("the guard could not be checked", "err", err)
			return nil
		}
		if state.Installed && state.Active {
			return nil
		}
		problem = "The guard that restarts the agent is missing"
		if state.Installed {
			problem = "The guard that restarts the agent is not running"
		}
		if err := keeper.InstallGuard(a.Binary); err != nil {
			a.Logger.Error("the guard could not be put back", "err", err)
			problem += fmt.Sprintf(" and could not be put back (%v)", err)
		} else {
			a.Logger.Warn("the guard was put back", "installed", state.Installed)
			problem += "; it was put back"
			// The new guard files are locked like the rest.
			if lockable, ok := a.Platform.(platform.Lockable); ok {
				if err := lockable.Lock(); err != nil && !errors.Is(err, platform.ErrNotSupported) {
					a.Logger.Warn("the guard could not be locked", "err", err)
				}
			}
		}
		return nil
	})
	if problem == "" {
		return false
	}
	if !degraded {
		a.agentEvent("agent.protection.degraded", "error", problem+" (somebody removed or stopped it)", map[string]any{"component": "guard"})
	}
	return true
}
