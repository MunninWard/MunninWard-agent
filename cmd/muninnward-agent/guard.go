package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// runGuard is one pass of the guard, started every few seconds by the operating system (see package
// guard). It starts the agent's service again when it was stopped, disabled or removed and nobody
// had the platform's approval, and leaves a note the agent reports as a critical event.
func runGuard(plat platform.Platform, store identity.Store) error {
	return logging.Catch("guard", func() error {
		guarded, ok := plat.(platform.Guarded)
		if !ok {
			return errors.New("this operating system has no guard")
		}
		outcome, err := guard.Pass(store, guarded.Keeper(), executablePath(), time.Now())
		if err != nil {
			return fmt.Errorf("guard: %w", err)
		}
		if outcome.Alarm {
			logging.LogError(fmt.Errorf("guard: the agent was %s after a stop nobody approved", outcome.Action))
		}
		relock(plat, guarded.Keeper(), outcome)
		return nil
	})
}

// relock puts the lock on the service back when somebody lifted it. The guard runs outside the agent's
// sandbox, so it can write where the agent cannot (the agent does the same where it is allowed to). An
// approved removal, or a machine without an identity, is "skipped" and keeps no lock.
func relock(plat platform.Platform, keeper guard.Keeper, outcome guard.Outcome) {
	if err := logging.Catch("guard lock", func() error {
		lockable, ok := plat.(platform.Lockable)
		if !ok || outcome.Action == "skipped" {
			return nil
		}
		if state, err := keeper.State(); err != nil || !state.Present {
			return nil
		}
		locked, err := lockable.Locked()
		if err != nil || locked {
			return nil
		}
		if err := lockable.Lock(); err != nil && !errors.Is(err, platform.ErrNotSupported) {
			return fmt.Errorf("put the lock back: %w", err)
		}
		return nil
	}); err != nil {
		logging.LogError(err)
	}
}
