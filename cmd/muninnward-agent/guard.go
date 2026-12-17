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
		return nil
	})
}
