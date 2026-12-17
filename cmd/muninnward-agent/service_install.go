package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/agent"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// connectTimeout is how long an installation waits for the new service to authenticate with the
// platform before it is undone.
var connectTimeout = 2 * time.Minute

// requireElevated refuses to go on unless this process has full administrator rights. It runs
// before anything is sent to the platform, so a single-use install token is not used up by an
// installation that could not have worked.
func requireElevated(elevated func() bool) error {
	if elevated() {
		return nil
	}
	return fmt.Errorf("the agent is installed with full administrator rights, and this is not such a session: %s", elevationHint)
}

// startService registers the service, starts it and waits until it has authenticated with the
// platform. When any of that fails, the installation is undone (the service and everything the
// agent stored are removed) so no half-installed agent is left running or silent.
func startService(ctx context.Context, plat platform.Platform, store identity.Store, enabled bool) error {
	if !enabled {
		fmt.Println("Start the agent with: muninnward-agent run")
		return nil
	}
	binary, err := os.Executable()
	if err != nil {
		return rollBack(plat, store, fmt.Errorf("find the agent binary: %w", err))
	}
	agent.ForgetConnected(store)
	if err := plat.InstallService(binary); err != nil {
		if errors.Is(err, platform.ErrNotSupported) {
			fmt.Println("Service installation is not available on this OS yet; start the agent with: muninnward-agent run")
			return nil
		}
		return rollBack(plat, store, fmt.Errorf("install service: %w", err))
	}
	fmt.Println("Service installed and started. Waiting for it to connect to the platform...")
	if err := waitConnected(ctx, store, connectTimeout); err != nil {
		return rollBack(plat, store, err)
	}
	fmt.Println("The agent is connected.")
	return nil
}

// waitConnected polls for the marker the agent writes when it has authenticated.
func waitConnected(ctx context.Context, store identity.Store, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		if agent.HasConnected(store) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("stopped while waiting for the agent to connect: %w", ctx.Err())
		case <-deadline.C:
			return fmt.Errorf("the agent did not connect to the platform within %s", timeout)
		case <-tick.C:
		}
	}
}

// rollBack removes the service and what the agent stored, and says why.
func rollBack(plat platform.Platform, store identity.Store, cause error) error {
	var problems []error
	if err := plat.UninstallService(); err != nil && !errors.Is(err, platform.ErrNotSupported) {
		problems = append(problems, fmt.Errorf("remove the service: %w", err))
	}
	if err := store.Purge(); err != nil {
		problems = append(problems, fmt.Errorf("remove the agent's data: %w", err))
	}
	message := fmt.Sprintf("the installation was undone: %v. The install token is used up: create a new install command in MuninnWard", cause)
	if len(problems) > 0 {
		return fmt.Errorf("%s (the clean-up was not complete: %w)", message, errors.Join(problems...))
	}
	return errors.New(message)
}
