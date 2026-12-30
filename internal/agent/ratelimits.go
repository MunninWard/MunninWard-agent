package agent

import (
	"context"

	"github.com/MunninWard/MunninWard-agent/internal/ratelimit"
)

// rateLimitsFor returns the agent's limits client for its gateway, creating and starting it on first use.
// It returns nil when the gateway address cannot be used: the agent then sends without limits, as before.
// The gateway address is read when the client is created; a changed address takes effect after a restart.
func (a *Agent) rateLimitsFor(ctx context.Context) *ratelimit.Client {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rateLimits != nil || a.rateLimitsTried {
		return a.rateLimits
	}
	a.rateLimitsTried = true
	client, err := ratelimit.NewClient(a.state.ConnectURL, ratelimit.Options{
		Report: func(err error) {
			a.Logger.Warn("rate limits", "err", err)
		},
	})
	if err != nil {
		a.Logger.Warn("rate limits are off for this agent", "err", err)
		return nil
	}
	a.rateLimits = client
	client.Start(ctx)
	return client
}
