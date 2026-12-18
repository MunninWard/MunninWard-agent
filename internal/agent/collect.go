package agent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/config"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/logs"
	"github.com/MunninWard/MunninWard-agent/platform"
)

const (
	// Per log source: lines per second, and the burst allowed above it.
	sourceRatePerSecond = 100
	sourceRateBurst     = 500
	// Successful logins are counted apart from the other lines.
	loginRatePerSecond = 50
	loginRateBurst     = 250
	summaryInterval    = 10 * time.Second
	// How often a source reports what its filter left out.
	filteredInterval = 5 * time.Minute
	sourceRestartMin = 5 * time.Second
	sourceRestartMax = 5 * time.Minute
	// A failing source is reported at most this often.
	sourceFailureReport = time.Hour
)

// store encodes an event and puts it in the durable buffer; only then the source may move on
// (Commit). Returns false when the event could not be stored.
func (a *Agent) store(event logs.Event) bool {
	encoded, err := event.Encode(a.hostname)
	if err != nil {
		a.Logger.Error("could not encode event", "action", event.Action, "err", err)
		return false
	}
	if _, err := a.buffer.Push(encoded); err != nil {
		a.Logger.Error("could not buffer event", "err", err)
		return false
	}
	if event.Commit != nil {
		event.Commit()
	}
	return true
}

// agentEvent records something about the agent itself. These are always sent, whatever the
// configured minimum severity: they explain gaps in the data (outages, skipped lines).
func (a *Agent) agentEvent(action, severity, message string, fields map[string]any) {
	a.store(logs.Event{Time: time.Now(), Severity: severity, Category: "agent", Action: action, Message: message, Fields: fields})
}

// collectLoop runs the configured log sources and restarts them when the configuration changes.
func (a *Agent) collectLoop(ctx context.Context) {
	changed := a.watch()
	for a.runSources(ctx, changed) {
	}
}

// runSources runs the sources of the current configuration until it changes (true: run again)
// or ctx ends (false). The sources are stopped and their positions saved before it returns, also
// after a panic, so a restarted loop never runs a source twice.
func (a *Agent) runSources(ctx context.Context, changed <-chan struct{}) bool {
	cfg, _ := a.Config()
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		if err := a.logState.Save(); err != nil {
			a.Logger.Error("could not save log positions", "err", err)
		}
	}()
	if cfg.Logs.Enabled {
		for _, spec := range cfg.Logs.Sources {
			if !spec.Enabled {
				continue
			}
			wg.Add(1)
			go func(spec config.LogSource) {
				defer wg.Done()
				defer logging.Recover("log source " + spec.Type)
				logging.Supervise(runCtx, "log source "+spec.Type, panicRestartDelay, func(ctx context.Context) {
					a.runSource(ctx, spec, cfg.Logs.MinSeverity, cfg.Logs.Rules)
				})
			}(spec)
		}
	}
	select {
	case <-ctx.Done():
		return false
	case <-changed:
		return true
	}
}

// runSource keeps one source running: filtered by severity, limited in rate, restarted with
// backoff when it fails.
func (a *Agent) runSource(ctx context.Context, spec config.LogSource, minSeverity string, rules []logs.Rule) {
	filter, err := logs.NewRuleSet(minSeverity, rules)
	if err != nil {
		a.agentEvent("agent.logs.source_failed", "warning",
			fmt.Sprintf("Log source %s cannot be used: %v", spec.Type, err), map[string]any{"type": spec.Type})
		return
	}
	// A file source never follows the agent's own state directory (its key).
	logs.ProtectDir(a.Store.Dir)
	// The source reads from the lowest severity any rule accepts; the filter decides per line.
	source, err := a.Platform.LogSource(spec, filter.Floor(), a.logState)
	if err != nil {
		if errors.Is(err, platform.ErrNotSupported) {
			a.Logger.Warn("log source not supported here", "type", spec.Type)
			return
		}
		a.agentEvent("agent.logs.source_failed", "warning",
			fmt.Sprintf("Log source %s cannot be used: %v", spec.Type, err), map[string]any{"type": spec.Type})
		return
	}
	limiter := logs.NewLimiter(sourceRatePerSecond, sourceRateBurst)
	logins := logs.NewLimiter(loginRatePerSecond, loginRateBurst)
	emit := func(event logs.Event) {
		limit := limiter
		if logs.SuccessfulLogin(event) {
			limit = logins
		}
		if filter.Decide(event) != logs.Send || !limit.Allow(time.Now()) {
			if event.Commit != nil {
				event.Commit() // handled: filtered out or over the limit (counted)
			}
			return
		}
		a.store(event)
	}
	summaries := time.NewTicker(summaryInterval)
	defer summaries.Stop()
	filtered := time.NewTicker(filteredInterval)
	defer filtered.Stop()
	go func() {
		defer logging.Recover("log source summaries " + source.Name())
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-summaries.C:
				for _, limit := range []*logs.Limiter{limiter, logins} {
					if summary, ok := limit.Summary(source.Name(), now); ok {
						a.store(summary)
					}
				}
			case now := <-filtered.C:
				if summary, ok := filter.Summary(source.Name(), now); ok {
					a.store(summary)
				}
			}
		}
	}()

	backoff := sourceRestartMin
	var lastReport time.Time
	for {
		started := time.Now()
		err := source.Run(ctx, emit)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			a.Logger.Warn("log source failed", "source", source.Name(), "err", err)
			if time.Since(lastReport) >= sourceFailureReport {
				a.agentEvent("agent.logs.source_failed", "warning",
					fmt.Sprintf("Log source %s failed: %v", source.Name(), err), map[string]any{"source": source.Name()})
				lastReport = time.Now()
			}
		}
		if time.Since(started) > sourceRestartMax {
			backoff = sourceRestartMin
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, sourceRestartMax)
	}
}

// reportDrops turns records the full buffer had to discard into one event.
func (a *Agent) reportDrops() {
	dropped := a.buffer.Dropped()
	a.mu.Lock()
	newly := dropped - a.lastDropped
	a.lastDropped = dropped
	a.mu.Unlock()
	if newly > 0 {
		a.agentEvent("agent.buffer.dropped", "warning",
			fmt.Sprintf("%d buffered events were discarded because the local buffer was full", newly),
			map[string]any{"dropped": newly})
	}
}
