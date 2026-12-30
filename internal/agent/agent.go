// Package agent is the long-running part: it keeps one connection to the gateway (reconnecting
// with backoff), sends heartbeats, applies signed configurations, measures the machine and turns
// threshold crossings into buffered events.
package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/buffer"
	"github.com/MunninWard/MunninWard-agent/internal/config"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/inventory"
	"github.com/MunninWard/MunninWard-agent/internal/isolation"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/logs"
	"github.com/MunninWard/MunninWard-agent/internal/metrics"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/ratelimit"
	"github.com/MunninWard/MunninWard-agent/internal/removal"
	"github.com/MunninWard/MunninWard-agent/internal/response"
	"github.com/MunninWard/MunninWard-agent/internal/thresholds"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
	"github.com/MunninWard/MunninWard-agent/internal/update"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// ErrRevoked means the platform revoked this agent: it must not reconnect with this key.
var ErrRevoked = errors.New("the platform revoked this agent")

const (
	configCacheFile = "config.json"
	bufferMaxBytes  = 16 << 20
	minBackoff      = time.Second
	maxBackoff      = 5 * time.Minute
	// How often the agent checks whether it has been enrolled while it waits for an identity.
	enrolmentPoll = 30 * time.Second
	// Shorter interruptions (a gateway restart) are not reported as events.
	outageWorthReporting = time.Minute
	// A loop that panicked starts again after this (doubling up to a minute).
	panicRestartDelay = 5 * time.Second
)

// Agent runs until its context ends.
type Agent struct {
	Store    identity.Store
	Platform platform.Platform
	Logger   *slog.Logger
	Version  string
	// ReleaseKey is the release signing key's public half (built in); updates need it.
	ReleaseKey string
	// Binary is the running executable (updates replace it); empty = updates are refused.
	Binary string
	// Update is what update.Startup found: a new version to confirm, or an outcome to report.
	Update update.State
	// SelfRemove starts the removal of the agent from the machine after the platform revoked it
	// (it runs outside this process, which the removal stops). nil: only the identity is removed.
	SelfRemove func() error
	// Connector opens the connection to the platform. nil: this process does it itself (transport.Direct).
	// The split agent's core sets it to the relay's server (it has no network).
	Connector transport.Connector
	// RequireSigned: only talk to a platform that signs every frame. The split agent's core sets it: the
	// connection is held by a program it does not trust.
	RequireSigned bool
	// Fetcher downloads updates for an agent that has no network of its own (the core of the split agent).
	Fetcher update.Fetcher
	// Resolver looks names up for an agent that has no network of its own (the core of the split agent).
	Resolver interface {
		Resolve(ctx context.Context, host string) ([]netip.Addr, error)
	}

	key ed25519.PrivateKey
	// nextKey is a rotated key the platform may already have switched to (crash during rotation).
	nextKey ed25519.PrivateKey
	tryNext bool
	// violations counts the frames that were refused since the last report (by kind).
	violationMu sync.Mutex
	violations  map[string]int
	state       identity.State
	buffer      *buffer.Buffer
	started     time.Time
	evaluator   *thresholds.Evaluator

	hostname string
	logState *logs.StateStore
	// inventory holds account snapshots until the platform has them.
	inventory           *inventory.Queue
	pauseInventoryUntil time.Time
	// persistence holds the lists of services, scheduled jobs and files until the platform has them.
	persistence           *inventory.Queue
	pausePersistenceUntil time.Time
	// exposure holds the lists of listening ports and installed packages until the platform has them.
	exposure           *inventory.Queue
	pauseExposureUntil time.Time
	// posture holds the results of the security checks until the platform has them.
	posture           *inventory.Queue
	pausePostureUntil time.Time
	// binarySHA256 is the hash of the program file this process started from; empty for a
	// development build or when it could not be read (nothing is then reported to the platform).
	binarySHA256 string
	// protection is the last reading of the guard and the lock (nil until the protection loop has looked).
	protection atomic.Pointer[protocol.Protection]
	// unauthorizedAt is when the guard last started the agent after a stop nobody had approved (unix seconds, 0: never).
	unauthorizedAt atomic.Int64
	// responder checks and carries out the platform's orders (nil until Run has an identity).
	responder *response.Executor
	// isolation cuts the machine off from the network (nil where the system cannot).
	isolation *isolation.Controller
	// modeForActions replaces the agent's mode for the checks before an order; only tests set it
	// (a test gateway is not encrypted, which a prod agent would not connect to).
	modeForActions func() string
	// policyOverride replaces the policy of the configuration; only tests set it (the first heartbeat is
	// sent before the test gateway's configuration has been applied).
	policyOverride func() response.Policy
	// orders counts the orders being handled.
	orders atomic.Int32
	// earlyLockMu/earlyLock: whether the firewall lock that comes back at boot is installed (0: not looked at yet).
	earlyLockMu sync.Mutex
	earlyLock   earlyLockState
	// stopRecorded: the event that says why the agent stops was written (once).
	stopRecorded atomic.Bool
	// running counts the Run calls under way: a stopping agent still writes its last events, so
	// tests wait for it before they remove the state directory.
	running sync.WaitGroup

	mu         sync.Mutex
	cfg        config.Config
	cfgVersion int
	// rateLimits paces event batches by the server-set limits; nil until first use (or when there are none).
	rateLimits      *ratelimit.Client
	rateLimitsTried bool
	watchers   []chan struct{}
	// reconnect tells the session that its connection is to be given up.
	reconnect chan struct{}
	// Delivery of buffered events pauses until then (quota, rate limit from the gateway).
	pauseFlushUntil time.Time
	lastDropped     uint64

	// updating: an update is being downloaded; updateDone receives its result.
	updating   atomic.Bool
	updateDone chan updateResult
	// updateMu/updateSettled: a new version is either confirmed or rolled back, once.
	updateMu      sync.Mutex
	updateSettled bool
	// restart ends Run with update.ErrRestart (the new binary or a rollback is in place).
	restart context.CancelCauseFunc

	// removalRequests carries what the command line asked for to the connection; pendingRemoval
	// is the request the platform is checking; revoked is a verified revoked message.
	removalRequests chan removal.Request
	pendingRemoval  *removal.Request
	revoked         *protocol.Revoked
}

// Run waits for an identity if the agent is not enrolled yet (so `pair` or `install` can run
// while the service is already up), then connects and keeps working.
func (a *Agent) Run(parent context.Context) error {
	a.running.Add(1)
	defer a.running.Done()
	ctx, restart := context.WithCancelCause(parent)
	defer restart(nil)
	a.restart = restart
	a.updateDone = make(chan updateResult, 1)
	a.removalRequests = make(chan removal.Request, 4)
	a.started = time.Now()
	a.evaluator = thresholds.NewEvaluator()
	a.hostname, _ = os.Hostname()
	if name, ok := a.Platform.HostInfo()["hostname"].(string); ok && name != "" {
		a.hostname = name
	}
	for {
		key, state, err := a.Store.Load()
		if err == nil {
			a.key, a.state = key, state
			a.nextKey = a.Store.LoadNextKey()
			break
		}
		if !errors.Is(err, identity.ErrNotEnrolled) {
			return fmt.Errorf("load identity: %w", err)
		}
		a.Logger.Warn("not enrolled yet; waiting", "stateDir", a.Store.Dir)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(enrolmentPoll):
		}
	}
	a.settleMode()
	a.Logger.Info("agent starting", "agentId", a.state.AgentID, "organizationId", a.state.OrganizationID, "version", a.Version, "mode", a.state.Mode)

	var err error
	a.buffer, err = buffer.Open(filepath.Join(a.Store.Dir, "buffer"), bufferMaxBytes)
	if err != nil {
		return fmt.Errorf("open buffer: %w", err)
	}
	a.logState, err = logs.OpenStateStore(filepath.Join(a.Store.Dir, "logs-state.json"))
	if err != nil {
		return fmt.Errorf("open log state: %w", err)
	}
	a.loadCachedConfig()
	a.inventory, err = inventory.OpenQueue(a.Store, a.state.AgentID)
	if err != nil {
		// The queue starts empty; the next collection sends the current accounts again.
		a.Logger.Error("could not read the account snapshot queue", "err", err)
	}
	a.openPersistenceQueue()
	a.openExposureQueue()
	a.openPostureQueue()
	a.agentEvent("agent.started", "info", fmt.Sprintf("Monitoring agent %s started", a.Version), nil)
	a.warnAboutMode()
	a.hashBinary()
	a.setupResponse()
	a.setupIsolation(ctx)
	a.syncEarlyLock()
	// A key from an older version is encrypted once no older version can come back (see
	// protectKey); while a new version waits for its confirmation that is not yet so.
	if !a.Update.Pending {
		a.protectKey()
	}

	if a.Update.Pending {
		go func() {
			defer logging.Recover("update deadline")
			a.updateDeadline(ctx)
		}()
	}
	// The loops start over after a panic (logged with its stack) instead of ending the agent.
	go logging.Supervise(ctx, "sample loop", panicRestartDelay, a.sampleLoop)
	go logging.Supervise(ctx, "collect loop", panicRestartDelay, a.collectLoop)
	go logging.Supervise(ctx, "inventory loop", panicRestartDelay, a.inventoryLoop)
	go logging.Supervise(ctx, "persistence loop", panicRestartDelay, a.persistenceLoop)
	go logging.Supervise(ctx, "exposure loop", panicRestartDelay, a.exposureLoop)
	go logging.Supervise(ctx, "posture loop", panicRestartDelay, a.postureLoop)
	go logging.Supervise(ctx, "integrity loop", panicRestartDelay, a.integrityLoop)
	go logging.Supervise(ctx, "response loop", panicRestartDelay, a.responseLoop)
	go logging.Supervise(ctx, "isolation loop", panicRestartDelay, a.isolationLoop)
	go logging.Supervise(ctx, "removal loop", panicRestartDelay, a.removalLoop)
	go logging.Supervise(ctx, "protection loop", panicRestartDelay, a.protectionLoop)
	err = a.connectLoop(ctx)
	if ctx.Err() != nil {
		// Also when no connection was open to say it (the event is delivered at the next start).
		a.recordStop(ctx)
	}
	if cause := context.Cause(ctx); errors.Is(cause, update.ErrRestart) && parent.Err() == nil {
		return cause
	}
	if errors.Is(err, ErrRevoked) {
		if removeErr := a.selfRemove(ctx); removeErr != nil {
			return fmt.Errorf("%w; removing the agent failed: %w", err, removeErr)
		}
	}
	return err
}

// Config returns the configuration in use and its version (0 = defaults, none received yet).
func (a *Agent) Config() (config.Config, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg, a.cfgVersion
}

func (a *Agent) setConfig(cfg config.Config, version int) {
	a.mu.Lock()
	a.cfg, a.cfgVersion = cfg, version
	watchers := a.watchers
	a.mu.Unlock()
	for _, watcher := range watchers {
		select {
		case watcher <- struct{}{}:
		default:
		}
	}
}

// watch returns a channel that receives a signal after every configuration change.
func (a *Agent) watch() <-chan struct{} {
	ch := make(chan struct{}, 1)
	a.mu.Lock()
	a.watchers = append(a.watchers, ch)
	a.mu.Unlock()
	return ch
}

// loadCachedConfig starts with the last verified configuration, so a restart without network
// keeps the user's settings. The cache is verified again: it is only a file on disk.
func (a *Agent) loadCachedConfig() {
	a.setConfig(config.Default(), 0)
	raw, err := a.Store.ReadFile(configCacheFile)
	if err != nil {
		return
	}
	var signed config.Signed
	if json.Unmarshal(raw, &signed) != nil {
		return
	}
	cfg, err := config.Verify(a.state.ConfigSigningKey, a.state.AgentID, signed)
	if err != nil {
		a.Logger.Warn("ignoring cached configuration", "err", err)
		return
	}
	a.setConfig(cfg, signed.Version)
}

// ErrConfigRollback means an older configuration than the one in use was offered. Every version the platform signs
// is valid for ever, so without this check whoever can write to the connection could put an old one back (one
// that, say, had the logs turned off).
var ErrConfigRollback = errors.New("an older configuration than the one in use is refused")

// applyConfig verifies, applies and caches a configuration from the gateway.
func (a *Agent) applyConfig(signed config.Signed) error {
	cfg, err := config.Verify(a.state.ConfigSigningKey, a.state.AgentID, signed)
	if err != nil {
		return fmt.Errorf("verify configuration %d: %w", signed.Version, err)
	}
	if _, current := a.Config(); signed.Version < current {
		return fmt.Errorf("configuration %d (in use: %d): %w", signed.Version, current, ErrConfigRollback)
	}
	a.setConfig(cfg, signed.Version)
	// Which orders are accepted may have changed: the boot-time firewall lock follows "isolate".
	go func() {
		defer logging.Recover("sync the early lock")
		a.syncEarlyLock()
	}()
	if encoded, err := json.Marshal(signed); err == nil {
		if err := a.Store.WriteFile(configCacheFile, encoded); err != nil {
			a.Logger.Warn("could not cache configuration", "err", err)
		}
	}
	a.Logger.Info("configuration applied", "version", signed.Version)
	return nil
}

func (a *Agent) connectLoop(ctx context.Context) error {
	backoff := minBackoff
	var outageSince time.Time
	for {
		connected, err := a.session(ctx, func() {
			// Called once the new connection is authenticated.
			if !outageSince.IsZero() && time.Since(outageSince) >= outageWorthReporting {
				a.agentEvent("agent.connection.restored", "warning",
					fmt.Sprintf("Connection to the platform restored after %s; buffered events are being delivered",
						time.Since(outageSince).Round(time.Second)),
					map[string]any{"outageSec": int(time.Since(outageSince).Seconds()), "buffered": a.buffer.Pending()})
			}
			outageSince = time.Time{}
		})
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, ErrRevoked) {
			return err
		}
		if errors.Is(err, ErrForbidden) {
			// Not signed: the agent stays and tries again at the longest interval.
			backoff = maxBackoff
		}
		if errors.Is(err, update.ErrRestart) {
			a.restart(err)
			return err
		}
		if outageSince.IsZero() {
			outageSince = time.Now()
		}
		if connected {
			backoff = minBackoff
		}
		// Full jitter, so thousands of agents do not reconnect in the same second after an outage.
		wait := time.Duration(rand.Int64N(int64(backoff))) + minBackoff
		if a.isolated() {
			// A network adapter that comes up on an isolated machine stays up only for a short
			// while: the agent keeps trying, so that it can ask the platform what is the case.
			wait = isolatedRetry
		}
		a.Logger.Warn("disconnected; reconnecting", "err", err, "in", wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func (a *Agent) sampleLoop(ctx context.Context) {
	collector := a.Platform.Collector()
	changed := a.watch()
	warned := false
	for {
		cfg, _ := a.Config()
		timer := time.NewTimer(cfg.MetricsInterval())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-changed:
			timer.Stop()
			continue
		case <-timer.C:
		}
		sample, err := collector.Collect(ctx)
		if err != nil {
			if !warned {
				a.Logger.Warn("cannot collect metrics", "err", err)
				a.agentEvent("agent.metrics.unavailable", "warning",
					"Performance values cannot be measured on this machine: "+err.Error(), nil)
				warned = true
			}
			continue
		}
		a.evaluator.SetRules(thresholds.RulesFor(cfg, sample.Mounts()))
		for _, event := range a.evaluator.ObserveSample(sample) {
			a.Logger.Info("threshold event", "action", event.Action, "value", event.Value)
			a.store(logs.Event{
				Time:     event.At,
				Severity: event.Severity,
				Category: "performance",
				Message:  event.Message,
				Action:   event.Action,
				Fields:   map[string]any{"rule": event.Key, "value": event.Value, "threshold": event.Threshold},
			})
		}
	}
}

// Snapshot is for the status command: what the agent would report now.
func Snapshot(ctx context.Context, collector metrics.Collector) (metrics.Sample, error) {
	if _, err := collector.Collect(ctx); err != nil {
		return metrics.Sample{}, fmt.Errorf("collect metrics: %w", err)
	}
	time.Sleep(time.Second) // rates need two readings
	sample, err := collector.Collect(ctx)
	if err != nil {
		return metrics.Sample{}, fmt.Errorf("collect metrics: %w", err)
	}
	return sample, nil
}
