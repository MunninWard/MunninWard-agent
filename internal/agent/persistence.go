package agent

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"


	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/inventory"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
	"github.com/MunninWard/MunninWard-agent/internal/watch"
	"github.com/MunninWard/MunninWard-agent/platform"
)

const (
	persistenceIDPrefix = "per-"
	persistenceFile     = "persistence.json"
	// A snapshot without an answer is sent again after this long.
	persistenceReplyTimeout = 2 * time.Minute
	// Listing the machine may not take longer than this.
	persistenceTimeout = 2 * time.Minute
	// A failing listing is logged and reported at most this often.
	persistenceFailureEvery = time.Hour
)

// persistenceLoop lists what persists on the machine (services, scheduled jobs, autostart entries,
// configuration files) at the configured interval and queues a snapshot when something changed.
// The session delivers the queue.
func (a *Agent) persistenceLoop(ctx context.Context) {
	lister, ok := a.Platform.(platform.PersistenceLister)
	if !ok || a.persistence == nil {
		return
	}
	configChanged := a.watch()
	var failureReported time.Time
	for {
		cfg, _ := a.Config()
		enabled, interval, paths := cfg.PersistenceSettings()
		if enabled {
			if err := a.collectPersistence(ctx, lister, paths); err != nil && ctx.Err() == nil {
				if time.Since(failureReported) >= persistenceFailureEvery {
					failureReported = time.Now()
					a.Logger.Error("could not list services and files", "err", err)
					a.agentEvent("agent.persistence.failed", "warning", "Services, scheduled jobs and files could not be listed: "+err.Error(), nil)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		case <-configChanged:
		}
	}
}

// collectPersistence queues the current list if it differs from the last one.
func (a *Agent) collectPersistence(ctx context.Context, lister platform.PersistenceLister, paths []string) error {
	return logging.Catch("persistence listing", func() error {
		collectCtx, cancel := context.WithTimeout(ctx, persistenceTimeout)
		defer cancel()
		snapshot, err := lister.Persistence(collectCtx)
		if err != nil {
			return err
		}
		watch.AddPaths(&snapshot, paths)
		data, hash, err := watch.Encode(snapshot)
		if err != nil {
			return err
		}
		queued, dropped, err := a.persistence.Add(data, hash, time.Now())
		if err != nil {
			return fmt.Errorf("queue the snapshot: %w", err)
		}
		if dropped > 0 {
			a.agentEvent("agent.persistence.dropped", "warning",
				fmt.Sprintf("%d lists of services and files were dropped while the platform could not be reached", dropped),
				map[string]any{"dropped": dropped})
		}
		if queued {
			a.Logger.Info("persistence snapshot queued", "entries", len(snapshot.Entries), "complete", snapshot.Complete)
		}
		return nil
	})
}

// sendPersistence delivers the oldest queued snapshot, one at a time, signed with the agent key.
func (a *Agent) sendPersistence(ctx context.Context, conn transport.Conn, sentAt *time.Time) error {
	if a.persistence == nil || time.Now().Before(a.persistencePausedUntil()) {
		return nil
	}
	if !sentAt.IsZero() && time.Since(*sentAt) < persistenceReplyTimeout {
		return nil
	}
	item, ok := a.persistence.Next()
	if !ok {
		return nil
	}
	snapshot := protocol.PersistenceSnapshot{
		Seq: item.Seq, TakenAt: item.TakenAt, PreviousHash: item.PreviousHash, Hash: item.Hash, Data: item.Data,
	}
	snapshot.Signature = identity.Sign(a.key, protocol.PersistenceSignaturePayload(a.state.AgentID, snapshot))
	*sentAt = time.Now()
	return a.send(ctx, conn, "persistence.snapshot", persistenceIDPrefix+strconv.FormatUint(item.Seq, 10), snapshot)
}

// persistenceReply handles the gateway's answer to a snapshot. It reports whether the frame was one.
func (a *Agent) persistenceReply(frameID string, refused *protocol.ErrorMessage, sentAt *time.Time) bool {
	text, ok := strings.CutPrefix(frameID, persistenceIDPrefix)
	if !ok {
		return false
	}
	*sentAt = time.Time{}
	seq, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		a.Logger.Warn("ignoring a persistence reply with an invalid sequence", "id", frameID)
		return true
	}
	if refused != nil && refused.Code != protocol.ErrorInvalidPersistence {
		wait := time.Duration(refused.RetryAfterSec) * time.Second
		if wait <= 0 {
			wait = defaultRetryAfter
		}
		a.mu.Lock()
		a.pausePersistenceUntil = time.Now().Add(wait)
		a.mu.Unlock()
		a.Logger.Warn("gateway did not store the persistence snapshot; retrying later", "code", refused.Code, "in", wait)
		return true
	}
	if refused != nil {
		// It can never be accepted; keeping it would block the ones after it.
		a.Logger.Error("gateway refused the persistence snapshot", "code", refused.Code, "message", refused.Message)
		a.agentEvent("agent.persistence.refused", "warning", "The platform refused a list of services and files: "+refused.Message, nil)
	}
	if err := a.persistence.Remove(seq); err != nil {
		a.Logger.Error("could not remove a delivered persistence snapshot", "err", err)
	}
	return true
}

func (a *Agent) persistencePausedUntil() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pausePersistenceUntil
}

// openPersistenceQueue opens the queue next to the account one.
func (a *Agent) openPersistenceQueue() {
	queue, err := inventory.OpenQueueFile(a.Store, a.state.AgentID, persistenceFile)
	a.persistence = queue
	if err != nil {
		// The queue starts empty; the next listing sends the current state again.
		a.Logger.Error("could not read the persistence snapshot queue", "err", err)
	}
}
