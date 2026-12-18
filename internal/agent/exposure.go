package agent

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"


	"github.com/MunninWard/MunninWard-agent/internal/exposure"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/inventory"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
	"github.com/MunninWard/MunninWard-agent/platform"
)

const (
	exposureIDPrefix = "exp-"
	exposureFile     = "exposure.json"
	// A snapshot without an answer is sent again after this long.
	exposureReplyTimeout = 2 * time.Minute
	// Listing the machine may not take longer than this.
	exposureTimeout = 2 * time.Minute
	// A failing listing is logged and reported at most this often.
	exposureFailureEvery = time.Hour
)

// exposureLoop lists the listening ports and the installed packages at the configured interval and
// queues a snapshot when something changed. The session delivers the queue.
func (a *Agent) exposureLoop(ctx context.Context) {
	lister, ok := a.Platform.(platform.ExposureLister)
	if !ok || a.exposure == nil {
		return
	}
	configChanged := a.watch()
	var failureReported time.Time
	for {
		cfg, _ := a.Config()
		enabled, interval := cfg.ExposureSettings()
		if enabled {
			if err := a.collectExposure(ctx, lister); err != nil && ctx.Err() == nil {
				if time.Since(failureReported) >= exposureFailureEvery {
					failureReported = time.Now()
					a.Logger.Error("could not list ports and packages", "err", err)
					a.agentEvent("agent.exposure.failed", "warning", "Open ports and installed packages could not be listed: "+err.Error(), nil)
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

// collectExposure queues the current list if it differs from the last one.
func (a *Agent) collectExposure(ctx context.Context, lister platform.ExposureLister) error {
	return logging.Catch("exposure listing", func() error {
		collectCtx, cancel := context.WithTimeout(ctx, exposureTimeout)
		defer cancel()
		snapshot, err := lister.Exposure(collectCtx)
		if err != nil {
			return err
		}
		data, hash, err := exposure.Encode(snapshot)
		if err != nil {
			return err
		}
		queued, dropped, err := a.exposure.Add(data, hash, time.Now())
		if err != nil {
			return fmt.Errorf("queue the snapshot: %w", err)
		}
		if dropped > 0 {
			a.agentEvent("agent.exposure.dropped", "warning",
				fmt.Sprintf("%d lists of ports and packages were dropped while the platform could not be reached", dropped),
				map[string]any{"dropped": dropped})
		}
		if queued {
			a.Logger.Info("exposure snapshot queued", "entries", len(snapshot.Entries), "complete", snapshot.Complete)
		}
		return nil
	})
}

// sendExposure delivers the oldest queued snapshot, one at a time, signed with the agent key.
func (a *Agent) sendExposure(ctx context.Context, conn transport.Conn, sentAt *time.Time) error {
	if a.exposure == nil || time.Now().Before(a.exposurePausedUntil()) {
		return nil
	}
	if !sentAt.IsZero() && time.Since(*sentAt) < exposureReplyTimeout {
		return nil
	}
	item, ok := a.exposure.Next()
	if !ok {
		return nil
	}
	snapshot := protocol.ExposureSnapshot{
		Seq: item.Seq, TakenAt: item.TakenAt, PreviousHash: item.PreviousHash, Hash: item.Hash, Data: item.Data,
	}
	snapshot.Signature = identity.Sign(a.key, protocol.ExposureSignaturePayload(a.state.AgentID, snapshot))
	*sentAt = time.Now()
	return a.send(ctx, conn, "exposure.snapshot", exposureIDPrefix+strconv.FormatUint(item.Seq, 10), snapshot)
}

// exposureReply handles the gateway's answer to a snapshot. It reports whether the frame was one.
func (a *Agent) exposureReply(frameID string, refused *protocol.ErrorMessage, sentAt *time.Time) bool {
	text, ok := strings.CutPrefix(frameID, exposureIDPrefix)
	if !ok {
		return false
	}
	*sentAt = time.Time{}
	seq, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		a.Logger.Warn("ignoring an exposure reply with an invalid sequence", "id", frameID)
		return true
	}
	if refused != nil && refused.Code != protocol.ErrorInvalidExposure {
		wait := time.Duration(refused.RetryAfterSec) * time.Second
		if wait <= 0 {
			wait = defaultRetryAfter
		}
		a.mu.Lock()
		a.pauseExposureUntil = time.Now().Add(wait)
		a.mu.Unlock()
		a.Logger.Warn("gateway did not store the exposure snapshot; retrying later", "code", refused.Code, "in", wait)
		return true
	}
	if refused != nil {
		// It can never be accepted; keeping it would block the ones after it.
		a.Logger.Error("gateway refused the exposure snapshot", "code", refused.Code, "message", refused.Message)
		a.agentEvent("agent.exposure.refused", "warning", "The platform refused a list of ports and packages: "+refused.Message, nil)
	}
	if err := a.exposure.Remove(seq); err != nil {
		a.Logger.Error("could not remove a delivered exposure snapshot", "err", err)
	}
	return true
}

func (a *Agent) exposurePausedUntil() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pauseExposureUntil
}

// openExposureQueue opens the queue next to the other ones.
func (a *Agent) openExposureQueue() {
	queue, err := inventory.OpenQueueFile(a.Store, a.state.AgentID, exposureFile)
	a.exposure = queue
	if err != nil {
		// The queue starts empty; the next listing sends the current state again.
		a.Logger.Error("could not read the exposure snapshot queue", "err", err)
	}
}
