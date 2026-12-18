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
	"github.com/MunninWard/MunninWard-agent/internal/posture"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
	"github.com/MunninWard/MunninWard-agent/platform"
)

const (
	postureIDPrefix = "pos-"
	postureFile     = "posture.json"
	// A snapshot without an answer is sent again after this long.
	postureReplyTimeout = 2 * time.Minute
	// The checks together may not take longer than this.
	postureTimeout = 3 * time.Minute
	// A failing run is logged and reported at most this often.
	postureFailureEvery = time.Hour
)

// postureLoop runs the security checks at the configured interval and queues a snapshot when a
// result changed. The checks only read; nothing on the machine is changed.
func (a *Agent) postureLoop(ctx context.Context) {
	checker, ok := a.Platform.(platform.PostureChecker)
	if !ok || a.posture == nil {
		return
	}
	configChanged := a.watch()
	var failureReported time.Time
	for {
		cfg, _ := a.Config()
		enabled, interval := cfg.PostureSettings()
		if enabled {
			if err := a.collectPosture(ctx, checker); err != nil && ctx.Err() == nil {
				if time.Since(failureReported) >= postureFailureEvery {
					failureReported = time.Now()
					a.Logger.Error("could not run the security checks", "err", err)
					a.agentEvent("agent.posture.failed", "warning", "The security checks could not be run: "+err.Error(), nil)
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

// collectPosture queues the current results if they differ from the last ones.
func (a *Agent) collectPosture(ctx context.Context, checker platform.PostureChecker) error {
	return logging.Catch("posture checks", func() error {
		collectCtx, cancel := context.WithTimeout(ctx, postureTimeout)
		defer cancel()
		snapshot, err := checker.Posture(collectCtx)
		if err != nil {
			return err
		}
		data, hash, err := posture.Encode(snapshot)
		if err != nil {
			return err
		}
		queued, dropped, err := a.posture.Add(data, hash, time.Now())
		if err != nil {
			return fmt.Errorf("queue the snapshot: %w", err)
		}
		if dropped > 0 {
			a.agentEvent("agent.posture.dropped", "warning",
				fmt.Sprintf("%d results of the security checks were dropped while the platform could not be reached", dropped),
				map[string]any{"dropped": dropped})
		}
		if queued {
			a.Logger.Info("posture snapshot queued", "checks", len(snapshot.Checks), "complete", snapshot.Complete)
		}
		return nil
	})
}

// sendPosture delivers the oldest queued snapshot, one at a time, signed with the agent key.
func (a *Agent) sendPosture(ctx context.Context, conn transport.Conn, sentAt *time.Time) error {
	if a.posture == nil || time.Now().Before(a.posturePausedUntil()) {
		return nil
	}
	if !sentAt.IsZero() && time.Since(*sentAt) < postureReplyTimeout {
		return nil
	}
	item, ok := a.posture.Next()
	if !ok {
		return nil
	}
	snapshot := protocol.PostureSnapshot{
		Seq: item.Seq, TakenAt: item.TakenAt, PreviousHash: item.PreviousHash, Hash: item.Hash, Data: item.Data,
	}
	snapshot.Signature = identity.Sign(a.key, protocol.PostureSignaturePayload(a.state.AgentID, snapshot))
	*sentAt = time.Now()
	return a.send(ctx, conn, "posture.snapshot", postureIDPrefix+strconv.FormatUint(item.Seq, 10), snapshot)
}

// postureReply handles the gateway's answer to a snapshot. It reports whether the frame was one.
func (a *Agent) postureReply(frameID string, refused *protocol.ErrorMessage, sentAt *time.Time) bool {
	text, ok := strings.CutPrefix(frameID, postureIDPrefix)
	if !ok {
		return false
	}
	*sentAt = time.Time{}
	seq, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		a.Logger.Warn("ignoring a posture reply with an invalid sequence", "id", frameID)
		return true
	}
	if refused != nil && refused.Code != protocol.ErrorInvalidPosture {
		wait := time.Duration(refused.RetryAfterSec) * time.Second
		if wait <= 0 {
			wait = defaultRetryAfter
		}
		a.mu.Lock()
		a.pausePostureUntil = time.Now().Add(wait)
		a.mu.Unlock()
		a.Logger.Warn("gateway did not store the posture snapshot; retrying later", "code", refused.Code, "in", wait)
		return true
	}
	if refused != nil {
		// It can never be accepted; keeping it would block the ones after it.
		a.Logger.Error("gateway refused the posture snapshot", "code", refused.Code, "message", refused.Message)
		a.agentEvent("agent.posture.refused", "warning", "The platform refused the results of the security checks: "+refused.Message, nil)
	}
	if err := a.posture.Remove(seq); err != nil {
		a.Logger.Error("could not remove a delivered posture snapshot", "err", err)
	}
	return true
}

func (a *Agent) posturePausedUntil() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pausePostureUntil
}

// openPostureQueue opens the queue next to the other ones.
func (a *Agent) openPostureQueue() {
	queue, err := inventory.OpenQueueFile(a.Store, a.state.AgentID, postureFile)
	a.posture = queue
	if err != nil {
		// The queue starts empty; the next run sends the current state again.
		a.Logger.Error("could not read the posture snapshot queue", "err", err)
	}
}
