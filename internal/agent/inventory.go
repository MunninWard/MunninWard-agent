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
	"github.com/MunninWard/MunninWard-agent/platform"
)

const (
	inventoryIDPrefix = "inv-"
	// A snapshot without an answer is sent again after this long.
	inventoryReplyTimeout = 2 * time.Minute
	// Collecting the accounts may not take longer than this.
	inventoryTimeout = time.Minute
	// A failing collection is logged and reported at most this often.
	inventoryFailureEvery = time.Hour
)

// inventoryLoop looks at the machine's accounts at the configured interval and queues a
// snapshot when something changed. The session delivers the queue.
func (a *Agent) inventoryLoop(ctx context.Context) {
	lister, ok := a.Platform.(platform.AccountLister)
	if !ok || a.inventory == nil {
		return
	}
	configChanged := a.watch()
	var failureReported time.Time
	for {
		cfg, _ := a.Config()
		enabled, interval := cfg.InventorySettings()
		if enabled {
			if err := a.collectInventory(ctx, lister); err != nil && ctx.Err() == nil {
				if time.Since(failureReported) >= inventoryFailureEvery {
					failureReported = time.Now()
					a.Logger.Error("could not list the user accounts", "err", err)
					a.agentEvent("agent.inventory.failed", "warning", "The user accounts could not be read: "+err.Error(), nil)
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

// collectInventory queues the current accounts if they differ from the last snapshot.
func (a *Agent) collectInventory(ctx context.Context, lister platform.AccountLister) error {
	return logging.Catch("account inventory", func() error {
		collectCtx, cancel := context.WithTimeout(ctx, inventoryTimeout)
		defer cancel()
		snapshot, err := lister.Accounts(collectCtx)
		if err != nil {
			return err
		}
		data, hash, err := inventory.Encode(snapshot)
		if err != nil {
			return err
		}
		queued, dropped, err := a.inventory.Add(data, hash, time.Now())
		if err != nil {
			return fmt.Errorf("queue the account snapshot: %w", err)
		}
		if dropped > 0 {
			a.agentEvent("agent.inventory.dropped", "warning",
				fmt.Sprintf("%d account snapshots were dropped while the platform could not be reached", dropped),
				map[string]any{"dropped": dropped})
		}
		if queued {
			a.Logger.Info("account snapshot queued", "accounts", len(snapshot.Accounts), "complete", snapshot.Complete)
		}
		return nil
	})
}

// sendInventory delivers the oldest queued snapshot, one at a time, signed with the agent key.
func (a *Agent) sendInventory(ctx context.Context, conn transport.Conn, sentAt *time.Time) error {
	if a.inventory == nil || time.Now().Before(a.inventoryPausedUntil()) {
		return nil
	}
	if !sentAt.IsZero() && time.Since(*sentAt) < inventoryReplyTimeout {
		return nil
	}
	item, ok := a.inventory.Next()
	if !ok {
		return nil
	}
	snapshot := protocol.InventorySnapshot{
		Seq: item.Seq, TakenAt: item.TakenAt, PreviousHash: item.PreviousHash, Hash: item.Hash, Data: item.Data,
	}
	snapshot.Signature = identity.Sign(a.key, protocol.InventorySignaturePayload(a.state.AgentID, snapshot))
	*sentAt = time.Now()
	return a.send(ctx, conn, "inventory.snapshot", inventoryIDPrefix+strconv.FormatUint(item.Seq, 10), snapshot)
}

// inventoryReply handles the gateway's answer to a snapshot. It reports whether the frame was one.
func (a *Agent) inventoryReply(frameID string, refused *protocol.ErrorMessage, sentAt *time.Time) bool {
	text, ok := strings.CutPrefix(frameID, inventoryIDPrefix)
	if !ok {
		return false
	}
	*sentAt = time.Time{}
	seq, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		a.Logger.Warn("ignoring a snapshot reply with an invalid sequence", "id", frameID)
		return true
	}
	if refused != nil && refused.Code != protocol.ErrorInvalidInventory {
		// A temporary problem: the same snapshot is sent again.
		wait := time.Duration(refused.RetryAfterSec) * time.Second
		if wait <= 0 {
			wait = defaultRetryAfter
		}
		a.mu.Lock()
		a.pauseInventoryUntil = time.Now().Add(wait)
		a.mu.Unlock()
		a.Logger.Warn("gateway did not store the account snapshot; retrying later", "code", refused.Code, "in", wait)
		return true
	}
	if refused != nil {
		// It can never be accepted; keeping it would block the ones after it.
		a.Logger.Error("gateway refused the account snapshot", "code", refused.Code, "message", refused.Message)
		a.agentEvent("agent.inventory.refused", "warning", "The platform refused an account snapshot: "+refused.Message, nil)
	}
	if err := a.inventory.Remove(seq); err != nil {
		a.Logger.Error("could not remove a delivered account snapshot", "err", err)
	}
	return true
}

func (a *Agent) inventoryPausedUntil() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pauseInventoryUntil
}
