package agent

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
	"github.com/MunninWard/MunninWard-agent/internal/update"
)

type updateResult struct {
	version string
	err     error
}

func (a *Agent) sendUpdateStatus(ctx context.Context, conn transport.Conn, version, state, detail string) error {
	var detailPtr *string
	if detail != "" {
		if len(detail) > 500 {
			detail = detail[:500]
		}
		detailPtr = &detail
	}
	return a.send(ctx, conn, "update.status", "", protocol.UpdateStatus{Version: version, State: state, Detail: detailPtr})
}

// reportUpdate runs after each authentication: a new version confirms its update (it reached
// the platform), and an outcome seen at startup (rollback, failure) is reported once.
func (a *Agent) reportUpdate(ctx context.Context, conn transport.Conn) error {
	var confirmed *update.Outcome
	if a.Update.Pending {
		a.settleUpdate(func() { confirmed = update.Confirm(a.Store.Dir, a.Binary) })
	}
	if confirmed != nil {
		a.agentEvent("agent.update.installed", "info", fmt.Sprintf("Monitoring agent updated to %s", confirmed.Version),
			map[string]any{"version": confirmed.Version})
		a.Logger.Info("update confirmed", "version", confirmed.Version)
		a.Update.Outcome = confirmed
		// The old version is gone now, so the key may be stored in a format only this one reads.
		a.protectKey()
	}
	if outcome := a.Update.Outcome; outcome != nil {
		if err := a.sendUpdateStatus(ctx, conn, outcome.Version, outcome.State, outcome.Detail); err != nil {
			return fmt.Errorf("report update outcome: %w", err)
		}
		if outcome.State != "installed" {
			a.agentEvent("agent.update."+outcome.State, "warning",
				fmt.Sprintf("Update to %s was not completed (%s): %s", outcome.Version, outcome.State, outcome.Detail),
				map[string]any{"version": outcome.Version})
		}
		a.Update.Outcome = nil
	}
	return nil
}

// startUpdate verifies, downloads and swaps in an offered release in the background; the
// session keeps running until it is done.
func (a *Agent) startUpdate(ctx context.Context, conn transport.Conn, offer protocol.Update) error {
	if a.updateUnconfirmed() || !a.updating.CompareAndSwap(false, true) {
		return nil // an update is already under way
	}
	installer := update.Installer{
		StateDir: a.Store.Dir, Binary: a.Binary, Version: a.Version, ReleaseKey: a.ReleaseKey,
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Fetcher: a.Fetcher, Mode: a.state.Mode,
	}
	if a.Binary == "" {
		a.updating.Store(false)
		return a.sendUpdateStatus(ctx, conn, offer.Version, "failed", "the agent does not know its own binary")
	}
	a.Logger.Info("installing update", "version", offer.Version)
	if err := a.sendUpdateStatus(ctx, conn, offer.Version, "downloading", ""); err != nil {
		a.updating.Store(false)
		return fmt.Errorf("report update download: %w", err)
	}
	go func() {
		defer logging.Recover("update installer")
		// A panic fails the update (reported to the platform) instead of leaving it under way.
		err := logging.Catch("update installer", func() error {
			return installer.Install(ctx, offer.Version, offer.BaseURL, offer.Manifest, offer.ManifestSignature)
		})
		a.updateDone <- updateResult{version: offer.Version, err: err}
	}()
	return nil
}

// finishUpdate reports a failed update, or ends the session so the service manager starts the
// new binary.
func (a *Agent) finishUpdate(ctx context.Context, conn transport.Conn, result updateResult) error {
	a.updating.Store(false)
	if result.err != nil {
		a.Logger.Error("update failed", "version", result.version, "err", result.err)
		a.agentEvent("agent.update.failed", "warning", fmt.Sprintf("Update to %s failed: %s", result.version, result.err),
			map[string]any{"version": result.version})
		return a.sendUpdateStatus(ctx, conn, result.version, "failed", result.err.Error())
	}
	a.Logger.Info("update installed; restarting", "version", result.version)
	if err := conn.Close(websocket.StatusNormalClosure, "restarting for update"); err != nil {
		a.Logger.Warn("could not close the connection cleanly", "err", err)
	}
	return update.ErrRestart
}

// updateDeadline rolls a new version back when it has not reached the platform in time.
func (a *Agent) updateDeadline(ctx context.Context) {
	timer := time.NewTimer(update.Deadline)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	reason := fmt.Sprintf("version %s did not connect to the platform within %s", a.Version, update.Deadline)
	var err error
	if !a.settleUpdate(func() { err = update.RollBack(a.Store.Dir, a.Binary, reason) }) {
		return // confirmed in time
	}
	a.Logger.Error("rolling back the update", "reason", reason, "err", err)
	if errors.Is(err, update.ErrRestart) {
		a.restart(err)
	}
}

// settleUpdate runs either the confirmation or the rollback of a new version, never both.
func (a *Agent) settleUpdate(settle func()) bool {
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	if a.updateSettled {
		return false
	}
	a.updateSettled = true
	settle()
	return true
}

// updateUnconfirmed: this is a new version that has not reached the platform yet.
func (a *Agent) updateUnconfirmed() bool {
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	return a.Update.Pending && !a.updateSettled
}
