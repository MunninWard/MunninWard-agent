package agent

import (
	"context"
	"errors"
	"time"


	"github.com/MunninWard/MunninWard-agent/internal/guard"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
	"github.com/MunninWard/MunninWard-agent/internal/removal"
	"github.com/MunninWard/MunninWard-agent/internal/update"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// stopFlushTimeout is how long a stopping agent tries to deliver what is buffered. What does not
// get through stays buffered and goes out at the next start.
var stopFlushTimeout = 3 * time.Second

// Why the agent stopped (the "reason" field of agent.stopping).
const (
	StopService  = "service_stop"
	StopShutdown = "system_shutdown"
	StopUpdate   = "update"
)

// stopReason says why ctx ended: an update or rollback restart, the machine going down, or
// somebody stopping the service.
func (a *Agent) stopReason(ctx context.Context) string {
	cause := context.Cause(ctx)
	switch {
	case errors.Is(cause, update.ErrRestart):
		return StopUpdate
	case errors.Is(cause, platform.ErrSystemShutdown):
		return StopShutdown
	}
	if removal.Approved(a.Store.Dir, a.identityForRemoval(), time.Now()) {
		return StopRemoval
	}
	if reporter, ok := a.Platform.(platform.ShutdownReporter); ok && reporter.ShuttingDown() {
		return StopShutdown
	}
	return StopService
}

// recordStop buffers the event that says why the agent stops, once. A stop of the service by
// somebody is critical: it is how monitoring is switched off, and the platform has not approved it.
// The reason is also written to disk, so the guard can tell a stop for an update from one that was
// nobody's business.
func (a *Agent) recordStop(ctx context.Context) {
	if !a.stopRecorded.CompareAndSwap(false, true) {
		return
	}
	reason := a.stopReason(ctx)
	if err := guard.WriteLastStop(a.Store.Dir, reason, time.Now()); err != nil {
		a.Logger.Warn("could not record why the agent stops", "err", err)
	}
	severity, message := "info", "The monitoring agent stops for an update"
	switch reason {
	case StopService:
		severity, message = "critical", "The monitoring agent was stopped without the platform's approval; the guard starts it again"
	case StopShutdown:
		message = "The monitoring agent stops because the machine is shutting down"
	case StopRemoval:
		message = "The monitoring agent stops because it is being removed with the platform's approval"
	}
	a.agentEvent("agent.stopping", severity, message, map[string]any{"reason": reason})
}

// announceStop records why the agent stops and tries to deliver what is buffered, for at most
// stopFlushTimeout. The connection is still open: the reader does not end with ctx.
func (a *Agent) announceStop(ctx context.Context, conn transport.Conn, frames <-chan protocol.Envelope,
	readErr <-chan error, inflight *bool, flushWith func(context.Context) error) {
	defer logging.Recover("announce stop")
	a.recordStop(ctx)
	stopCtx, cancel := context.WithTimeout(context.Background(), stopFlushTimeout)
	defer cancel()
	// A batch may be on its way already: wait for its answer, then send what came after.
	for round := 0; round < 3 && a.buffer.Pending() > 0; round++ {
		if !*inflight {
			if err := flushWith(stopCtx); err != nil || !*inflight {
				return
			}
		}
		for *inflight {
			select {
			case frame := <-frames:
				// Only the answers to event batches matter now: nothing new is started while stopping.
				if frame.Type != "ack" && frame.Type != "error" {
					continue
				}
				if err := a.handle(stopCtx, conn, frame, inflight); err != nil {
					return
				}
			case <-readErr:
				return
			case <-stopCtx.Done():
				return
			}
		}
	}
}
