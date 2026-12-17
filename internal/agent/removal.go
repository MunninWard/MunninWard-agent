package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/removal"
	"github.com/MunninWard/MunninWard-agent/internal/response"
)

// ErrForbidden means the platform closed the connection as forbidden without a signed revoked
// message. Nothing is removed: whoever can reach the connection could have sent it.
var ErrForbidden = errors.New("the platform refused the connection as forbidden, without a signed revoked message")

// StopRemoval is the stop reason of a removal somebody got the platform's approval for.
const StopRemoval = "removal"

// removalPollEvery is how often the service looks for a removal request from the command line.
const removalPollEvery = time.Second

// identityForRemoval is what a removal proof is checked against.
func (a *Agent) identityForRemoval() removal.Identity {
	return removal.Identity{AgentID: a.state.AgentID, PublicKey: identity.PublicKey(a.key), SigningKey: a.state.ConfigSigningKey}
}

// removalLoop picks up what `muninnward-agent uninstall` asks. The attempt is a critical event at
// once, whether or not the code is right, so removing the agent is never silent.
func (a *Agent) removalLoop(ctx context.Context) {
	ticker := time.NewTicker(removalPollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.takeRemovalRequest()
		}
	}
}

func (a *Agent) takeRemovalRequest() {
	defer logging.Recover("removal request")
	request, ok, err := removal.TakeRequest(a.Store.Dir)
	if err != nil {
		a.Logger.Warn("could not read a removal request", "err", err)
		return
	}
	if !ok {
		return
	}
	a.agentEvent("agent.removal.requested", "critical",
		"Somebody asked to remove the monitoring agent from this machine",
		map[string]any{
			"requestId": request.ID, "purge": request.Purge, "codeGiven": request.Code != "",
			"user": request.Origin.User, "terminal": request.Origin.Terminal, "remote": request.Origin.Remote,
		})
	a.Logger.Error("a removal of the agent was requested", "user", request.Origin.User, "remote", request.Origin.Remote, "codeGiven", request.Code != "")
	if request.Code == "" {
		a.writeDenial(request.ID, "no_code", 0)
		return
	}
	select {
	case a.removalRequests <- request:
	default:
		a.writeDenial(request.ID, "busy", 0)
	}
}

func (a *Agent) writeDenial(requestID, code string, attemptsLeft int) {
	if err := removal.WriteDenial(a.Store.Dir, removal.Denial{RequestID: requestID, Code: code, AttemptsLeft: attemptsLeft}); err != nil {
		a.Logger.Warn("could not record the refusal of a removal", "err", err)
	}
}

// sendRemoval asks the platform to check the code. The critical event goes out first.
func (a *Agent) sendRemoval(ctx context.Context, conn *websocket.Conn, request removal.Request, supported bool, flush func() error) error {
	if err := flush(); err != nil {
		return err
	}
	if !supported {
		a.writeDenial(request.ID, "unsupported", 0)
		return nil
	}
	a.mu.Lock()
	a.pendingRemoval = &request
	a.mu.Unlock()
	return a.send(ctx, conn, "removal.verify", request.ID, protocol.RemovalVerify{RequestID: request.ID, Code: request.Code, Purge: request.Purge})
}

// handleRemovalDenied records that the platform refused the code.
func (a *Agent) handleRemovalDenied(frame protocol.Envelope) {
	var denied protocol.RemovalDenied
	if err := json.Unmarshal(frame.Payload, &denied); err != nil {
		a.Logger.Warn("invalid removal.denied frame", "err", err)
		return
	}
	a.mu.Lock()
	pending := a.pendingRemoval
	if pending != nil && pending.ID == denied.RequestID {
		a.pendingRemoval = nil
	}
	a.mu.Unlock()
	a.agentEvent("agent.removal.code_failed", "critical",
		"A removal code for this agent was refused ("+denied.Code+")",
		map[string]any{"requestId": denied.RequestID, "reason": denied.Code, "attemptsLeft": denied.AttemptsLeft})
	a.writeDenial(denied.RequestID, denied.Code, denied.AttemptsLeft)
}

// handleRemovalOrder takes a remove_agent order: only one that answers the request waiting on this
// machine, and only once, is stored as the proof the command line checks again.
func (a *Agent) handleRemovalOrder(ctx context.Context, conn *websocket.Conn, order protocol.ActionOrder) {
	state, code := response.StateRefused, response.CodeParams
	defer func() {
		_ = a.send(ctx, conn, "action.result", order.ID, protocol.ActionResult{ID: order.ID, State: state, Code: code})
	}()
	a.mu.Lock()
	pending := a.pendingRemoval
	a.mu.Unlock()
	if pending == nil {
		return
	}
	approval := removal.Approval{Kind: removal.KindOrder, Order: &order, Purge: pending.Purge, At: time.Now().UTC()}
	if err := removal.VerifyApproval(approval, a.identityForRemoval(), pending.ID, time.Now()); err != nil {
		a.Logger.Error("a removal order was refused", "err", err)
		a.agentEvent("agent.removal.code_failed", "critical", "A removal order did not verify", map[string]any{"requestId": pending.ID})
		code = response.CodeSignature
		return
	}
	a.mu.Lock()
	a.pendingRemoval = nil
	a.mu.Unlock()
	if err := removal.ExpectStop(a.Store.Dir, time.Now()); err != nil {
		a.Logger.Warn("could not record the expected stop", "err", err)
	}
	if err := removal.WriteApproval(a.Store.Dir, approval); err != nil {
		a.Logger.Error("could not store the removal approval", "err", err)
		state, code = response.StateFailed, response.CodeInternalError
		return
	}
	a.agentEvent("agent.removal.approved", "warning", "The platform approved the removal of this agent", map[string]any{"requestId": pending.ID})
	state, code = response.StateDone, response.CodeOK
}

// checkRevoked decides whether a revoked message is the platform's. A signed one ends the agent
// (ErrRevoked); anything else is only reported.
func (a *Agent) checkRevoked(raw json.RawMessage) error {
	var message protocol.Revoked
	if err := json.Unmarshal(raw, &message); err != nil {
		return a.unsignedRevoked(fmt.Errorf("invalid message: %w", err))
	}
	if err := removal.VerifyRevoked(&message, a.identityForRemoval(), time.Now()); err != nil {
		return a.unsignedRevoked(err)
	}
	a.revoked = &message
	return ErrRevoked
}

func (a *Agent) unsignedRevoked(cause error) error {
	a.Logger.Error("the platform said the agent is revoked, but not in a way that verifies; nothing is removed", "err", cause)
	a.agentEvent("agent.revoked.unsigned", "error", "A message said this agent was revoked, but it was not signed by the platform: "+cause.Error(), nil)
	return fmt.Errorf("%w: %w", ErrForbidden, cause)
}

// selfRemove hands a verified revoked message to the part that removes the agent, and waits to be
// stopped by it. Without such a part the identity is removed, as before.
func (a *Agent) selfRemove(ctx context.Context) error {
	if a.revoked == nil || a.SelfRemove == nil {
		a.Logger.Error("access revoked by the platform; removing identity. Re-install or pair to continue.")
		return a.Store.Remove()
	}
	a.Logger.Error("the platform revoked this agent; removing the agent from this machine")
	a.agentEvent("agent.removed", "warning", "The agent was revoked by the platform and removes itself from this machine", nil)
	if err := removal.ExpectStop(a.Store.Dir, time.Now()); err != nil {
		a.Logger.Warn("could not record the expected stop", "err", err)
	}
	approval := removal.Approval{Kind: removal.KindRevoked, Revoked: a.revoked, Purge: true, At: time.Now().UTC()}
	if err := removal.WriteApproval(a.Store.Dir, approval); err != nil {
		return fmt.Errorf("store the revoked message: %w", err)
	}
	if err := a.SelfRemove(); err != nil {
		return fmt.Errorf("start the removal: %w", err)
	}
	// The removal stops this service; the wait only covers a removal that does not.
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Minute):
	}
	return nil
}
