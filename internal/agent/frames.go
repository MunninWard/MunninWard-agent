package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/secure"
)

// maxViolationKinds keeps what is waiting to be reported small: a relay that sends garbage all day must not fill the memory.
const maxViolationKinds = 8

// requireSigned says whether this agent refuses a connection without signed frames: the split agent's
// core always does (it cannot see who is at the other end), and any agent does once it has been connected
// with signed frames (so that the signatures cannot be taken away again).
func (a *Agent) requireSigned() bool {
	return a.RequireSigned || a.state.Frames == protocol.FramesSigned
}

// noteViolation is told about every refused frame. It is logged at once (the platform is perhaps not
// reachable) and reported as a critical event on the next connection that works.
func (a *Agent) noteViolation(v *secure.ViolationError) {
	defer func() { _ = recover() }()
	a.Logger.Error("a frame from the platform was refused", "kind", v.Kind, "detail", v.Detail)
	a.violationMu.Lock()
	defer a.violationMu.Unlock()
	if a.violations == nil {
		a.violations = map[string]int{}
	}
	if _, known := a.violations[v.Kind]; known || len(a.violations) < maxViolationKinds {
		a.violations[v.Kind]++
	}
}

// reportViolations turns what was refused since the last connection into critical events. The text holds
// the kind and the number, never the frame.
func (a *Agent) reportViolations() {
	a.violationMu.Lock()
	seen := a.violations
	a.violations = nil
	a.violationMu.Unlock()
	kinds := make([]string, 0, len(seen))
	for kind := range seen {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		fields := map[string]any{"kind": kind, "count": seen[kind]}
		if kind == secure.KindUnsigned {
			a.agentEvent("agent.downgrade.attempted", "critical",
				"A connection that claimed to be the platform tried to talk to this agent without signatures; it was refused", fields)
			continue
		}
		a.agentEvent("agent.frame.rejected", "critical",
			"A frame that claimed to come from the platform did not check out; the connection was ended", fields)
	}
}

// signedFrameKeys are what the signed frames of a connection use. The gateway's key is the one this agent has pinned.
func (a *Agent) signedFrameKeys(gatewayNonce, agentNonce string, signKey ed25519.PrivateKey) (secure.Keys, error) {
	pinned, err := base64.RawURLEncoding.DecodeString(a.state.ConfigSigningKey)
	if err != nil || len(pinned) != ed25519.PublicKeySize {
		return secure.Keys{}, errors.New("the pinned signing key is invalid")
	}
	return secure.Keys{
		AgentID: a.state.AgentID, GatewayNonce: gatewayNonce, AgentNonce: agentNonce,
		Sign: signKey, Verify: ed25519.PublicKey(pinned),
	}, nil
}

// newAgentNonce is the agent's half of a connection's identity (the gateway's first signed frame has to answer it).
func newAgentNonce() (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("make a nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// pinSignedFrames remembers that the platform has signed its frames to this agent: from now on an
// unsigned connection is refused.
func (a *Agent) pinSignedFrames() {
	if a.state.Frames == protocol.FramesSigned {
		return
	}
	state := a.state
	state.Frames = protocol.FramesSigned
	if err := a.Store.SaveState(state); err != nil {
		a.Logger.Error("could not remember that frames are signed", "err", err)
		return
	}
	a.state = state
}
