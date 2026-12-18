package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
)

// Signed frames (agent 0.5.10, docs/agent-split-plan.md).
//
// In the split agent the connection to the platform is held by a program that has no key and no
// rights (the relay), so TLS no longer proves to the core who is on the other end. Every frame is
// therefore signed by its sender: the agent with its own key, the gateway with the configuration
// signing key the agent has pinned. The receiver checks the signature before it looks at what the
// frame says, and checks that the frame is the next one of this connection, so that a frame cannot
// be altered, left out, repeated, reordered, moved to another connection or sent the other way.
//
// A signed frame is not an Envelope: the payload travels as a text (Body), so that the bytes that
// were signed are the bytes that arrive, whatever the receiver's JSON library does with numbers.

// FramesSigned is the name of this frame mode, as the agent says it in its auth message and as the gateway stores it.
const FramesSigned = "signed-v1"

// Directions of a frame.
const (
	DirAgentToGateway = "a2g"
	DirGatewayToAgent = "g2a"
)

// SignedFrame is a frame on the wire in signed mode. Seq counts from 1 in each direction; the hello
// of the gateway is number 0.
type SignedFrame struct {
	V    int    `json:"v"`
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
	Seq  uint64 `json:"seq"`
	// Body is the payload as JSON text.
	Body string `json:"body"`
	Sig  string `json:"sig"`
}

var (
	frameTypePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	frameIDPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{0,128}$`)
)

// ValidFrameType says whether a type can be signed: the signed text has no room for a separator inside it.
func ValidFrameType(kind string) bool { return frameTypePattern.MatchString(kind) }

// ValidFrameID says whether an id can be signed.
func ValidFrameID(id string) bool { return frameIDPattern.MatchString(id) }

// FrameText is what is signed for a frame. It names the agent, both nonces of the connection (the
// gateway's from its hello, the agent's from its auth: a frame of another connection does not fit),
// the direction, the number, the type, the id and a hash of the body.
func FrameText(agentID, gatewayNonce, agentNonce, dir string, seq uint64, kind, id, body string) string {
	sum := sha256.Sum256([]byte(body))
	return fmt.Sprintf("muninnward-frame:v%d:%s:%s:%s:%s:%d:%s:%s:%s",
		Version, agentID, gatewayNonce, agentNonce, dir, seq, kind, id, hex.EncodeToString(sum[:]))
}

// AuthChallengeSigned is what the agent signs in auth when frames are signed: the same proof of the key
// as AuthChallenge, with the agent's own nonce (the gateway's first signed frame has to answer it) and
// the frame mode in it, so that nobody can change the mode on the way.
func AuthChallengeSigned(nonce, agentID string, timestampMs int64, agentNonce string) string {
	return fmt.Sprintf("muninnward-agent-auth-signed:v%d:%s:%s:%s:%d:%s", Version, FramesSigned, nonce, agentID, timestampMs, agentNonce)
}
