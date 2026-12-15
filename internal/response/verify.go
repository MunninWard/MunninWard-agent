package response

import (
	"crypto/ed25519"
	"encoding/base64"
	"regexp"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

const (
	// MaxLifetime is the longest an order may be valid.
	MaxLifetime = 15 * time.Minute
	// clockSkew is how far ahead of this machine's clock the platform's clock may be.
	clockSkew = 2 * time.Minute
)

var orderID = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// Verifier checks that an order is the platform's and is still valid.
type Verifier struct {
	AgentID string
	// SigningKey is the pinned configuration key, read for each order (it can be replaced).
	SigningKey func() string
	Now        func() time.Time
}

// Verify refuses an order that is not signed with the pinned key for this agent, is not valid
// now, or lives longer than allowed. The signature covers the agent, the order id, the action,
// both times and the parameters.
func (v Verifier) Verify(order protocol.ActionOrder) error {
	if !orderID.MatchString(order.ID) || order.Action == "" || len(order.Action) > 32 {
		return refuse(CodeParams)
	}
	key, err := base64.RawURLEncoding.DecodeString(v.SigningKey())
	if err != nil || len(key) != ed25519.PublicKeySize {
		return refuse(CodeSignature)
	}
	signature, err := base64.RawURLEncoding.DecodeString(order.Signature)
	if err != nil {
		return refuse(CodeSignature)
	}
	text, err := protocol.ActionOrderSignaturePayload(v.AgentID, order)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), []byte(text), signature) {
		return refuse(CodeSignature)
	}
	now := v.Now()
	issued, expires := time.UnixMilli(order.IssuedAt), time.UnixMilli(order.ExpiresAt)
	if !expires.After(issued) || expires.Sub(issued) > MaxLifetime || issued.After(now.Add(clockSkew)) {
		return refuse(CodeParams)
	}
	if !expires.After(now) {
		return refuse(CodeExpired)
	}
	return nil
}
