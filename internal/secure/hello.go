package secure

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
)

// Greeting is what the first frame of a connection turned out to be.
type Greeting struct {
	Hello protocol.Hello
	// Signed says the gateway signed its hello, so that the connection can have signed frames.
	Signed bool
}

// ReadHello reads the gateway's hello. A signed hello is checked against the pinned key. An unsigned one is
// accepted only when the agent does not require signatures (require); otherwise it is refused, and reported
// as a downgrade: the hello is where somebody who wants no signatures on the connection has to begin.
func ReadHello(ctx context.Context, conn transport.Conn, agentID string, verify ed25519.PublicKey, require bool, onViolation func(*ViolationError)) (Greeting, error) {
	var greeting Greeting
	refuse := func(kind, detail string) (Greeting, error) {
		v := &ViolationError{Kind: kind, Detail: detail}
		if onViolation != nil {
			onViolation(v)
		}
		return greeting, v
	}
	typ, data, err := conn.Read(ctx)
	if err != nil {
		return greeting, fmt.Errorf("read: %w", err)
	}
	if typ != websocket.MessageText {
		return refuse(KindMalformed, "a binary frame")
	}
	frame, err := parse(data)
	if err != nil {
		return refuse(KindMalformed, err.Error())
	}
	if frame.Sig == "" {
		var envelope protocol.Envelope
		if err := json.Unmarshal(data, &envelope); err != nil || envelope.Type != "hello" {
			return greeting, errors.New("expected hello")
		}
		if require {
			return refuse(KindUnsigned, "the hello is not signed")
		}
		if err := json.Unmarshal(envelope.Payload, &greeting.Hello); err != nil || greeting.Hello.Nonce == "" {
			return greeting, errors.New("invalid hello")
		}
		return greeting, nil
	}
	if frame.Type != "hello" || frame.Seq != 0 {
		return refuse(KindMalformed, "the first frame is not a hello")
	}
	if err := json.Unmarshal([]byte(frame.Body), &greeting.Hello); err != nil || greeting.Hello.Nonce == "" {
		return refuse(KindMalformed, "invalid hello")
	}
	keys := Keys{AgentID: agentID, GatewayNonce: greeting.Hello.Nonce, Verify: verify}
	if err := checkFrame(keys, frame, protocol.DirGatewayToAgent, ""); err != nil {
		return refuse(KindBadSignature, "hello: "+err.Error())
	}
	greeting.Signed = true
	return greeting, nil
}
