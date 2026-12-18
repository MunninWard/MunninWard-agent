package secure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
)

// Greeting is what the first frame of a connection turned out to be.
type Greeting struct {
	Hello protocol.Hello
	// Signed says the gateway offers signed frames (protocol.FramesSigned).
	Signed bool
}

// ReadHello reads the gateway's hello. The hello itself is not signed: it comes before anybody has said who they are,
// and nothing is lost by it, because whoever alters it gets nowhere. A hello that is made up has to be followed by an
// auth.ok signed by the platform's key, which only the platform can make. What the hello does is offer signed
// frames. An agent that requires them (require) refuses a hello that does not, and the refusal is reported as a
// downgrade: taking the offer away is where somebody who wants no signatures on the connection has to begin.
func ReadHello(ctx context.Context, conn transport.Conn, require bool, onViolation func(*ViolationError)) (Greeting, error) {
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
	var envelope protocol.Envelope
	if err := json.Unmarshal(data, &envelope); err != nil || envelope.Type != "hello" {
		return greeting, errors.New("expected hello")
	}
	if err := json.Unmarshal(envelope.Payload, &greeting.Hello); err != nil || greeting.Hello.Nonce == "" {
		return greeting, errors.New("invalid hello")
	}
	greeting.Signed = slices.Contains(greeting.Hello.Frames, protocol.FramesSigned)
	if require && !greeting.Signed {
		return refuse(KindUnsigned, "the platform does not offer signed frames")
	}
	return greeting, nil
}
