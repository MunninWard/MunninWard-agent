// Package secure puts signed frames on a connection to the platform (protocol.SignedFrame).
//
// Conn sits between the agent's session and a transport.Conn that may belong to somebody the agent
// does not trust (the relay): the session writes and reads ordinary envelopes, and what goes over the
// connection is signed. A frame that does not verify, is not the next one or is not signed at all ends
// the connection and is reported.
package secure

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
)

// Violation kinds.
const (
	// KindUnsigned: a frame without a signature where signatures are required (somebody took them away).
	KindUnsigned = "unsigned"
	// KindBadSignature: the signature does not fit the frame (altered, forged, from another connection or the other direction).
	KindBadSignature = "signature"
	// KindOutOfOrder: a frame that is not the next one (repeated, left out or reordered).
	KindOutOfOrder = "sequence"
	// KindMalformed: not a frame at all.
	KindMalformed = "malformed"
)

// ViolationError says a frame was refused and why. The text never holds the frame itself.
type ViolationError struct {
	Kind   string
	Detail string
}

func (e *ViolationError) Error() string {
	return fmt.Sprintf("signed frames: %s: %s", e.Kind, e.Detail)
}

// IsDowngrade says the violation is the removal of the signatures, the one the platform has to be told about specially.
func (e *ViolationError) IsDowngrade() bool { return e.Kind == KindUnsigned }

// Keys are what a connection's frames are signed and checked with.
type Keys struct {
	AgentID      string
	GatewayNonce string
	AgentNonce   string
	// Sign is the agent's key (frames to the gateway); Verify the gateway's (frames from it).
	Sign   ed25519.PrivateKey
	Verify ed25519.PublicKey
}

// Conn is a transport.Conn whose Write and Read speak signed frames and whose callers see plain envelopes.
type Conn struct {
	transport.Conn
	keys        Keys
	onViolation func(*ViolationError)

	writeMu sync.Mutex
	sendSeq uint64
	// recvSeq is the number of the last frame accepted. Only the reader touches it.
	recvSeq uint64
	// plainFirst lets one unsigned frame of a type through, once (see AllowPlainOnce).
	plainMu    sync.Mutex
	plainTypes map[string]bool
}

// New wraps a connection. onViolation is told about every refused frame (it may be nil).
func New(conn transport.Conn, keys Keys, onViolation func(*ViolationError)) *Conn {
	return &Conn{Conn: conn, keys: keys, onViolation: onViolation}
}

// AllowPlainOnce lets the next frame be unsigned if it is one of these types. The "revoked" message
// is the only one: it proves itself (the platform signs it separately), and the gateway may send it
// to an agent whose session could not be framed.
func (c *Conn) AllowPlainOnce(types ...string) {
	c.plainMu.Lock()
	defer c.plainMu.Unlock()
	c.plainTypes = map[string]bool{}
	for _, kind := range types {
		c.plainTypes[kind] = true
	}
}

func (c *Conn) takePlain(kind string) bool {
	c.plainMu.Lock()
	defer c.plainMu.Unlock()
	ok := c.plainTypes[kind]
	c.plainTypes = nil
	return ok
}

func (c *Conn) violation(kind, detail string) error {
	v := &ViolationError{Kind: kind, Detail: detail}
	if c.onViolation != nil {
		c.onViolation(v)
	}
	// The connection is not to be used any more: whoever is at the other end is not the platform.
	_ = c.Conn.CloseNow()
	return v
}

// Write signs an envelope (as the session encoded it) and sends it. Writers take turns, so that the numbers go out in order.
func (c *Conn) Write(ctx context.Context, typ websocket.MessageType, plain []byte) error {
	var envelope protocol.Envelope
	if err := json.Unmarshal(plain, &envelope); err != nil {
		return fmt.Errorf("signed frames: encode: %w", err)
	}
	if !protocol.ValidFrameType(envelope.Type) || !protocol.ValidFrameID(envelope.ID) {
		return fmt.Errorf("signed frames: a frame of type %q cannot be signed", envelope.Type)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	seq := c.sendSeq + 1
	body := string(envelope.Payload)
	frame := protocol.SignedFrame{
		V: envelope.V, Type: envelope.Type, ID: envelope.ID, Seq: seq, Body: body,
		Sig: base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.keys.Sign, []byte(
			protocol.FrameText(c.keys.AgentID, c.keys.GatewayNonce, c.keys.AgentNonce, protocol.DirAgentToGateway, seq, envelope.Type, envelope.ID, body)))),
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	// The body is text: do not make it longer than it is.
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(frame); err != nil {
		return fmt.Errorf("signed frames: encode: %w", err)
	}
	if err := c.Conn.Write(ctx, typ, bytes.TrimRight(out.Bytes(), "\n")); err != nil {
		return err
	}
	c.sendSeq = seq
	return nil
}

// Read returns the next frame as a plain envelope, after it has been checked.
func (c *Conn) Read(ctx context.Context) (websocket.MessageType, []byte, error) {
	typ, data, err := c.Conn.Read(ctx)
	if err != nil {
		return typ, nil, err
	}
	if typ != websocket.MessageText {
		return typ, nil, c.violation(KindMalformed, "a binary frame")
	}
	frame, err := parse(data)
	if err != nil {
		return typ, nil, c.violation(KindMalformed, err.Error())
	}
	if frame.Sig == "" {
		var envelope protocol.Envelope
		if json.Unmarshal(data, &envelope) == nil && c.takePlain(envelope.Type) {
			return typ, data, nil
		}
		return typ, nil, c.violation(KindUnsigned, "a frame without a signature")
	}
	c.plainMu.Lock()
	c.plainTypes = nil
	c.plainMu.Unlock()
	if frame.Seq != c.recvSeq+1 {
		return typ, nil, c.violation(KindOutOfOrder, fmt.Sprintf("frame %d came, %d was next", frame.Seq, c.recvSeq+1))
	}
	if err := checkFrame(c.keys, frame, protocol.DirGatewayToAgent, c.keys.AgentNonce); err != nil {
		return typ, nil, c.violation(KindBadSignature, err.Error())
	}
	c.recvSeq = frame.Seq
	plain, err := json.Marshal(protocol.Envelope{V: frame.V, Type: frame.Type, ID: frame.ID, Payload: json.RawMessage(frame.Body)})
	if err != nil {
		return typ, nil, c.violation(KindMalformed, "the body is not JSON")
	}
	return typ, plain, nil
}

// parse reads a frame strictly: no unknown fields, nothing after it.
func parse(data []byte) (protocol.SignedFrame, error) {
	var frame protocol.SignedFrame
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&frame); err != nil {
		// An unsigned envelope has a payload field: it is not an error to be told apart from here.
		var envelope protocol.Envelope
		if json.Unmarshal(data, &envelope) == nil && envelope.Type != "" {
			return protocol.SignedFrame{Type: envelope.Type}, nil
		}
		return frame, errors.New("not a frame")
	}
	if decoder.More() {
		return frame, errors.New("data after the frame")
	}
	return frame, nil
}

// checkFrame verifies the signature and the shape of a frame from the gateway. agentNonce is the one the
// text is bound to (empty for the hello, which comes before the agent has one).
func checkFrame(keys Keys, frame protocol.SignedFrame, dir, agentNonce string) error {
	if frame.V != protocol.Version {
		return fmt.Errorf("version %d", frame.V)
	}
	if !protocol.ValidFrameType(frame.Type) || !protocol.ValidFrameID(frame.ID) {
		return errors.New("type or id cannot be signed")
	}
	signature, err := base64.RawURLEncoding.DecodeString(frame.Sig)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return errors.New("the signature is not a signature")
	}
	text := protocol.FrameText(keys.AgentID, keys.GatewayNonce, agentNonce, dir, frame.Seq, frame.Type, frame.ID, frame.Body)
	if len(keys.Verify) != ed25519.PublicKeySize || !ed25519.Verify(keys.Verify, []byte(text), signature) {
		return errors.New("the signature does not verify")
	}
	return nil
}
