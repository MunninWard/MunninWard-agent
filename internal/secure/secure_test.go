package secure

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

// pipe is two connections that hand each other frames: a stand-in for the connection through the relay,
// where the test is the relay and can do what it likes with a frame on the way.
type pipe struct {
	in, out chan []byte
	closed  chan struct{}
	once    sync.Once
}

func (p *pipe) Read(ctx context.Context) (websocket.MessageType, []byte, error) {
	select {
	case data := <-p.in:
		return websocket.MessageText, data, nil
	case <-p.closed:
		return 0, nil, errors.New("closed")
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}
func (p *pipe) Write(_ context.Context, _ websocket.MessageType, data []byte) error {
	p.out <- append([]byte(nil), data...)
	return nil
}
func (p *pipe) Close(websocket.StatusCode, string) error { return p.CloseNow() }
func (p *pipe) CloseNow() error                          { p.once.Do(func() { close(p.closed) }); return nil }
func (p *pipe) SetReadLimit(int64)                       {}

type rig struct {
	conn               *Conn
	toAgent, fromAgent chan []byte
	gatewayKey         ed25519.PrivateKey
	agentPub           ed25519.PublicKey
	violations         []*ViolationError
	keys               Keys
}

func newRig(t *testing.T) *rig {
	t.Helper()
	agentPub, agentKey, _ := ed25519.GenerateKey(rand.Reader)
	gatewayPub, gatewayKey, _ := ed25519.GenerateKey(rand.Reader)
	r := &rig{toAgent: make(chan []byte, 8), fromAgent: make(chan []byte, 8), gatewayKey: gatewayKey, agentPub: agentPub}
	r.keys = Keys{AgentID: "agent-1", GatewayNonce: "gnonce", AgentNonce: "anonce", Sign: agentKey, Verify: gatewayPub}
	p := &pipe{in: r.toAgent, out: r.fromAgent, closed: make(chan struct{})}
	r.conn = New(p, r.keys, func(v *ViolationError) { r.violations = append(r.violations, v) })
	return r
}

// gatewayFrame is a frame as the gateway would send it.
func (r *rig) gatewayFrame(seq uint64, kind, id, body string) []byte {
	frame := protocol.SignedFrame{V: 1, Type: kind, ID: id, Seq: seq, Body: body}
	frame.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(r.gatewayKey, []byte(
		protocol.FrameText("agent-1", "gnonce", "anonce", protocol.DirGatewayToAgent, seq, kind, id, body))))
	raw, _ := json.Marshal(frame)
	return raw
}

func (r *rig) read(t *testing.T) (protocol.Envelope, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, data, err := r.conn.Read(ctx)
	var envelope protocol.Envelope
	if err == nil {
		_ = json.Unmarshal(data, &envelope)
	}
	return envelope, err
}

func wantViolation(t *testing.T, r *rig, err error, kind string) {
	t.Helper()
	var v *ViolationError
	if !errors.As(err, &v) || v.Kind != kind {
		t.Fatalf("want a %q violation, got %v", kind, err)
	}
	if len(r.violations) != 1 {
		t.Fatalf("the violation was reported %d times", len(r.violations))
	}
}

func TestFramesFromTheGatewayInOrderAreAccepted(t *testing.T) {
	r := newRig(t)
	r.toAgent <- r.gatewayFrame(1, "auth.ok", "", `{"agentId":"agent-1"}`)
	r.toAgent <- r.gatewayFrame(2, "config", "c-1", `{"version":2}`)
	first, err := r.read(t)
	if err != nil || first.Type != "auth.ok" || string(first.Payload) != `{"agentId":"agent-1"}` {
		t.Fatalf("%+v %v", first, err)
	}
	second, err := r.read(t)
	if err != nil || second.Type != "config" || second.ID != "c-1" {
		t.Fatalf("%+v %v", second, err)
	}
}

func TestAnAlteredFrameIsRefused(t *testing.T) {
	for name, alter := range map[string]func(map[string]any){
		"body": func(f map[string]any) { f["body"] = `{"agentId":"agent-2"}` },
		"type": func(f map[string]any) { f["type"] = "action.order" },
		"id":   func(f map[string]any) { f["id"] = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			var frame map[string]any
			_ = json.Unmarshal(r.gatewayFrame(1, "auth.ok", "x", `{"agentId":"agent-1"}`), &frame)
			alter(frame)
			raw, _ := json.Marshal(frame)
			r.toAgent <- raw
			_, err := r.read(t)
			wantViolation(t, r, err, KindBadSignature)
		})
	}
}

func TestAFrameSignedByAnotherKeyIsRefused(t *testing.T) {
	r := newRig(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	r.gatewayKey = other
	r.toAgent <- r.gatewayFrame(1, "auth.ok", "", `{}`)
	_, err := r.read(t)
	wantViolation(t, r, err, KindBadSignature)
}

func TestARepeatedFrameIsRefused(t *testing.T) {
	r := newRig(t)
	frame := r.gatewayFrame(1, "action.order", "o-1", `{"action":"isolate"}`)
	r.toAgent <- frame
	r.toAgent <- frame
	if _, err := r.read(t); err != nil {
		t.Fatal(err)
	}
	_, err := r.read(t)
	wantViolation(t, r, err, KindOutOfOrder)
}

func TestAFrameThatWasLeftOutOrReorderedIsRefused(t *testing.T) {
	r := newRig(t)
	r.toAgent <- r.gatewayFrame(2, "config", "", `{}`)
	_, err := r.read(t)
	wantViolation(t, r, err, KindOutOfOrder)
}

func TestAFrameOfAnotherConnectionIsRefused(t *testing.T) {
	r := newRig(t)
	// The same frame, signed for a connection with other nonces: a recording of an old session.
	frame := protocol.SignedFrame{V: 1, Type: "action.order", Seq: 1, Body: `{"action":"isolate"}`}
	frame.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(r.gatewayKey, []byte(
		protocol.FrameText("agent-1", "old-nonce", "old-agent-nonce", protocol.DirGatewayToAgent, 1, frame.Type, "", frame.Body))))
	raw, _ := json.Marshal(frame)
	r.toAgent <- raw
	_, err := r.read(t)
	wantViolation(t, r, err, KindBadSignature)
}

func TestAFrameTheAgentSentCannotBeSentBack(t *testing.T) {
	r := newRig(t)
	if err := r.conn.Write(context.Background(), websocket.MessageText, []byte(`{"v":1,"type":"heartbeat","payload":{"a":1}}`)); err != nil {
		t.Fatal(err)
	}
	r.toAgent <- <-r.fromAgent
	_, err := r.read(t)
	wantViolation(t, r, err, KindBadSignature)
}

func TestAnUnsignedFrameIsRefusedAndCountsAsADowngrade(t *testing.T) {
	r := newRig(t)
	r.toAgent <- []byte(`{"v":1,"type":"action.order","payload":{"action":"isolate"}}`)
	_, err := r.read(t)
	wantViolation(t, r, err, KindUnsigned)
	var v *ViolationError
	if !errors.As(err, &v) || !v.IsDowngrade() {
		t.Fatal("removing the signatures is a downgrade")
	}
}

func TestAnUnsignedAuthOKIsRefused(t *testing.T) {
	r := newRig(t)
	r.toAgent <- []byte(`{"v":1,"type":"auth.ok","payload":{"agentId":"agent-1","heartbeatIntervalSec":30,"configVersion":1,"rotateKey":false,"features":["response"]}}`)
	_, err := r.read(t)
	wantViolation(t, r, err, KindUnsigned)
}

func TestOnlyTheFirstFrameMayBeAnUnsignedRevoked(t *testing.T) {
	r := newRig(t)
	r.conn.AllowPlainOnce("revoked")
	r.toAgent <- []byte(`{"v":1,"type":"revoked","payload":{}}`)
	if envelope, err := r.read(t); err != nil || envelope.Type != "revoked" {
		t.Fatalf("%+v %v", envelope, err)
	}
	// Once is once.
	r.toAgent <- []byte(`{"v":1,"type":"revoked","payload":{}}`)
	_, err := r.read(t)
	wantViolation(t, r, err, KindUnsigned)

	// Nor does it let anything else through.
	r = newRig(t)
	r.conn.AllowPlainOnce("revoked")
	r.toAgent <- []byte(`{"v":1,"type":"action.order","payload":{}}`)
	_, err = r.read(t)
	wantViolation(t, r, err, KindUnsigned)
}

func TestGarbageIsRefused(t *testing.T) {
	for _, garbage := range []string{`{`, `[]`, `"text"`, `{"v":1,"type":"x","seq":1,"body":"{}","sig":"AAAA","extra":true}`, strings.Repeat("a", 100)} {
		r := newRig(t)
		r.toAgent <- []byte(garbage)
		if _, err := r.read(t); err == nil {
			t.Fatalf("accepted %q", garbage)
		}
	}
}

func TestTheAgentSignsWhatItSendsInOrder(t *testing.T) {
	r := newRig(t)
	for i, payload := range []string{`{"n":1}`, `{"n":"<&>"}`} {
		if err := r.conn.Write(context.Background(), websocket.MessageText, []byte(`{"v":1,"type":"heartbeat","id":"h-`+string(rune('1'+i))+`","payload":`+payload+`}`)); err != nil {
			t.Fatal(err)
		}
	}
	for seq := uint64(1); seq <= 2; seq++ {
		var frame protocol.SignedFrame
		if err := json.Unmarshal(<-r.fromAgent, &frame); err != nil {
			t.Fatal(err)
		}
		signature, _ := base64.RawURLEncoding.DecodeString(frame.Sig)
		text := protocol.FrameText("agent-1", "gnonce", "anonce", protocol.DirAgentToGateway, seq, frame.Type, frame.ID, frame.Body)
		if frame.Seq != seq || !ed25519.Verify(r.agentPub, []byte(text), signature) {
			t.Fatalf("frame %d is not signed as it should be: %+v", seq, frame)
		}
		if strings.Contains(frame.Body, `\u003c`) {
			t.Fatal("the body was made longer than it is")
		}
	}
}

func TestFramesWrittenAtTheSameTimeKeepTheirOrder(t *testing.T) {
	r := newRig(t)
	r.fromAgent = make(chan []byte, 200)
	r.conn.Conn.(*pipe).out = r.fromAgent
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = r.conn.Write(context.Background(), websocket.MessageText, []byte(`{"v":1,"type":"heartbeat","payload":{}}`))
		}()
	}
	wg.Wait()
	for want := uint64(1); want <= 100; want++ {
		var frame protocol.SignedFrame
		_ = json.Unmarshal(<-r.fromAgent, &frame)
		if frame.Seq != want {
			t.Fatalf("frame %d went out as number %d", want, frame.Seq)
		}
	}
}

func TestAFrameThatCannotBeSignedIsNotSent(t *testing.T) {
	r := newRig(t)
	for _, bad := range []string{`{"v":1,"type":"a:b","payload":{}}`, `{"v":1,"type":"heartbeat","id":"x:y","payload":{}}`, `not json`} {
		if err := r.conn.Write(context.Background(), websocket.MessageText, []byte(bad)); err == nil {
			t.Fatalf("sent %s", bad)
		}
	}
	if len(r.fromAgent) != 0 {
		t.Fatal("something was sent")
	}
}

func hello(t *testing.T, gateway ed25519.PrivateKey, signed bool, tamper func(*protocol.SignedFrame)) []byte {
	t.Helper()
	body := `{"nonce":"gnonce","serverTime":1,"protocolVersion":1}`
	if !signed {
		return []byte(`{"v":1,"type":"hello","payload":` + body + `}`)
	}
	frame := protocol.SignedFrame{V: 1, Type: "hello", Seq: 0, Body: body}
	frame.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(gateway, []byte(
		protocol.FrameText("agent-1", "gnonce", "", protocol.DirGatewayToAgent, 0, "hello", "", body))))
	if tamper != nil {
		tamper(&frame)
	}
	raw, _ := json.Marshal(frame)
	return raw
}

func TestTheHelloIsCheckedAgainstThePinnedKey(t *testing.T) {
	gatewayPub, gatewayKey, _ := ed25519.GenerateKey(rand.Reader)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	cases := []struct {
		name    string
		raw     []byte
		require bool
		want    string // violation kind, "" = fine
		signed  bool
	}{
		{"signed", hello(t, gatewayKey, true, nil), true, "", true},
		{"signed, not required", hello(t, gatewayKey, true, nil), false, "", true},
		{"unsigned, not required (an old gateway)", hello(t, nil, false, nil), false, "", false},
		{"unsigned, required", hello(t, nil, false, nil), true, KindUnsigned, false},
		{"wrong key", hello(t, otherKey, true, nil), false, KindBadSignature, false},
		{"altered", hello(t, gatewayKey, true, func(f *protocol.SignedFrame) { f.Body = `{"nonce":"other","serverTime":1,"protocolVersion":1}` }), false, KindBadSignature, false},
		{"not number 0", hello(t, gatewayKey, true, func(f *protocol.SignedFrame) { f.Seq = 1 }), false, KindMalformed, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := make(chan []byte, 1)
			in <- c.raw
			conn := &pipe{in: in, out: make(chan []byte, 1), closed: make(chan struct{})}
			var seen []*ViolationError
			greeting, err := ReadHello(context.Background(), conn, "agent-1", gatewayPub, c.require, func(v *ViolationError) { seen = append(seen, v) })
			if c.want == "" {
				if err != nil || greeting.Signed != c.signed || greeting.Hello.Nonce != "gnonce" {
					t.Fatalf("%+v %v", greeting, err)
				}
				return
			}
			var v *ViolationError
			if !errors.As(err, &v) || v.Kind != c.want || len(seen) != 1 {
				t.Fatalf("want %s, got %v (%d reports)", c.want, err, len(seen))
			}
		})
	}
}
