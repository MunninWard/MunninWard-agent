// Package transport is the connection to the platform as the agent's session sees it.
//
// A session reads and writes whole text frames and may close the connection. Where the connection comes from
// is not the session's business: the whole agent opens it itself (Direct), or, in the split agent
// (0.5.10), the relay opens it and the core gets the frames over the local channel (package relay).
package transport

import (
	"context"
	"net"
	"net/http"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
)

// Conn is a connection to the platform that carries text frames. *websocket.Conn is one.
type Conn interface {
	Read(ctx context.Context) (websocket.MessageType, []byte, error)
	Write(ctx context.Context, typ websocket.MessageType, p []byte) error
	// Close ends the connection with a code the platform sees.
	Close(code websocket.StatusCode, reason string) error
	// CloseNow ends it at once.
	CloseNow() error
	SetReadLimit(n int64)
}

// Params says what to connect to.
type Params struct {
	URL  string
	Mode string
	// UserAgent is sent with the handshake.
	UserAgent string
	// Pins are addresses (host:port) to connect to in place of looking the host up (an isolated machine).
	Pins []string
}

// Connector opens a connection to the platform.
type Connector interface {
	Connect(ctx context.Context, p Params) (Conn, error)
}

// Direct opens the connection from this process, as the agent has always done.
type Direct struct{}

// Connect dials the platform. The address is checked against the mode first (an agent in prod mode does not talk
// without encryption) and redirects are checked too.
func (Direct) Connect(ctx context.Context, p Params) (Conn, error) {
	if err := identity.CheckURL(p.Mode, p.URL); err != nil {
		return nil, err
	}
	client := &http.Client{CheckRedirect: identity.CheckRedirect(p.Mode)}
	if len(p.Pins) > 0 {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.DialContext = PinnedDial(p.Pins)
		client.Transport = transport
	}
	conn, _, err := websocket.Dial(ctx, p.URL, &websocket.DialOptions{
		HTTPClient: client,
		HTTPHeader: http.Header{"User-Agent": {p.UserAgent}},
	})
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// PinnedDial connects to the first of the given addresses that answers, whatever host the caller asked for.
func PinnedDial(pins []string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var lastErr error
		var dialer net.Dialer
		for _, pin := range pins {
			conn, err := dialer.DialContext(ctx, network, pin)
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}
