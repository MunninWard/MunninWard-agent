//go:build windows

package ipc

import "errors"

// ErrUnsupported: on Windows the channel is made with the service accounts of step 4 of the plan
// (docs/agent-split-plan.md); until then the split agent does not run there.
var ErrUnsupported = errors.New("ipc: the local channel is not available on Windows yet")

// Peer is who is at the other end.
type Peer struct {
	UID int
	PID int
}

// ListenOptions say how the core's socket is made.
type ListenOptions struct {
	Mode     uint32
	UID, GID int
	Allow    func(Peer) bool
}

// Listener accepts connections from the relay.
type Listener struct{}

// Listen is not available yet.
func Listen(string, ListenOptions) (*Listener, error) { return nil, ErrUnsupported }

// Accept is not available yet.
func (*Listener) Accept() (*Conn, Peer, error) { return nil, Peer{}, ErrUnsupported }

// Close does nothing.
func (*Listener) Close() error { return nil }

// RefusedError says a connection was turned away.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "ipc: connection refused: " + e.Reason }

// Dial is not available yet.
func Dial(string, int) (*Conn, error) { return nil, ErrUnsupported }
