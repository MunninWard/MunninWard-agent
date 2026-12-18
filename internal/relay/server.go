// Package relay is the two ends of the split agent (0.5.10): the core's server and the relay itself.
//
// The relay holds the connection to the platform and has nothing else: no key, no state, no
// rights on the machine. The core has no network. The core opens a connection through the relay
// (Server.Connect) and reads and writes frames as if it were the connection. What comes from the
// relay is untrusted: the core's session checks the signature of every frame (step 2 of the plan,
// docs/agent-split-plan.md) before it believes it.
package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/ipc"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
)

const (
	// helloTimeout is how long a connection may take to say who it is.
	helloTimeout = 5 * time.Second
	// queueLength is how many frames wait for the session before the relay is made to wait.
	queueLength = 64
)

// Server is the core's end. It implements transport.Connector.
type Server struct {
	Listener *ipc.Listener
	Logger   *slog.Logger
	Version  string
	// OnRefused is told about a connection that was turned away (somebody that is not the relay tried to connect).
	OnRefused func(error)

	mu      sync.Mutex
	current *relayConn
	changed chan struct{}
}

type relayConn struct {
	conn    *ipc.Conn
	mu      sync.Mutex
	sess    *sessionLink
	nextGen atomic.Uint32
	// fetches are the downloads under way, by number.
	fetches map[uint32]*download
	// resolves are the name lookups under way, by number.
	resolves map[uint32]chan ipc.Resolved
}

// Serve accepts relays until the listener is closed. A new relay replaces the old one (the old one has died or is being replaced).
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	if s.changed == nil {
		s.changed = make(chan struct{})
	}
	s.mu.Unlock()
	go func() {
		<-ctx.Done()
		_ = s.Listener.Close()
	}()
	for {
		conn, peer, err := s.Listener.Accept()
		if err != nil {
			var refused *ipc.RefusedError
			if errors.As(err, &refused) {
				s.Logger.Warn("somebody that is not the relay tried to connect to the core", "err", err, "uid", peer.UID, "pid", peer.PID)
				if s.OnRefused != nil {
					s.OnRefused(err)
				}
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("relay server: %w", err)
		}
		go s.serveRelay(ctx, conn, peer)
	}
}

func (s *Server) serveRelay(ctx context.Context, conn *ipc.Conn, peer ipc.Peer) {
	defer func() {
		if r := recover(); r != nil {
			s.Logger.Error("the relay handler panicked", "panic", fmt.Sprint(r))
			_ = conn.Close()
		}
	}()
	// The first message has to be a hello, soon.
	timer := time.AfterFunc(helloTimeout, func() { _ = conn.Close() })
	kind, _, body, err := conn.Recv()
	timer.Stop()
	if err != nil || kind != ipc.KindHello {
		s.Logger.Warn("a connection to the core did not start with a hello", "err", err, "uid", peer.UID, "pid", peer.PID)
		_ = conn.Close()
		return
	}
	var hello ipc.Hello
	if err := ipc.Decode(body, &hello); err != nil || hello.Role != "relay" {
		s.Logger.Warn("a connection to the core said something else than a relay hello", "err", err)
		_ = conn.Close()
		return
	}
	if s.Version != "" && hello.Version != s.Version {
		// An update replaces the binary both parts run from, and only the core restarts: the relay is told to start again from it.
		s.Logger.Warn("the relay is another version than the core; it is asked to restart", "relay", hello.Version, "core", s.Version)
		_ = conn.Send(ipc.KindRestart, 0, nil)
		_ = conn.Close()
		return
	}
	rc := &relayConn{conn: conn, fetches: map[uint32]*download{}, resolves: map[uint32]chan ipc.Resolved{}}
	s.replace(rc)
	s.Logger.Info("the relay connected", "pid", peer.PID, "version", hello.Version)
	defer func() {
		s.drop(rc)
		rc.fail(errors.New("the relay is gone"))
		_ = conn.Close()
	}()
	for {
		kind, gen, body, err := conn.Recv()
		if err != nil {
			if ctx.Err() == nil {
				s.Logger.Warn("the connection to the relay ended", "err", err)
			}
			return
		}
		if err := rc.dispatch(ctx, kind, gen, body); err != nil {
			s.Logger.Error("the relay broke the protocol; it is cut off", "err", err)
			return
		}
	}
}

func (s *Server) replace(rc *relayConn) {
	s.mu.Lock()
	old := s.current
	s.current = rc
	if s.changed != nil {
		close(s.changed)
	}
	s.changed = make(chan struct{})
	s.mu.Unlock()
	if old != nil {
		old.fail(errors.New("the relay was replaced"))
		_ = old.conn.Close()
	}
}

func (s *Server) drop(rc *relayConn) {
	s.mu.Lock()
	if s.current == rc {
		s.current = nil
	}
	s.mu.Unlock()
}

// waitRelay returns the relay that is connected now, or waits for one.
func (s *Server) waitRelay(ctx context.Context) (*relayConn, error) {
	for {
		s.mu.Lock()
		rc, changed := s.current, s.changed
		if changed == nil {
			s.changed = make(chan struct{})
			changed = s.changed
		}
		s.mu.Unlock()
		if rc != nil {
			return rc, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, fmt.Errorf("no relay is connected: %w", ctx.Err())
		}
	}
}

// Connect opens a connection to the platform through the relay.
func (s *Server) Connect(ctx context.Context, p transport.Params) (transport.Conn, error) {
	for {
		rc, err := s.waitRelay(ctx)
		if err != nil {
			return nil, err
		}
		sess := rc.begin()
		sendErr := rc.conn.SendJSON(ipc.KindOpen, sess.gen, ipc.OpenRequest{URL: p.URL, Mode: p.Mode, UserAgent: p.UserAgent, Pins: p.Pins})
		if sendErr != nil {
			// A relay that is gone (it is about to be dropped) is not the end: another one may come.
			sess.finish(sendErr)
			s.drop(rc)
			_ = rc.conn.Close()
			select {
			case <-time.After(50 * time.Millisecond):
				continue
			case <-ctx.Done():
				return nil, fmt.Errorf("ask the relay to connect: %w", sendErr)
			}
		}
		return s.await(ctx, sess)
	}
}

func (s *Server) await(ctx context.Context, sess *sessionLink) (transport.Conn, error) {
	select {
	case err := <-sess.opened:
		if err != nil {
			sess.finish(err)
			return nil, err
		}
		return sess, nil
	case <-ctx.Done():
		_ = sess.CloseNow()
		return nil, ctx.Err()
	case <-sess.dead:
		return nil, sess.cause()
	}
}

// begin starts a session; one that is still open is ended.
func (rc *relayConn) begin() *sessionLink {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.sess != nil {
		rc.sess.finish(errors.New("a new connection was opened"))
	}
	rc.sess = newSession(rc, rc.nextGen.Add(1))
	return rc.sess
}

func (rc *relayConn) current() *sessionLink {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.sess
}

func (rc *relayConn) fail(err error) {
	if sess := rc.current(); sess != nil {
		sess.finish(err)
	}
}

// dispatch handles one message from the relay. A message the relay has no business sending ends the relay's connection.
func (rc *relayConn) dispatch(ctx context.Context, kind ipc.Kind, gen uint32, body []byte) error {
	switch kind {
	case ipc.KindFetchData, ipc.KindFetchDone, ipc.KindFetchFailed:
		return rc.dispatchFetch(ctx, kind, gen, body)
	case ipc.KindResolved:
		return rc.dispatchResolved(gen, body)
	}
	sess := rc.current()
	if sess == nil || gen != sess.gen {
		// It belongs to a connection that has ended; the relay was a moment late.
		switch kind {
		case ipc.KindOpened, ipc.KindOpenFailed, ipc.KindFrame, ipc.KindClosed:
			return nil
		}
	}
	switch kind {
	case ipc.KindOpened:
		if sess != nil {
			sess.signalOpened(nil)
		}
	case ipc.KindOpenFailed:
		var failure ipc.Failure
		if err := ipc.Decode(body, &failure); err != nil {
			return err
		}
		if sess != nil {
			sess.signalOpened(openError(failure))
		}
	case ipc.KindFrame:
		if sess != nil {
			return sess.push(ctx, body)
		}
	case ipc.KindClosed:
		var notice ipc.CloseNotice
		if err := ipc.Decode(body, &notice); err != nil {
			return err
		}
		if sess != nil {
			sess.finish(closeError(notice))
		}
	default:
		return fmt.Errorf("a %d message from the relay", kind)
	}
	return nil
}

func openError(failure ipc.Failure) error {
	if failure.Code > 0 {
		return websocket.CloseError{Code: websocket.StatusCode(failure.Code), Reason: failure.Error}
	}
	return errors.New(failure.Error)
}

func closeError(notice ipc.CloseNotice) error {
	if notice.Code > 0 {
		return websocket.CloseError{Code: websocket.StatusCode(notice.Code), Reason: notice.Reason}
	}
	if notice.Error != "" {
		return errors.New(notice.Error)
	}
	return errors.New("the connection to the platform ended")
}
