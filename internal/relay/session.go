package relay

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/ipc"
)

// item is what the session reads next: a frame or the end of the connection. They share one queue, so that a frame the
// platform sent just before it closed (a revoked message) is read before the close.
type item struct {
	frame []byte
	err   error
}

// sessionLink is one connection to the platform, as the core's session sees it.
type sessionLink struct {
	rc     *relayConn
	gen    uint32
	opened chan error
	queue  chan item
	dead   chan struct{}

	mu        sync.Mutex
	err       error
	openedOne sync.Once
	closeOnce sync.Once
	readLimit int64
}

func newSession(rc *relayConn, gen uint32) *sessionLink {
	return &sessionLink{
		rc: rc, gen: gen, opened: make(chan error, 1), queue: make(chan item, queueLength),
		dead: make(chan struct{}), readLimit: ipc.MaxBody,
	}
}

func (s *sessionLink) signalOpened(err error) {
	s.openedOne.Do(func() { s.opened <- err })
}

func (s *sessionLink) cause() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		return errors.New("the connection ended")
	}
	return s.err
}

// push queues a frame from the relay. It waits when the session is slow (the relay then waits too), and stops when the session is gone.
func (s *sessionLink) push(ctx context.Context, frame []byte) error {
	s.mu.Lock()
	limit := s.readLimit
	s.mu.Unlock()
	if int64(len(frame)) > limit {
		err := fmt.Errorf("a frame of %d bytes is over the limit of %d", len(frame), limit)
		s.finish(websocket.CloseError{Code: websocket.StatusMessageTooBig, Reason: "frame too large"})
		return err
	}
	select {
	case s.queue <- item{frame: frame}:
	case <-s.dead:
	case <-ctx.Done():
	}
	return nil
}

// finish ends the session with a cause, once. The cause reaches the reader after the frames that are queued.
func (s *sessionLink) finish(err error) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.err = err
		s.mu.Unlock()
		s.signalOpened(err)
		select {
		case s.queue <- item{err: err}:
		default:
			// The queue is full of frames nobody reads: the session is stuck, and its end is told through dead.
		}
		close(s.dead)
	})
}

// Read returns the next frame, or the end of the connection.
func (s *sessionLink) Read(ctx context.Context) (websocket.MessageType, []byte, error) {
	select {
	case it := <-s.queue:
		if it.err != nil {
			// Reading again gives the same answer.
			select {
			case s.queue <- it:
			default:
			}
			return 0, nil, it.err
		}
		return websocket.MessageText, it.frame, nil
	case <-s.dead:
		// Frames that were queued before the end are still read first.
		select {
		case it := <-s.queue:
			if it.err == nil {
				return websocket.MessageText, it.frame, nil
			}
		default:
		}
		return 0, nil, s.cause()
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}

// Write sends a text frame to the platform through the relay.
func (s *sessionLink) Write(ctx context.Context, typ websocket.MessageType, p []byte) error {
	if typ != websocket.MessageText {
		return errors.New("only text frames are sent")
	}
	select {
	case <-s.dead:
		return s.cause()
	default:
	}
	if err := s.rc.conn.Send(ipc.KindFrame, s.gen, p); err != nil {
		s.finish(err)
		return err
	}
	return ctx.Err()
}

// Close ends the connection with a close code the platform sees.
func (s *sessionLink) Close(code websocket.StatusCode, reason string) error {
	err := s.rc.conn.SendJSON(ipc.KindClose, s.gen, ipc.CloseNotice{Code: int(code), Reason: reason})
	s.finish(errors.New("the connection was closed"))
	return err
}

// CloseNow ends it without ceremony.
func (s *sessionLink) CloseNow() error {
	err := s.rc.conn.SendJSON(ipc.KindClose, s.gen, ipc.CloseNotice{Code: -1})
	s.finish(errors.New("the connection was closed"))
	return err
}

// SetReadLimit sets the largest frame the session accepts.
func (s *sessionLink) SetReadLimit(n int64) {
	s.mu.Lock()
	s.readLimit = min(n, ipc.MaxBody)
	s.mu.Unlock()
}
