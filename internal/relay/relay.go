package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/ipc"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
)

const (
	handshakeTimeout = 15 * time.Second
	writeTimeout     = 10 * time.Second
	// frameLimit is the largest frame from the platform (the same as the agent's own limit).
	frameLimit = 4 << 20
)

// Config is what the relay needs. It has no secrets: the core tells it where to connect, one connection at a time.
type Config struct {
	SocketPath string
	// CoreUID is who has to serve the socket (0).
	CoreUID   int
	Version   string
	Logger    *slog.Logger
	Connector transport.Connector
}

// ErrRestart is what the relay ends with when the core says it is another version: a nonzero exit, so that the service
// manager starts the relay again, and then from the binary that is now in place.
var ErrRestart = errors.New("the core is another version than this relay: restarting")

// Run is the relay: it connects to the core and forwards frames until ctx ends.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Connector == nil {
		cfg.Connector = transport.Direct{}
	}
	delay := time.Second
	for {
		conn, err := ipc.Dial(cfg.SocketPath, cfg.CoreUID)
		if err == nil {
			delay = time.Second
			err = logging.Catch("relay", func() error { return serve(ctx, cfg, conn) })
			_ = conn.Close()
			if errors.Is(err, ErrRestart) {
				return err
			}
			if ctx.Err() != nil {
				return nil
			}
			cfg.Logger.Warn("the connection to the core ended", "err", err)
		} else if ctx.Err() == nil {
			cfg.Logger.Warn("cannot reach the core", "err", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		delay = min(delay*2, 30*time.Second)
	}
}

// serve forwards between the core and the platform over one connection to the core.
func serve(ctx context.Context, cfg Config, core *ipc.Conn) error {
	if err := core.SendJSON(ipc.KindHello, 0, ipc.Hello{Role: "relay", Version: cfg.Version}); err != nil {
		return err
	}
	// There is one connection to the platform at a time, the one the core asked for last (currentGen).
	var current transport.Conn
	var currentGen uint32
	closeCurrent := func() {
		if current != nil {
			_ = current.CloseNow()
			current = nil
		}
	}
	defer closeCurrent()
	// A read that waits ends when the context does.
	stop := context.AfterFunc(ctx, func() { _ = core.Close() })
	defer stop()
	for {
		kind, gen, body, err := core.Recv()
		if err != nil {
			return err
		}
		switch kind {
		case ipc.KindOpen:
			closeCurrent()
			currentGen = gen
			var request ipc.OpenRequest
			if err := ipc.Decode(body, &request); err != nil {
				return err
			}
			conn, openErr := open(ctx, cfg, request)
			if openErr != nil {
				failure := ipc.Failure{Error: openErr.Error()}
				if code := websocket.CloseStatus(openErr); code > 0 {
					failure.Code = int(code)
				}
				if err := core.SendJSON(ipc.KindOpenFailed, gen, failure); err != nil {
					return err
				}
				continue
			}
			current = conn
			if err := core.Send(ipc.KindOpened, gen, nil); err != nil {
				return err
			}
			go func(conn transport.Conn, gen uint32) {
				defer logging.Recover("relay reader")
				pump(ctx, conn, core, gen)
			}(conn, gen)
		case ipc.KindFetch:
			var request ipc.FetchRequest
			if err := ipc.Decode(body, &request); err != nil {
				return err
			}
			go fetch(ctx, cfg.Logger, core, gen, request)
		case ipc.KindResolve:
			var request ipc.ResolveRequest
			if err := ipc.Decode(body, &request); err != nil {
				return err
			}
			go resolve(ctx, cfg.Logger, core, gen, request)
		case ipc.KindRestart:
			// The core is another version than this relay: end, and the service manager starts the right one.
			return ErrRestart
		case ipc.KindFrame:
			if current == nil || gen != currentGen {
				continue
			}
			writeCtx, cancel := context.WithTimeout(ctx, writeTimeout)
			err := current.Write(writeCtx, websocket.MessageText, body)
			cancel()
			if err != nil {
				cfg.Logger.Warn("could not send a frame to the platform", "err", err)
				closeCurrent()
			}
		case ipc.KindClose:
			var notice ipc.CloseNotice
			if err := ipc.Decode(body, &notice); err != nil {
				return err
			}
			if current != nil && gen == currentGen {
				if notice.Code > 0 {
					_ = current.Close(websocket.StatusCode(notice.Code), notice.Reason)
				}
				closeCurrent()
			}
		default:
			return fmt.Errorf("a %d message from the core", kind)
		}
	}
}

// open connects to the platform. The address is checked against the mode here too: the core is trusted, but a relay
// that connects wherever it is told is not.
func open(ctx context.Context, cfg Config, request ipc.OpenRequest) (transport.Conn, error) {
	if err := identity.CheckURL(request.Mode, request.URL); err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	conn, err := cfg.Connector.Connect(dialCtx, transport.Params{
		URL: request.URL, Mode: request.Mode, UserAgent: request.UserAgent, Pins: request.Pins,
	})
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(frameLimit)
	return conn, nil
}

// pump sends what the platform says to the core, until the connection ends, and then says how it ended.
func pump(ctx context.Context, conn transport.Conn, core *ipc.Conn, gen uint32) {
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			notice := ipc.CloseNotice{Code: -1}
			var closed websocket.CloseError
			if errors.As(err, &closed) {
				notice.Code, notice.Reason = int(closed.Code), closed.Reason
			} else {
				notice.Error = err.Error()
			}
			_ = core.SendJSON(ipc.KindClosed, gen, notice)
			return
		}
		if typ != websocket.MessageText {
			_ = core.SendJSON(ipc.KindClosed, gen, ipc.CloseNotice{Code: -1, Error: "the platform sent a binary frame"})
			_ = conn.CloseNow()
			return
		}
		if err := core.Send(ipc.KindFrame, gen, data); err != nil {
			return
		}
	}
}
