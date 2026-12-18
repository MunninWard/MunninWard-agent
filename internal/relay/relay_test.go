//go:build !windows

package relay

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/ipc"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// platform is a stand-in for the gateway: it echoes frames and closes with a code when told to.
func platform(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		conn.SetReadLimit(8 << 20)
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			if string(data) == "forbid" {
				_ = conn.Close(websocket.StatusPolicyViolation, "revoked")
				return
			}
			if err := conn.Write(r.Context(), websocket.MessageText, append([]byte("echo:"), data...)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	return "ws" + strings.TrimPrefix(server.URL, "http")
}

type rig struct {
	server *Server
	cancel context.CancelFunc
}

// start runs a core server and a relay against each other on a temporary socket.
func start(t *testing.T, allow func(ipc.Peer) bool, onRefused ...func(error)) *rig {
	t.Helper()
	dir, err := os.MkdirTemp("", "mw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	_ = os.Chmod(dir, 0o750)
	path := filepath.Join(dir, "core.sock")
	listener, err := ipc.Listen(path, ipc.ListenOptions{UID: -1, GID: -1, Allow: allow})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	server := &Server{Listener: listener, Logger: quiet(), Version: "test"}
	if len(onRefused) > 0 {
		server.OnRefused = onRefused[0]
	}
	go func() { _ = server.Serve(ctx) }()
	go func() {
		_ = Run(ctx, Config{SocketPath: path, CoreUID: os.Geteuid(), Version: "test", Logger: quiet()})
	}()
	return &rig{server: server, cancel: cancel}
}

func mine(p ipc.Peer) bool { return p.UID == os.Geteuid() }

func connect(t *testing.T, r *rig, url, mode string) (transport.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return r.server.Connect(ctx, transport.Params{URL: url, Mode: mode, UserAgent: "test"})
}

func TestFramesGoBothWaysThroughTheRelay(t *testing.T) {
	r := start(t, mine)
	conn, err := connect(t, r, platform(t), "dev")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, text := range []string{"one", "two", strings.Repeat("x", 1<<20)} {
		if err := conn.Write(ctx, websocket.MessageText, []byte(text)); err != nil {
			t.Fatal(err)
		}
		_, got, err := conn.Read(ctx)
		if err != nil || string(got) != "echo:"+text {
			t.Fatalf("got %d bytes, %v", len(got), err)
		}
	}
}

func TestTheCloseCodeOfThePlatformReachesTheSession(t *testing.T) {
	r := start(t, mine)
	conn, err := connect(t, r, platform(t), "dev")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = conn.Write(ctx, websocket.MessageText, []byte("forbid"))
	_, _, err = conn.Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("the close code is lost: %v", err)
	}
}

func TestAnUnencryptedAddressIsRefusedInProdByTheRelayToo(t *testing.T) {
	r := start(t, mine)
	if _, err := connect(t, r, platform(t), "prod"); err == nil {
		t.Fatal("a prod agent connected without encryption")
	}
}

func TestTheSessionCanOpenAnotherConnectionAfterOneEnded(t *testing.T) {
	r := start(t, mine)
	url := platform(t)
	for i := 0; i < 3; i++ {
		conn, err := connect(t, r, url, "dev")
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		_ = conn.Close(websocket.StatusNormalClosure, "bye")
	}
}

func TestSomebodyElseCannotBeTheRelay(t *testing.T) {
	refused := make(chan error, 1)
	r := start(t, func(ipc.Peer) bool { return false }, func(err error) {
		select {
		case refused <- err:
		default:
		}
	})
	select {
	case <-refused:
	case <-time.After(3 * time.Second):
		t.Fatal("a peer the rule refuses was not reported")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := r.server.Connect(ctx, transport.Params{URL: "ws://127.0.0.1:1", Mode: "dev"}); err == nil {
		t.Fatal("the core opened a connection through a relay it refused")
	}
}

func TestACoreWithoutARelayWaitsAndGivesUp(t *testing.T) {
	dir, _ := os.MkdirTemp("", "mw")
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o750)
	listener, err := ipc.Listen(filepath.Join(dir, "core.sock"), ipc.ListenOptions{UID: -1, GID: -1, Allow: mine})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Listener: listener, Logger: quiet()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx) }()
	short, stop := context.WithTimeout(ctx, 200*time.Millisecond)
	defer stop()
	if _, err := server.Connect(short, transport.Params{URL: "ws://x", Mode: "dev"}); err == nil {
		t.Fatal("connected without a relay")
	}
}

// A relay that misbehaves must not be able to hurt the core: garbage, a message that only the core may send, an
// oversized frame.
func TestARelayThatBreaksTheProtocolIsCutOff(t *testing.T) {
	dir, _ := os.MkdirTemp("", "mw")
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o750)
	path := filepath.Join(dir, "core.sock")
	listener, err := ipc.Listen(path, ipc.ListenOptions{UID: -1, GID: -1, Allow: mine})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Listener: listener, Logger: quiet()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx) }()

	bad := func(kind ipc.Kind, body []byte) {
		conn, err := ipc.Dial(path, os.Geteuid())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SendJSON(ipc.KindHello, 0, ipc.Hello{Role: "relay", Version: "x"})
		_ = conn.Send(kind, 1, body)
		conn.Close()
	}
	bad(ipc.KindOpen, []byte(`{"url":"wss://evil"}`))    // only the core opens
	bad(ipc.KindClosed, []byte(`not json`))              // malformed
	bad(ipc.KindFrame, nil)                              // a frame without a connection is dropped
	bad(ipc.KindOpenFailed, []byte(`{"error":"x","zz"`)) // truncated

	// The server is still there for a good relay. (It has dealt with the bad ones first: one that is late would replace it.)
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		server.mu.Lock()
		idle := server.current == nil
		server.mu.Unlock()
		if idle {
			break
		}
	}
	go func() {
		_ = Run(ctx, Config{SocketPath: path, CoreUID: os.Geteuid(), Version: "x", Logger: quiet()})
	}()
	conn, err := func() (transport.Conn, error) {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return server.Connect(c, transport.Params{URL: platform(t), Mode: "dev"})
	}()
	if err != nil {
		t.Fatalf("a bad relay broke the core: %v", err)
	}
	_ = conn.CloseNow()
}

// A message of an old connection, late from the relay, must not end or feed the new one.
func TestAMessageOfAnOldConnectionIsThrownAway(t *testing.T) {
	rc := &relayConn{}
	sess := rc.begin()
	ctx := context.Background()
	if err := rc.dispatch(ctx, ipc.KindClosed, sess.gen-1, []byte(`{"code":1000}`)); err != nil {
		t.Fatal(err)
	}
	if err := rc.dispatch(ctx, ipc.KindFrame, sess.gen+5, []byte("late")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sess.dead:
		t.Fatal("an old message ended the new connection")
	default:
	}
	if len(sess.queue) != 0 {
		t.Fatal("an old frame reached the new connection")
	}
	// A kind that only the core may send is a break of the protocol whatever the number.
	if err := rc.dispatch(ctx, ipc.KindOpen, 0, nil); err == nil {
		t.Fatal("an open from the relay was accepted")
	}
}
