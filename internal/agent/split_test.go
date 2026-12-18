//go:build !windows

package agent

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/ipc"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/relay"
)

// The whole chain: the agent as the core, a relay on a real socket, and a gateway that signs.
func TestTheSplitAgentWorksThroughARelayWithSignedFrames(t *testing.T) {
	gateway := &fakeGateway{signed: true}
	a, _ := setup(t, gateway)
	dir, err := os.MkdirTemp("", "mw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	_ = os.Chmod(dir, 0o750)
	path := filepath.Join(dir, "core.sock")
	listener, err := ipc.Listen(path, ipc.ListenOptions{UID: -1, GID: -1, Allow: func(p ipc.Peer) bool { return p.UID == os.Geteuid() }})
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := &relay.Server{Listener: listener, Logger: quiet}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx) }()
	go func() {
		_ = relay.Run(ctx, relay.Config{SocketPath: path, CoreUID: os.Geteuid(), Version: "test", Logger: quiet})
	}()
	a.Connector = server
	a.RequireSigned = true
	go func() { _ = a.Run(ctx) }()

	waitFor(t, gateway.received, "heartbeat")
	waitFor(t, gateway.received, "config.ack")
	gateway.mu.Lock()
	defer gateway.mu.Unlock()
	if gateway.authenticated == 0 {
		t.Fatal("the agent never got through")
	}
	_ = time.Second
	_ = protocol.Version
}
