//go:build !windows

package ipc

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func socketDir(t *testing.T) string {
	t.Helper()
	// Short path: the name of a Unix socket is limited to about a hundred characters.
	dir, err := os.MkdirTemp("", "mw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestOnlyAnAllowedPeerGetsThrough(t *testing.T) {
	path := filepath.Join(socketDir(t), "core.sock")
	listener, err := Listen(path, ListenOptions{UID: -1, GID: -1, Allow: func(p Peer) bool { return p.UID == os.Geteuid() }})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if client, err := Dial(path, os.Geteuid()); err == nil {
			_ = client.SendJSON(KindHello, 0, Hello{Role: "relay", Version: "test"})
		}
	}()
	conn, peer, err := listener.Accept()
	if err != nil {
		t.Fatalf("an allowed peer is refused: %v", err)
	}
	defer conn.Close()
	if peer.UID != os.Geteuid() || peer.PID != os.Getpid() {
		t.Fatalf("the peer is not who connected: %+v", peer)
	}
	kind, _, _, err := conn.Recv()
	if err != nil || kind != KindHello {
		t.Fatalf("got %v %v", kind, err)
	}
}

func TestAPeerTheRuleRefusesIsClosed(t *testing.T) {
	path := filepath.Join(socketDir(t), "core.sock")
	listener, err := Listen(path, ListenOptions{UID: -1, GID: -1, Allow: func(Peer) bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() { _, _ = Dial(path, os.Geteuid()) }()
	_, _, err = listener.Accept()
	var refused *RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("a refused peer is let in: %v", err)
	}
}

func TestACoreOfTheWrongUserIsNotTrusted(t *testing.T) {
	path := filepath.Join(socketDir(t), "core.sock")
	listener, err := Listen(path, ListenOptions{UID: -1, GID: -1, Allow: func(Peer) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() { _, _, _ = listener.Accept() }()
	if _, err := Dial(path, os.Geteuid()+1); err == nil {
		t.Fatal("a relay connected to a socket of the wrong user")
	}
}

func TestNoRuleNoSocket(t *testing.T) {
	if _, err := Listen(filepath.Join(socketDir(t), "core.sock"), ListenOptions{UID: -1, GID: -1}); err == nil {
		t.Fatal("a socket without a rule for who may connect was made")
	}
}

func TestADirectoryOthersCanChangeIsRefused(t *testing.T) {
	dir := socketDir(t)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	allow := func(Peer) bool { return true }
	if _, err := Listen(filepath.Join(dir, "core.sock"), ListenOptions{UID: -1, GID: -1, Allow: allow}); err == nil {
		t.Fatal("a socket was made in a directory anybody can change")
	}
}

func TestOnlyAnOldSocketIsRemoved(t *testing.T) {
	dir := socketDir(t)
	path := filepath.Join(dir, "core.sock")
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, ListenOptions{UID: -1, GID: -1, Allow: func(Peer) bool { return true }}); err == nil {
		t.Fatal("a file that is not a socket was replaced")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "not a socket" {
		t.Fatal("the file was changed")
	}
}
