//go:build !windows

package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// Peer is who is at the other end of the socket, as the operating system says (not as the peer says).
type Peer struct {
	UID int
	PID int
}

// ListenOptions say how the core's socket is made.
type ListenOptions struct {
	// Mode is the permission of the socket file (default 0600).
	Mode os.FileMode
	// UID and GID own the socket file and its directory (-1: leave them as they come).
	UID, GID int
	// Allow decides who may connect. It is required: a socket that lets everybody in is refused.
	Allow func(Peer) bool
}

// Listener accepts connections from the relay.
type Listener struct {
	raw   *net.UnixListener
	path  string
	allow func(Peer) bool
}

// Listen makes the core's socket. The directory has to belong to the current user and be closed to everybody else
// (a socket in a directory somebody else can change could be replaced), a leftover socket of a core that died is removed
// and nothing else is.
func Listen(path string, opts ListenOptions) (*Listener, error) {
	if opts.Allow == nil {
		return nil, errors.New("ipc: listen: no rule for who may connect")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("ipc: create %s: %w", dir, err)
	}
	if err := checkDirectory(dir); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("ipc: %s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("ipc: remove the old socket: %w", err)
		}
	}
	raw, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("ipc: listen on %s: %w", path, err)
	}
	mode := opts.Mode
	if mode == 0 {
		mode = 0o600
	}
	fail := func(err error) (*Listener, error) {
		_ = raw.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		return fail(fmt.Errorf("ipc: set the mode of the socket: %w", err))
	}
	if opts.UID >= 0 || opts.GID >= 0 {
		for _, target := range []string{path, dir} {
			if err := os.Chown(target, opts.UID, opts.GID); err != nil {
				return fail(fmt.Errorf("ipc: set the owner of %s: %w", target, err))
			}
		}
		// The group has to be able to walk into the directory (the process's umask may have taken that away).
		if opts.GID >= 0 {
			if err := os.Chmod(dir, 0o750); err != nil {
				return fail(fmt.Errorf("ipc: set the mode of %s: %w", dir, err))
			}
		}
	}
	return &Listener{raw: raw, path: path, allow: opts.Allow}, nil
}

// checkDirectory refuses a directory that somebody else could change.
func checkDirectory(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("ipc: look at %s: %w", dir, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("ipc: %s is not a directory", dir)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("ipc: %s belongs to another user", dir)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("ipc: %s can be changed by others (%v)", dir, info.Mode().Perm())
	}
	return nil
}

// Accept waits for the relay. A connection from somebody the rule does not allow is closed, and the
// refusal is returned so that the core can report it; the listener keeps working.
func (l *Listener) Accept() (*Conn, Peer, error) {
	raw, err := l.raw.AcceptUnix()
	if err != nil {
		return nil, Peer{}, fmt.Errorf("ipc: accept: %w", err)
	}
	peer, err := peerOf(raw)
	if err != nil {
		_ = raw.Close()
		return nil, Peer{}, &RefusedError{Reason: fmt.Sprintf("could not tell who connected: %v", err)}
	}
	if !l.allow(peer) {
		_ = raw.Close()
		return nil, peer, &RefusedError{Reason: fmt.Sprintf("uid %d (pid %d) is not allowed", peer.UID, peer.PID)}
	}
	return NewConn(raw), peer, nil
}

// Close stops listening and removes the socket.
func (l *Listener) Close() error {
	err := l.raw.Close()
	_ = os.Remove(l.path)
	return err
}

// RefusedError says a connection was turned away.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "ipc: connection refused: " + e.Reason }

// Dial connects to the core's socket. The core has to be who it should be (wantUID, for the real
// thing 0): a relay does not hand a connection to the platform to a socket that somebody else made.
func Dial(path string, wantUID int) (*Conn, error) {
	raw, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("ipc: connect to %s: %w", path, err)
	}
	peer, err := peerOf(raw)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("ipc: could not tell who listens on %s: %w", path, err)
	}
	if peer.UID != wantUID {
		_ = raw.Close()
		return nil, fmt.Errorf("ipc: %s is served by uid %d, not %d", path, peer.UID, wantUID)
	}
	return NewConn(raw), nil
}
