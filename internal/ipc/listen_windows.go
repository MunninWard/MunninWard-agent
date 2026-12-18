//go:build windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// On Windows the local channel is a named pipe, because that is the channel the system itself can limit to one account:
// the pipe is made with an access list that names the system and the relay's service account and nobody else (the
// operating system refuses everybody else before a byte is read), only the first process that asks for the name gets it,
// and a client from another machine is refused. Who connected is then looked up from the connection and checked again.

// ErrUnsupported is returned where a channel cannot be made.
var ErrUnsupported = errors.New("ipc: the local channel is not available here")

// ExpectedService is the service the relay expects to be at the other end of the pipe (the core). The relay finds out which
// process runs it from the service manager and takes the pipe from no other.
var ExpectedService = "muninnward-agent"

// Peer is who is at the other end of the pipe, as the operating system says.
type Peer struct {
	// UID is -1 on Windows: there are no user numbers.
	UID int
	PID int
	// SID is the account the peer's process runs as (for a service, the service's own SID).
	SID string
}

// ListenOptions say how the core's pipe is made.
type ListenOptions struct {
	// SDDL is the access list of the pipe. It is required: a pipe with the default list is refused.
	SDDL string
	// Allow decides who may connect. It is required.
	Allow func(Peer) bool
}

// Listener accepts connections from the relay.
type Listener struct {
	raw   net.Listener
	allow func(Peer) bool
}

// Listen makes the core's pipe. The name must not be taken (a pipe that somebody made first is not the core's).
func Listen(path string, opts ListenOptions) (*Listener, error) {
	if opts.Allow == nil {
		return nil, errors.New("ipc: listen: no rule for who may connect")
	}
	if opts.SDDL == "" {
		return nil, errors.New("ipc: listen: no access list for the pipe")
	}
	if !strings.HasPrefix(path, `\\.\pipe\`) {
		return nil, fmt.Errorf("ipc: %s is not a pipe name", path)
	}
	raw, err := winio.ListenPipe(path, &winio.PipeConfig{
		SecurityDescriptor: opts.SDDL, InputBufferSize: 256 << 10, OutputBufferSize: 256 << 10,
	})
	if err != nil {
		return nil, fmt.Errorf("ipc: listen on %s (is the name taken by somebody else?): %w", path, err)
	}
	return &Listener{raw: raw, allow: opts.Allow}, nil
}

// Accept waits for the relay. A connection from somebody the rule does not allow is closed, and the refusal is returned
// so that the core can report it; the listener keeps working.
func (l *Listener) Accept() (*Conn, Peer, error) {
	raw, err := l.raw.Accept()
	if err != nil {
		return nil, Peer{}, fmt.Errorf("ipc: accept: %w", err)
	}
	peer, err := peerOf(raw, true)
	if err != nil {
		_ = raw.Close()
		return nil, Peer{UID: -1}, &RefusedError{Reason: fmt.Sprintf("could not tell who connected: %v", err)}
	}
	if !l.allow(peer) {
		_ = raw.Close()
		return nil, peer, &RefusedError{Reason: fmt.Sprintf("%s (pid %d) is not allowed", peer.SID, peer.PID)}
	}
	return NewConn(raw), peer, nil
}

// Close stops listening.
func (l *Listener) Close() error { return l.raw.Close() }

// RefusedError says a connection was turned away.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "ipc: connection refused: " + e.Reason }

// handleOf is the operating system handle of a pipe connection.
func handleOf(raw net.Conn) (windows.Handle, error) {
	withHandle, ok := raw.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("the connection has no handle")
	}
	return windows.Handle(withHandle.Fd()), nil
}

// peerOf asks the system who is at the other end: the client's process and the account that process runs as.
func peerOf(raw net.Conn, client bool) (Peer, error) {
	handle, err := handleOf(raw)
	if err != nil {
		return Peer{}, err
	}
	var pid uint32
	if client {
		err = windows.GetNamedPipeClientProcessId(handle, &pid)
	} else {
		err = windows.GetNamedPipeServerProcessId(handle, &pid)
	}
	if err != nil {
		return Peer{}, fmt.Errorf("find the process: %w", err)
	}
	peer := Peer{UID: -1, PID: int(pid)}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		// Not allowed to look (a client with fewer rights than the core never is): the pid stays and the SID is empty.
		return peer, nil
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return Peer{}, fmt.Errorf("open the process token: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return Peer{}, fmt.Errorf("read the process owner: %w", err)
	}
	peer.SID = user.User.Sid.String()
	return peer, nil
}

// servicePIDOf is servicePID, replaceable by a test.
var servicePIDOf = servicePID

// servicePID asks the service manager which process runs a service (0 when it does not run). It needs no rights beyond
// asking about the status, which every account has.
func servicePID(name string) (uint32, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, fmt.Errorf("open the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(manager)
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	service, err := windows.OpenService(manager, name16, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, fmt.Errorf("open the service %s: %w", name, err)
	}
	defer windows.CloseServiceHandle(service)
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(service, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&status)),
		uint32(unsafe.Sizeof(status)), &needed); err != nil {
		return 0, fmt.Errorf("ask for the status of %s: %w", name, err)
	}
	return status.ProcessId, nil
}

// Dial connects to the core's pipe. The core has to be who it should be: the process behind the pipe is the one the
// service manager says runs the core's service. wantUID is not used on Windows. The connection gives the core no right
// to act as the relay (it is made at the lowest level of impersonation).
func Dial(path string, _ int) (*Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := winio.DialPipeContext(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("ipc: connect to %s: %w", path, err)
	}
	handle, err := handleOf(raw)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("ipc: %w", err)
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(handle, &pid); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("ipc: find the process behind the pipe: %w", err)
	}
	want, err := servicePIDOf(ExpectedService)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("ipc: %w", err)
	}
	if want == 0 || want != pid {
		_ = raw.Close()
		return nil, fmt.Errorf("ipc: the pipe is served by process %d, not by the core's service (%d)", pid, want)
	}
	return NewConn(raw), nil
}
