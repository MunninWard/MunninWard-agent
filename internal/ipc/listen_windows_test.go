//go:build windows

package ipc

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func ownSID(t *testing.T) string {
	t.Helper()
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

func pipeName(t *testing.T) string {
	return fmt.Sprintf(`\\.\pipe\muninnward-test-%d-%s`, os.Getpid(), strings.ReplaceAll(t.Name(), "/", "-"))
}

func TestAPipeCarriesFramesBetweenTheCoreAndTheRelay(t *testing.T) {
	sid := ownSID(t)
	name := pipeName(t)
	listener, err := Listen(name, ListenOptions{
		SDDL:  "D:P(A;;GA;;;SY)(A;;GRGW;;;" + sid + ")",
		Allow: func(peer Peer) bool { return peer.SID == sid },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	servicePIDOf = func(string) (uint32, error) { return uint32(os.Getpid()), nil }
	defer func() { servicePIDOf = servicePID }()

	done := make(chan error, 1)
	go func() {
		conn, peer, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		if peer.SID != sid || peer.PID != os.Getpid() {
			done <- fmt.Errorf("the peer is %+v", peer)
			return
		}
		kind, gen, body, err := conn.Recv()
		if err != nil {
			done <- err
			return
		}
		done <- conn.Send(kind, gen, append([]byte("echo:"), body...))
	}()
	conn, err := Dial(name, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Send(KindFrame, 7, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	kind, gen, body, err := conn.Recv()
	if err != nil || kind != KindFrame || gen != 7 || string(body) != "echo:hello" {
		t.Fatalf("%v %d %q %v", kind, gen, body, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestAPeerTheRuleDoesNotAllowIsClosed(t *testing.T) {
	sid := ownSID(t)
	name := pipeName(t)
	listener, err := Listen(name, ListenOptions{
		SDDL:  "D:P(A;;GA;;;SY)(A;;GRGW;;;" + sid + ")",
		Allow: func(peer Peer) bool { return peer.SID == "S-1-5-80-0" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	servicePIDOf = func(string) (uint32, error) { return uint32(os.Getpid()), nil }
	defer func() { servicePIDOf = servicePID }()
	refused := make(chan error, 1)
	go func() { _, _, err := listener.Accept(); refused <- err }()
	conn, err := Dial(name, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var denied *RefusedError
	if err := <-refused; !asRefused(err, &denied) {
		t.Fatalf("not refused: %v", err)
	}
}

func asRefused(err error, target **RefusedError) bool {
	refused, ok := err.(*RefusedError)
	if ok {
		*target = refused
	}
	return ok
}

func TestAPipeSomebodyElseMadeFirstIsNotTaken(t *testing.T) {
	sid := ownSID(t)
	name := pipeName(t)
	options := ListenOptions{SDDL: "D:P(A;;GA;;;SY)(A;;GRGW;;;" + sid + ")", Allow: func(Peer) bool { return true }}
	first, err := Listen(name, options)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if second, err := Listen(name, options); err == nil {
		second.Close()
		t.Fatal("a second listener took a name that was taken")
	}
}

func TestTheRelayRefusesAPipeFromAnotherProcess(t *testing.T) {
	sid := ownSID(t)
	name := pipeName(t)
	listener, err := Listen(name, ListenOptions{SDDL: "D:P(A;;GA;;;SY)(A;;GRGW;;;" + sid + ")", Allow: func(Peer) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() { _, _, _ = listener.Accept() }()
	// The service manager says the core is somebody else.
	servicePIDOf = func(string) (uint32, error) { return uint32(os.Getpid()) + 4, nil }
	defer func() { servicePIDOf = servicePID }()
	if conn, err := Dial(name, 0); err == nil {
		conn.Close()
		t.Fatal("the relay connected to a pipe that the core's service does not serve")
	}
	servicePIDOf = func(string) (uint32, error) { return 0, nil }
	if conn, err := Dial(name, 0); err == nil {
		conn.Close()
		t.Fatal("the relay connected while the core's service does not run")
	}
}
