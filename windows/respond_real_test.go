//go:build windows && realsystem

package windows

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/MunninWard/MunninWard-agent/internal/isolation"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
)

// These change a real Windows machine and need an administrator on a test machine. They need a
// second machine on the network: MW_PEER is its IPv4 address, with TCP listeners on ports 22
// (plays the platform) and 9000 (plays everything else).

func peer(t *testing.T) (netip.Addr, func(port string) bool) {
	t.Helper()
	address, err := netip.ParseAddr(os.Getenv("MW_PEER"))
	if err != nil {
		t.Skip("needs MW_PEER and a test machine")
	}
	return address, func(port string) bool {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(address.String(), port), 2*time.Second)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}
}

func canSignIn(t *testing.T, account, password string) bool {
	t.Helper()
	pointer := func(s string) uintptr {
		p, err := syscall.UTF16PtrFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		return uintptr(unsafe.Pointer(p))
	}
	var token syscall.Handle
	ok, _, _ := syscall.NewLazyDLL("advapi32.dll").NewProc("LogonUserW").Call(
		pointer(account), pointer("."), pointer(password), 3, 0, uintptr(unsafe.Pointer(&token)))
	if ok != 0 {
		_ = syscall.CloseHandle(token)
	}
	return ok != 0
}

func TestRealSystem(t *testing.T) {
	address, reach := peer(t)
	ctx := context.Background()
	r := New().Responder()

	t.Run("an account is locked and put back", func(t *testing.T) {
		const account = "mwrealtest"
		secret := make([]byte, 5)
		if _, err := rand.Read(secret); err != nil {
			t.Fatal(err)
		}
		password := "Aa1-" + hex.EncodeToString(secret)
		if out, err := exec.Command("net", "user", account, password, "/add").CombinedOutput(); err != nil {
			t.Fatalf("create the test account: %v %s", err, out)
		}
		defer func() {
			if out, err := exec.Command("net", "user", account, "/delete").CombinedOutput(); err != nil {
				t.Errorf("delete the test account: %v %s", err, out)
			}
		}()
		if !canSignIn(t, account, password) {
			t.Fatal("set-up: the account must be able to sign in")
		}
		before, err := r.LockAccount(ctx, account)
		if err != nil {
			t.Fatal(err)
		}
		if canSignIn(t, account, password) {
			t.Fatal("a locked account could sign in")
		}
		if err := r.UnlockAccount(ctx, account, before); err != nil {
			t.Fatal(err)
		}
		if !canSignIn(t, account, password) {
			t.Fatal("the account could not sign in after it was unlocked")
		}
	})

	t.Run("an address is blocked and lifted", func(t *testing.T) {
		if !reach("9000") {
			t.Fatal("set-up: the peer must be reachable")
		}
		target := netip.PrefixFrom(address, 32)
		defer func() { _ = r.UnblockIP(ctx, target) }()
		if err := r.BlockIP(ctx, target, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		if reach("9000") {
			t.Fatal("a blocked address could be reached")
		}
		if err := r.UnblockIP(ctx, target); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		if !reach("9000") {
			t.Fatal("the address could not be reached after the block was lifted")
		}
	})

	t.Run("the default gateway is known and protected", func(t *testing.T) {
		protected := r.(interface {
			ProtectedAddrs(context.Context) []netip.Addr
		}).ProtectedAddrs(ctx)
		if len(protected) == 0 || slices.Contains(protected, address) {
			t.Fatalf("unexpected protected addresses: %d", len(protected))
		}
	})
}

// TestRealIsolation takes every network adapter of the machine down. Run it from a scheduled task
// (a session over the network dies) and only with something that brings the network back if it fails.
func TestRealIsolation(t *testing.T) {
	address, reach := peer(t)
	if !reach("22") || !reach("9000") {
		t.Fatal("set-up: the peer must be reachable on both ports")
	}
	dir := t.TempDir()
	newController := func() *isolation.Controller {
		c := &isolation.Controller{Dir: dir, Network: New().Network(), Logger: logging.Logger(),
			Event: func(action, _, _ string, _ map[string]any) { t.Logf("event %s", action) }}
		if err := c.Open(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	network := New().Network()
	up := func() []string {
		names, err := network.Up(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return names
	}
	before := up()
	t.Logf("adapters up before: %d", len(before))
	c := newController()
	defer func() {
		_ = c.Release(context.Background())
		_ = network.Raise(context.Background(), before)
	}()
	if err := c.Begin(context.Background(), []netip.Addr{address}, 22); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	finished := make(chan struct{})
	go func(running *isolation.Controller) {
		defer close(finished)
		running.Run(ctx)
	}(c)

	waitFor := func(what string, limit time.Duration, check func() bool) {
		t.Helper()
		for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
			if check() {
				t.Logf("ok: %s", what)
				return
			}
		}
		t.Fatalf("timed out: %s (adapters up: %d)", what, len(up()))
	}
	waitFor("every adapter down", 30*time.Second, func() bool { return len(up()) == 0 })
	if reach("22") || reach("9000") {
		t.Fatal("the network is down, nothing may be reachable")
	}
	if err := network.Raise(context.Background(), before); err != nil {
		t.Fatal(err)
	}
	waitFor("during the window the platform is reachable", 25*time.Second, func() bool { return reach("22") })
	if reach("9000") {
		t.Fatal("during the window nothing but the platform may be reachable")
	}
	waitFor("the adapters are closed again", isolation.VerifyWindow+45*time.Second, func() bool { return len(up()) == 0 })

	// The guard must be completely done before the isolation is lifted, or it closes things again.
	stop()
	<-finished
	c = newController()
	if !c.Isolated() {
		t.Fatal("the isolation must survive a restart")
	}
	if err := c.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	lifted, told := time.Now(), time.Time{}
	waitFor("lifting brings the network back without restrictions", 120*time.Second, func() bool {
		if reach("9000") && reach("22") {
			t.Logf("reachable %s after the isolation was lifted", time.Since(lifted).Round(time.Second))
			return true
		}
		if time.Since(told) > 20*time.Second {
			told = time.Now()
			out, _ := exec.Command("powershell", "-NoProfile", "-Command", "Get-NetIPAddress -AddressFamily IPv4 | % { $_.InterfaceAlias + ' ' + $_.IPAddress + ' ' + $_.AddressState }; Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | % { 'route ' + $_.NextHop }; netsh advfirewall show allprofiles firewallpolicy | Select-String Policy").CombinedOutput()
			_, dialErr := net.DialTimeout("tcp", net.JoinHostPort(address.String(), "9000"), 2*time.Second)
			t.Logf("after %s: %v\n%s", time.Since(lifted).Round(time.Second), dialErr, out)
		}
		return false
	})
}

// TestRealSession logs a real session off: MW_SESSION is its number (see `query session`).
func TestRealSession(t *testing.T) {
	session := os.Getenv("MW_SESSION")
	if session == "" {
		t.Skip("needs MW_SESSION and a test machine")
	}
	exists := func() bool {
		// query.exe exits with 1 also when it found sessions: only its list counts.
		out, _ := exec.Command("query", "session").Output()
		return slices.Contains(strings.Fields(string(out)), session)
	}
	if !exists() {
		t.Fatal("set-up: the session must exist")
	}
	if err := New().Responder().EndSession(context.Background(), "", session); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(60 * time.Second); exists(); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("the session was not ended")
		}
	}
}
