//go:build darwin && realsystem

package mac

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/isolation"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
)

// TestRealSystem locks a real account and ends a real session. It creates and deletes the account
// mwrealtest, so it needs root and a test machine: run it over `ssh -t` (the session it ends is on
// the terminal of the test).
func TestRealSystem(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root on a test Mac")
	}
	const account = "mwrealtest"
	secret := make([]byte, 12)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	password := "Aa1-" + hex.EncodeToString(secret)
	if out, err := exec.Command("/usr/sbin/sysadminctl", "-addUser", account, "-password", password).CombinedOutput(); err != nil {
		t.Fatalf("create the test account: %v %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("/usr/sbin/sysadminctl", "-deleteUser", account).CombinedOutput(); err != nil {
			t.Errorf("delete the test account: %v %s", err, out)
		}
	})
	signIn := func() bool {
		return exec.Command("/usr/bin/dscl", "/Local/Default", "-authonly", account, password).Run() == nil
	}
	ctx := context.Background()
	r := New().Responder()

	t.Run("an account is locked and put back", func(t *testing.T) {
		if !signIn() {
			t.Fatal("set-up: the account must be able to sign in")
		}
		before, err := r.LockAccount(ctx, account)
		if err != nil {
			t.Fatal(err)
		}
		if signIn() {
			t.Fatal("a locked account could sign in")
		}
		if err := r.UnlockAccount(ctx, account, before); err != nil {
			t.Fatal(err)
		}
		if !signIn() {
			t.Fatal("the account could not sign in after it was unlocked")
		}
	})

	t.Run("a session is ended", func(t *testing.T) {
		cmd := exec.Command("/usr/bin/sudo", "-u", account, "/bin/sleep", "600")
		cmd.Stdin = os.Stdin
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		var terminal string
		for i := 0; i < 40 && terminal == ""; i++ {
			time.Sleep(250 * time.Millisecond)
			out, _ := exec.Command("/bin/ps", "-U", account, "-o", "tty=").Output()
			for _, field := range strings.Fields(string(out)) {
				if strings.HasPrefix(field, "ttys") {
					terminal = field
				}
			}
		}
		if terminal == "" {
			_ = cmd.Process.Kill()
			t.Fatal("no process of the account appeared on a terminal (run the test over ssh -t)")
		}
		if err := r.EndSession(ctx, account, terminal); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatal("the session was not ended")
		}
	})
}

// peer is a second machine on the network: MW_PEER is its IPv4 address, with TCP listeners on
// ports 22 (plays the platform) and 9000 (plays everything else).
func peer(t *testing.T) (netip.Addr, func(port string) bool) {
	t.Helper()
	address, err := netip.ParseAddr(os.Getenv("MW_PEER"))
	if err != nil || os.Geteuid() != 0 {
		t.Skip("needs root, MW_PEER and a test Mac")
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

func TestRealBlock(t *testing.T) {
	address, reach := peer(t)
	ctx := context.Background()
	r := New().Responder()
	if !reach("9000") {
		t.Fatal("set-up: the peer must be reachable")
	}
	target := netip.PrefixFrom(address, 32)
	defer func() { _ = r.UnblockIP(ctx, target) }()
	if err := r.BlockIP(ctx, target, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if reach("9000") {
		t.Fatal("a blocked address could be reached")
	}
	if err := r.UnblockIP(ctx, target); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if !reach("9000") {
		t.Fatal("the address could not be reached after the block was lifted")
	}
}

// TestRealIsolation takes the Mac's network adapters down. Run it detached from the session, with
// something that brings the network back if it fails.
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
	t.Logf("adapters up before: %v", before)
	c := newController()
	defer func() {
		_ = c.Release(context.Background())
		_ = network.Unlock(context.Background())
		_ = network.Raise(context.Background(), before)
	}()
	if err := c.Begin(context.Background(), []netip.Addr{address}, 22); err != nil {
		t.Fatal(err)
	}
	if reach("9000") || !reach("22") {
		t.Fatal("the lock must let through the platform and nothing else")
	}
	t.Log("ok: the firewall lock")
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
		t.Fatalf("timed out: %s (adapters up: %v)", what, up())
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

	stop()
	<-finished
	c = newController()
	if !c.Isolated() {
		t.Fatal("the isolation must survive a restart")
	}
	if err := c.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor("lifting brings the network back without restrictions", 120*time.Second, func() bool { return reach("9000") && reach("22") })
}
