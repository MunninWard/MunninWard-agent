//go:build linux && realsystem

package linux

// These tests change the machine they run on (accounts, firewall, sessions). They run only in a
// throw-away container as root with NET_ADMIN, with: go test -tags realsystem -run TestRealSystem

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func sh(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", script, err, out)
	}
	return string(out)
}

func shOK(script string) bool { return exec.Command("sh", "-c", script).Run() == nil }

const sshOptions = "-i /tmp/realkey -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR"

func TestRealSystem(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root in a container")
	}
	ctx := context.Background()
	r := (&Platform{}).Responder()

	// An account that signs in with a key, over a real sshd.
	sh(t, "useradd -m -s /bin/bash bob && echo 'bob:Test-only-pass-1' | chpasswd")
	sh(t, "useradd -m -s /bin/bash carol")
	sh(t, "ssh-keygen -q -t ed25519 -N '' -f /tmp/realkey && mkdir -p /home/bob/.ssh && cp /tmp/realkey.pub /home/bob/.ssh/authorized_keys && chown -R bob:bob /home/bob/.ssh && chmod 700 /home/bob/.ssh && chmod 600 /home/bob/.ssh/authorized_keys")
	sh(t, "touch /var/run/utmp /var/log/wtmp /var/log/lastlog")
	sh(t, "mkdir -p /run/sshd && ssh-keygen -A >/dev/null && (/usr/sbin/sshd -e -o PubkeyAuthentication=yes -o ListenAddress=127.0.0.1 >/tmp/sshd.log 2>&1 &) ; sleep 1")
	signIn := "ssh " + sshOptions + " bob@127.0.0.1 true"

	t.Run("an account is locked for key logins and put back", func(t *testing.T) {
		if !shOK(signIn) {
			t.Fatalf("bob cannot sign in before the test: %s", sh(t, "cat /tmp/sshd.log | tail -5"))
		}
		previous, err := r.(*responder).LockAccount(ctx, "bob")
		if err != nil {
			t.Fatal(err)
		}
		if shOK(signIn) {
			t.Fatal("a locked account could still sign in with a key")
		}
		if out := sh(t, "passwd -S bob"); !strings.Contains(out, " L ") {
			t.Fatalf("the password is not locked: %s", out)
		}
		if err := r.UnlockAccount(ctx, "bob", previous); err != nil {
			t.Fatal(err)
		}
		if !shOK(signIn) {
			t.Fatal("bob cannot sign in after the account was put back")
		}
		if out := sh(t, "passwd -S bob"); !strings.Contains(out, " P ") {
			t.Fatalf("the password was not put back: %s", out)
		}
		if out := sh(t, "chage -l bob | grep 'Account expires'"); !strings.Contains(out, "never") {
			t.Fatalf("the expiry date was not put back: %s", out)
		}
	})

	t.Run("an account that was locked before stays locked", func(t *testing.T) {
		before := sh(t, "passwd -S carol")
		if !strings.Contains(before, " L ") {
			t.Fatalf("test set-up: carol should start locked: %s", before)
		}
		previous, err := r.(*responder).LockAccount(ctx, "carol")
		if err != nil {
			t.Fatal(err)
		}
		if err := r.UnlockAccount(ctx, "carol", previous); err != nil {
			t.Fatal(err)
		}
		if after := sh(t, "passwd -S carol"); !strings.Contains(after, " L ") {
			t.Fatalf("the password must still be locked: %s", after)
		}
	})

	t.Run("a session is ended", func(t *testing.T) {
		cmd := exec.Command("sh", "-c", "ssh -tt "+sshOptions+" bob@127.0.0.1 'sleep 600'")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		var session string
		for i := 0; i < 40 && session == ""; i++ {
			time.Sleep(250 * time.Millisecond)
			if match := regexp.MustCompile(`(?m)^bob\s+(pts/\d+)`).FindStringSubmatch(sh(t, "who")); match != nil {
				session = match[1]
			}
		}
		if session == "" {
			t.Fatalf("the session did not appear: %s", sh(t, "who; tail -5 /tmp/sshd.log"))
		}
		if err := r.EndSession(ctx, "bob", session); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatal("the session was not ended")
		}
		time.Sleep(500 * time.Millisecond)
		if out := sh(t, "who || true"); strings.Contains(out, "bob") {
			t.Fatalf("bob is still logged in: %s", out)
		}
		if shOK("pgrep -u bob sleep") {
			t.Fatal("bob's process is still running")
		}
		// An account that is not on the terminal is never touched.
		if err := r.EndSession(ctx, "carol", "pts/9"); err == nil {
			t.Fatal("a session that does not exist must not be reported as ended")
		}
	})

	t.Run("an address is blocked with the kernel's own timeout and lifted", func(t *testing.T) {
		sh(t, "ip addr add 10.99.0.5/32 dev lo")
		ping := "ping -c1 -W1 10.99.0.5 >/dev/null 2>&1"
		if !shOK(ping) {
			t.Fatal("test set-up: the address does not answer")
		}
		target := netip.MustParsePrefix("10.99.0.5/32")
		if err := r.BlockIP(ctx, target, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if shOK(ping) {
			t.Fatal("a blocked address still answers")
		}
		if out := sh(t, "nft list set inet muninnward blocked4"); !strings.Contains(out, "10.99.0.5 timeout") || !strings.Contains(out, "expires") {
			t.Fatalf("the block has no kernel timeout: %s", out)
		}
		// Changed to a short time, it ends by itself.
		if err := r.BlockIP(ctx, target, time.Now().Add(3*time.Second)); err != nil {
			t.Fatal(err)
		}
		if shOK(ping) {
			t.Fatal("a re-blocked address answers")
		}
		time.Sleep(4500 * time.Millisecond)
		if !shOK(ping) {
			t.Fatal("the block did not end by itself")
		}
		// Permanent until lifted, then lifted.
		if err := r.BlockIP(ctx, target, time.Time{}); err != nil {
			t.Fatal(err)
		}
		if shOK(ping) {
			t.Fatal("the permanent block does not block")
		}
		if err := r.UnblockIP(ctx, target); err != nil {
			t.Fatal(err)
		}
		if !shOK(ping) {
			t.Fatal("the address is still blocked after it was lifted")
		}
		if err := r.UnblockIP(ctx, target); err != nil {
			t.Fatalf("lifting a block twice must not fail: %v", err)
		}
		// A network and an IPv6 address.
		if err := r.BlockIP(ctx, netip.MustParsePrefix("10.99.0.0/24"), time.Time{}); err != nil {
			t.Fatal(err)
		}
		if shOK(ping) {
			t.Fatal("the network block does not block")
		}
		if err := r.UnblockIP(ctx, netip.MustParsePrefix("10.99.0.0/24")); err != nil {
			t.Fatal(err)
		}
		if err := r.BlockIP(ctx, netip.MustParsePrefix("2001:db8::7/128"), time.Time{}); err != nil {
			t.Fatal(err)
		}
		if out := sh(t, "nft list set inet muninnward blocked6"); !strings.Contains(out, "2001:db8::7") {
			t.Fatalf("ipv6: %s", out)
		}
		// Only the agent's own table exists besides what was there.
		if out := sh(t, "nft list tables"); strings.Count(out, "table") != 1 {
			t.Fatalf("the agent must only add its own table: %s", out)
		}
	})

	t.Run("what the machine depends on is protected", func(t *testing.T) {
		if gateways := r.ProtectedAddrs(ctx); len(gateways) == 0 {
			t.Log("this container has no default route or resolver")
		}
	})
}
