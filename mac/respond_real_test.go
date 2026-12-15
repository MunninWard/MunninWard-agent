//go:build darwin && realsystem

package mac

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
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
