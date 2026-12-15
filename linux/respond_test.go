//go:build linux

package linux

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/response"
)

type recorded struct {
	program string
	args    []string
	stdin   string
}

type fakeRun struct {
	calls  []recorded
	fail   map[string]error  // by "program arg0 arg1"
	stderr map[string]string // by key
}

func (f *fakeRun) run(_ context.Context, stdin, program string, args ...string) (string, error) {
	f.calls = append(f.calls, recorded{program: program, args: args, stdin: stdin})
	key := program + " " + strings.Join(args, " ")
	if err := f.fail[key]; err != nil {
		return f.stderr[key], err
	}
	return "", nil
}

func newTestResponder(t *testing.T, shadow string) (*responder, *fakeRun) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "shadow")
	if err := os.WriteFile(path, []byte(shadow), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRun{fail: map[string]error{}, stderr: map[string]string{}}
	return &responder{
		run:    runner.run,
		find:   func(name string) (string, bool) { return "/sbin/" + name, true },
		now:    func() time.Time { return time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) },
		shadow: path, resolv: filepath.Join(dir, "resolv.conf"), proc: filepath.Join(dir, "proc"),
	}, runner
}

const shadowFile = "root:$6$secret:19000:0:99999:7:::\n" +
	"alice:$6$hash:19000:0:99999:7::20000:\n" +
	"bob:!$6$hash:19000:0:99999:7:::\n"

func TestLockingAnAccountKeepsWhatIsNeededToPutItBack(t *testing.T) {
	r, run := newTestResponder(t, shadowFile)
	previous, err := r.LockAccount(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if previous != "locked=0;expire=20000" {
		t.Fatalf("previous = %q", previous)
	}
	if strings.Contains(previous, "hash") || strings.Contains(previous, "secret") {
		t.Fatal("the kept state must never hold a password hash")
	}
	if got := strings.Join(run.calls[0].args, " "); got != "-e 1 -L alice" || run.calls[0].program != "/sbin/usermod" {
		t.Fatalf("call = %s %s", run.calls[0].program, got)
	}
	if err := r.UnlockAccount(context.Background(), "alice", previous); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(run.calls[1].args, " "); got != "-e 20000 -U alice" {
		t.Fatalf("unlock call = %s", got)
	}
}

func TestAPasswordThatWasLockedBeforeStaysLocked(t *testing.T) {
	r, run := newTestResponder(t, shadowFile)
	previous, err := r.LockAccount(context.Background(), "bob")
	if err != nil {
		t.Fatal(err)
	}
	if previous != "locked=1;expire=" {
		t.Fatalf("previous = %q", previous)
	}
	if got := strings.Join(run.calls[0].args, " "); got != "-e 1 bob" {
		t.Fatalf("an already locked password must not be locked twice: %s", got)
	}
	if err := r.UnlockAccount(context.Background(), "bob", previous); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(run.calls[1].args, " "); got != "-e  bob" && got != "-e bob" {
		t.Fatalf("it must not be unlocked: %q", got)
	}
	if strings.Contains(strings.Join(run.calls[1].args, " "), "-U") {
		t.Fatal("a password that was locked before must stay locked")
	}
}

func TestAccountNamesAreChecked(t *testing.T) {
	r, run := newTestResponder(t, shadowFile)
	for _, name := range []string{"-rf", "a b", "al;ice", "", strings.Repeat("a", 40), "../etc", "al\nice"} {
		if _, err := r.LockAccount(context.Background(), name); !errors.Is(err, response.ErrNotFound) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := r.LockAccount(context.Background(), "nobody"); !errors.Is(err, response.ErrNotFound) {
		t.Errorf("an account that is not in the shadow file: %v", err)
	}
	if len(run.calls) != 0 {
		t.Fatalf("nothing may run for a bad name: %v", run.calls)
	}
}

func TestAFailingToolDoesNotLeakTheAccountIntoTheError(t *testing.T) {
	r, run := newTestResponder(t, shadowFile)
	run.fail["/sbin/usermod -e 1 -L alice"] = &exitError{program: "/sbin/usermod", code: 6}
	_, err := r.LockAccount(context.Background(), "alice")
	if err == nil || strings.Contains(err.Error(), "alice") {
		t.Fatalf("err = %v", err)
	}
}

func TestBlockingWithNftSetsUpTheTableOnceAndUsesKernelTimeouts(t *testing.T) {
	r, run := newTestResponder(t, shadowFile)
	run.fail["/sbin/nft list table inet muninnward"] = errors.New("no table")
	target := netip.MustParsePrefix("203.0.113.9/32")
	until := r.now().Add(time.Hour)
	if err := r.BlockIP(context.Background(), target, until); err != nil {
		t.Fatal(err)
	}
	var script []string
	for _, call := range run.calls {
		if call.stdin != "" {
			script = append(script, call.stdin)
		}
	}
	if len(script) != 3 || !strings.HasPrefix(script[0], "add table inet muninnward") {
		t.Fatalf("scripts = %q", script)
	}
	if script[1] != "delete element inet muninnward blocked4 { 203.0.113.9 }\n" {
		t.Fatalf("a block that exists is replaced: %q", script[1])
	}
	if script[2] != "add element inet muninnward blocked4 { 203.0.113.9 timeout 3600s }\n" {
		t.Fatalf("add = %q", script[2])
	}
	// Once the table is there it is not made again.
	delete(run.fail, "/sbin/nft list table inet muninnward")
	run.calls = nil
	if err := r.BlockIP(context.Background(), netip.MustParsePrefix("2001:db8::/64"), time.Time{}); err != nil {
		t.Fatal(err)
	}
	for _, call := range run.calls {
		if strings.Contains(call.stdin, "add table") {
			t.Fatal("the table must be created once")
		}
	}
	if last := run.calls[len(run.calls)-1].stdin; last != "add element inet muninnward blocked6 { 2001:db8::/64 }\n" {
		t.Fatalf("a block with no end has no timeout: %q", last)
	}
}

func TestABlockThatHasEndedIsNotMade(t *testing.T) {
	r, run := newTestResponder(t, shadowFile)
	if err := r.BlockIP(context.Background(), netip.MustParsePrefix("203.0.113.9/32"), r.now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(run.calls) != 0 {
		t.Fatal("nothing to do for a block that has ended")
	}
}

func TestUnblockingTreatsAMissingElementAsDone(t *testing.T) {
	r, run := newTestResponder(t, shadowFile)
	key := "/sbin/nft -f -"
	run.fail[key] = &exitError{program: "/sbin/nft", code: 1}
	run.stderr[key] = "Error: Could not process rule: No such file or directory"
	if err := r.UnblockIP(context.Background(), netip.MustParsePrefix("203.0.113.9/32")); err != nil {
		t.Fatalf("an element that is gone is already unblocked: %v", err)
	}
	run.stderr[key] = "/dev/stdin:1:34-42: Error: element does not exist"
	if err := r.UnblockIP(context.Background(), netip.MustParsePrefix("203.0.113.9/32")); err != nil {
		t.Fatalf("an element that does not exist is already unblocked: %v", err)
	}
	run.stderr[key] = "Error: something else"
	if err := r.UnblockIP(context.Background(), netip.MustParsePrefix("203.0.113.9/32")); err == nil {
		t.Fatal("another failure must be reported")
	}
}

func TestWithoutNftTheFallbackUsesIptables(t *testing.T) {
	r, run := newTestResponder(t, shadowFile)
	r.find = func(name string) (string, bool) {
		if name == "nft" {
			return "", false
		}
		return "/sbin/" + name, true
	}
	run.fail["/sbin/iptables -C INPUT -s 203.0.113.9 -m comment --comment muninnward -j DROP"] = errors.New("missing")
	run.fail["/sbin/iptables -C OUTPUT -d 203.0.113.9 -m comment --comment muninnward -j DROP"] = errors.New("missing")
	if err := r.BlockIP(context.Background(), netip.MustParsePrefix("203.0.113.9/32"), time.Time{}); err != nil {
		t.Fatal(err)
	}
	var inserted []string
	for _, call := range run.calls {
		if len(call.args) > 0 && call.args[0] == "-I" {
			inserted = append(inserted, strings.Join(call.args, " "))
		}
	}
	if len(inserted) != 2 || inserted[0] != "-I INPUT 1 -s 203.0.113.9 -m comment --comment muninnward -j DROP" {
		t.Fatalf("inserted = %q", inserted)
	}
	// IPv6 uses ip6tables.
	run.calls = nil
	_ = r.BlockIP(context.Background(), netip.MustParsePrefix("2001:db8::1/128"), time.Time{})
	if run.calls[0].program != "/sbin/ip6tables" {
		t.Fatalf("program = %s", run.calls[0].program)
	}
}

func TestNothingIsDoneInsideAContainerThatSeesTheHost(t *testing.T) {
	p := &Platform{root: "/host"}
	if _, ok := p.Responder().(response.Unsupported); !ok {
		t.Fatal("a container must not change the host's accounts or firewall")
	}
}
