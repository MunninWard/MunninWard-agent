//go:build linux

package linux

import (
	"context"
	"slices"
	"testing"
)

func TestOnlyUsermodLeavesTheServiceSandbox(t *testing.T) {
	var got []string
	record := func(_ context.Context, _, program string, args ...string) (string, error) {
		got = append([]string{program}, args...)
		return "", nil
	}
	find := func(name string) (string, bool) { return "/usr/bin/" + name, true }

	run := outsideSandbox(record, find, true)
	_, _ = run(context.Background(), "", "/usr/sbin/usermod", "-L", "someone")
	want := []string{"/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--description=MuninnWard agent account change", "--", "/usr/sbin/usermod", "-L", "someone"}
	if !slices.Equal(got, want) {
		t.Fatalf("usermod in a service: %v", got)
	}
	_, _ = run(context.Background(), "", "/usr/sbin/nft", "-f", "-")
	if !slices.Equal(got, []string{"/usr/sbin/nft", "-f", "-"}) {
		t.Fatalf("another program must stay in the sandbox: %v", got)
	}
	_, _ = outsideSandbox(record, find, false)(context.Background(), "", "/usr/sbin/usermod", "-L", "someone")
	if !slices.Equal(got, []string{"/usr/sbin/usermod", "-L", "someone"}) {
		t.Fatalf("outside a service usermod runs directly: %v", got)
	}
}
