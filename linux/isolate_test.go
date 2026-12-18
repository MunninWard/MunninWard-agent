//go:build linux

package linux

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheFirewallLockLetsThroughOnlyTheGateway(t *testing.T) {
	rules := isolationRules([]netip.Addr{netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("2001:db8::20")}, 443)
	for _, want := range []string{
		"add table inet muninnward_isolation\ndelete table inet muninnward_isolation\nadd table inet muninnward_isolation\n",
		"add chain inet muninnward_isolation input { type filter hook input priority -300; policy drop; }",
		"add chain inet muninnward_isolation output { type filter hook output priority -300; policy drop; }",
		"add chain inet muninnward_isolation forward { type filter hook forward priority -300; policy drop; }",
		`add rule inet muninnward_isolation output oifname "lo" accept`,
		"add rule inet muninnward_isolation output ip daddr { 198.51.100.20 } tcp dport 443 accept",
		"add rule inet muninnward_isolation output ip6 daddr { 2001:db8::20 } tcp dport 443 accept",
		"add rule inet muninnward_isolation input ct state established,related ip saddr { 198.51.100.20 } accept",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("the lock lacks %q", want)
		}
	}
	// Nothing else is let out: no rule accepts all traffic.
	for _, line := range strings.Split(rules, "\n") {
		if strings.HasPrefix(line, "add rule") && strings.HasSuffix(line, "accept") && !strings.Contains(line, "lo") &&
			!strings.Contains(line, "dport") && !strings.Contains(line, "saddr") && !strings.Contains(line, "icmpv6") {
			t.Errorf("an open rule: %q", line)
		}
	}
	v4Only := isolationRules([]netip.Addr{netip.MustParseAddr("::ffff:198.51.100.20")}, 80)
	if strings.Contains(v4Only, "ip6 daddr") || !strings.Contains(v4Only, "ip daddr { 198.51.100.20 } tcp dport 80") {
		t.Fatalf("an IPv4 address written as IPv6 is IPv4: %s", v4Only)
	}
}

func TestListingAdaptersThatAreUp(t *testing.T) {
	sys := t.TempDir()
	for name, flags := range map[string]string{"lo": "0x9\n", "eth0": "0x1003\n", "eth1": "0x1002\n", "wlan0": "0x1103\n", "br-x": "0x1003\n"} {
		if err := os.MkdirAll(filepath.Join(sys, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sys, name, "flags"), []byte(flags), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Files in the directory (bonding_masters) are not adapters.
	_ = os.WriteFile(filepath.Join(sys, "bonding_masters"), []byte(""), 0o644)
	n := &network{sys: sys}
	up, err := n.Up(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(up, ","); got != "br-x,eth0,wlan0" {
		t.Fatalf("up = %s (loopback and adapters that are down are not listed)", got)
	}
}

func TestAdaptersAreTakenDownOneByOneWithFixedArguments(t *testing.T) {
	run := &fakeRun{fail: map[string]error{}, stderr: map[string]string{}}
	n := &network{run: run.run, find: func(name string) (string, bool) { return "/sbin/" + name, true }}
	if err := n.Down(context.Background(), []string{"eth0", "lo", "--help", "wlan0"}); err != nil {
		t.Fatal(err)
	}
	var calls []string
	for _, call := range run.calls {
		calls = append(calls, call.program+" "+strings.Join(call.args, " "))
	}
	want := "/sbin/ip link set dev eth0 down|/sbin/ip link set dev wlan0 down"
	if strings.Join(calls, "|") != want {
		t.Fatalf("calls = %v (loopback and invalid names are never touched)", calls)
	}
	run.fail["/sbin/ip link set dev eth0 down"] = &exitError{program: "/sbin/ip", code: 2}
	if err := n.Down(context.Background(), []string{"eth0", "wlan0"}); err == nil {
		t.Fatal("a failure must be reported")
	}
}

func TestTheEarlyUnitDoesNothingOnAMachineThatIsNotIsolated(t *testing.T) {
	unit := earlyLockUnit("/usr/local/bin/muninnward-agent", "/var/lib/muninnward-agent/isolation.json")
	for _, want := range []string{
		"ConditionPathExists=/var/lib/muninnward-agent/isolation.json",
		"Before=network-pre.target",
		"ExecStart=/usr/local/bin/muninnward-agent isolation apply",
		"DefaultDependencies=no",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q", want)
		}
	}
}

func TestAdapterFlagsAndNames(t *testing.T) {
	for flags, want := range map[string]bool{"0x1003\n": true, "0x1002\n": false, "0x1\n": true, "junk": false, "": false} {
		if got := adapterIsUp(flags); got != want {
			t.Errorf("%q = %v", flags, got)
		}
	}
	for name, want := range map[string]bool{"eth0": true, "enp3s0": true, "br-1a2b": true, "veth1@if3": true, "": false, "-x": false, "a b": false, "../x": false, "waytoolongadaptername": false} {
		if got := validAdapter(name); got != want {
			t.Errorf("adapter %q = %v", name, got)
		}
	}
}

func TestOnlyTheRelayMayOpenTheConnectionOnASplitAgent(t *testing.T) {
	gateway := []netip.Addr{netip.MustParseAddr("198.51.100.20")}
	split := isolationRulesFor(gateway, 443, 998)
	if !strings.Contains(split, "tcp dport 443 meta skuid 998 accept") {
		t.Fatalf("the connection is not tied to the relay's account:\n%s", split)
	}
	whole := isolationRulesFor(gateway, 443, -1)
	if strings.Contains(whole, "skuid") || whole != isolationRules(gateway, 443) {
		t.Fatalf("the whole agent's rules changed:\n%s", whole)
	}
}
