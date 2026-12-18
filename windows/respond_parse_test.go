package windows

import (
	"net/netip"
	"strings"
	"testing"
)

func TestAccountNamesForNetUser(t *testing.T) {
	for name, want := range map[string]bool{
		"alice": true, "svc backup": true, "Anna-Lisa": true, "user.name": true, "bob$": true,
		"": false, "-x": false, "a/b": false, `a\b`: false, "a:b": false, "a;b": false, `a"b`: false,
		"a|b": false, "a\nb": false, " a": false, "a ": false, "a@b": false, strings.Repeat("a", 65): false,
	} {
		if got := validAccountName(name); got != want {
			t.Errorf("%q = %v", name, got)
		}
	}
	if got := strings.Join(netUserArgs("alice", false), " "); got != "user alice /active:no" {
		t.Fatal(got)
	}
	if got := strings.Join(netUserArgs("alice", true), " "); got != "user alice /active:yes" {
		t.Fatal(got)
	}
	for id, want := range map[string]bool{"1": true, "123456": true, "": false, "-1": false, "1 2": false, "1234567": false, "abc": false} {
		if got := validSessionNumber(id); got != want {
			t.Errorf("session %q = %v", id, got)
		}
	}
}

func TestBlockRules(t *testing.T) {
	target := netip.MustParsePrefix("203.0.113.0/24")
	got := strings.Join(netshAddBlock(target, "in"), " ")
	want := "advfirewall firewall add rule name=MuninnWard block in 203.0.113.0_24 dir=in action=block remoteip=203.0.113.0/24 profile=any enable=yes"
	if got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
	v6 := netip.MustParsePrefix("2001:db8::7/128")
	if name := ruleName(v6, "out"); name != "MuninnWard block out 2001-db8--7_128" {
		t.Fatalf("name = %q", name)
	}
	if got := strings.Join(netshDeleteRule(ruleName(target, "out")), " "); got != "advfirewall firewall delete rule name=MuninnWard block out 203.0.113.0_24" {
		t.Fatal(got)
	}
}

func TestTheIsolationLockAddsItsRulesBeforeItChangesThePolicy(t *testing.T) {
	rules := isolationRules([]netip.Addr{netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("2001:db8::20")}, 443)
	last := strings.Join(rules[len(rules)-1], " ")
	if last != "advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound" {
		t.Fatalf("the policy must come last, after the rules that keep the connection: %s", last)
	}
	joined := make([]string, len(rules))
	for i, rule := range rules {
		joined[i] = strings.Join(rule, " ")
	}
	text := strings.Join(joined, "\n")
	for _, want := range []string{
		"advfirewall set allprofiles state on\nadvfirewall firewall set rule name=all new enable=no\n",
		"name=MuninnWard isolation gateway dir=out action=allow protocol=TCP remoteip=198.51.100.20,2001:db8::20 remoteport=443",
		"protocol=UDP localport=68 remoteport=67",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	release := isolationRelease()
	if got := strings.Join(release[0], " "); got != "advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound" {
		t.Fatalf("releasing puts the default back first: %s", got)
	}
	if len(release) != 4 {
		t.Fatalf("release = %v", release)
	}
}

func TestAdaptersAreSwitchedByNameWithoutQuotes(t *testing.T) {
	for name, want := range map[string]bool{"Ethernet": true, "Wi-Fi": true, "vEthernet (Default Switch)": true, "": false, `a"b`: false, "a\nb": false, " x": false} {
		if got := adapterNameOK(name); got != want {
			t.Errorf("%q = %v", name, got)
		}
	}
	if got := strings.Join(netshAdapter("Wi-Fi", false), " "); got != "interface set interface name=Wi-Fi admin=disabled" {
		t.Fatal(got)
	}
	if got := strings.Join(netshAdapter("Wi-Fi", true), " "); got != "interface set interface name=Wi-Fi admin=enabled" {
		t.Fatal(got)
	}
}

func TestDefaultGatewaysFromRoutePrint(t *testing.T) {
	output := `===========================================================================
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     25
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
      192.168.1.0    255.255.255.0         On-link      192.168.1.50    281
          0.0.0.0          0.0.0.0         On-link       10.0.0.9     5000
`
	got := routeGateways(output)
	if len(got) != 1 || got[0] != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("gateways = %v", got)
	}
}

func TestOnlyTheRelayServiceMayOpenTheConnectionOnASplitAgent(t *testing.T) {
	gateway := []netip.Addr{netip.MustParseAddr("198.51.100.20")}
	found := false
	for _, command := range isolationRulesFor(gateway, 443, "muninnward-relay") {
		if strings.Contains(strings.Join(command, " "), "remoteport=443") && strings.Contains(strings.Join(command, " "), "service=muninnward-relay") {
			found = true
		}
	}
	if !found {
		t.Fatal("the connection is not tied to the relay's service")
	}
	for _, command := range isolationRulesFor(gateway, 443, "") {
		if strings.Contains(strings.Join(command, " "), "service=") {
			t.Fatal("the whole agent's rules changed")
		}
	}
}
