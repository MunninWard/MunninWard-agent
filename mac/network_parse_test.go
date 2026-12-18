package mac

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestTheIsolationLetsThroughOnlyThePlatformAndDHCP(t *testing.T) {
	rules := isolationRules([]netip.Addr{netip.MustParseAddr("203.0.113.9")}, 443)
	if !strings.Contains(rules, "to 203.0.113.9 port 443 flags any keep state") || !strings.HasSuffix(rules, "block drop quick all\n") {
		t.Fatalf("unexpected rules:\n%s", rules)
	}
	if strings.Contains(rules, "icmp6") {
		t.Fatal("IPv6 is only opened when the platform has an IPv6 address")
	}
}

func TestBlockAnchorsAreStablePerRangeAndDoNotNameTheAddress(t *testing.T) {
	a, b := blockAnchor(netip.MustParsePrefix("198.51.100.7/24")), blockAnchor(netip.MustParsePrefix("198.51.100.0/24"))
	if a != b || strings.Contains(a, "198") || a == blockAnchor(netip.MustParsePrefix("198.51.101.0/24")) {
		t.Fatalf("unexpected anchors %q and %q", a, b)
	}
}

func TestReadingWiFiDevicesAndTheGateway(t *testing.T) {
	ports := "Hardware Port: Ethernet Adapter (en4)\nDevice: en4\n\nHardware Port: Wi-Fi\nDevice: en0\nEthernet Address: x\n"
	if got := wifiDevices(ports); !slices.Equal(got, []string{"en0"}) {
		t.Fatalf("wifi devices: %v", got)
	}
	got := defaultGateway("   route to: default\n    gateway: 192.168.0.1\n  interface: en0\n")
	if len(got) != 1 || got[0].String() != "192.168.0.1" {
		t.Fatalf("gateway: %v", got)
	}
}

func TestOnlyTheRelayMayOpenTheConnectionOnASplitAgent(t *testing.T) {
	gateway := []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	if rules := isolationRulesFor(gateway, 443, "_muninnward"); !strings.Contains(rules, "port 443 user _muninnward flags any keep state") {
		t.Fatalf("the connection is not tied to the relay's account:\n%s", rules)
	}
	if isolationRulesFor(gateway, 443, "") != isolationRules(gateway, 443) {
		t.Fatal("the whole agent's rules changed")
	}
}
