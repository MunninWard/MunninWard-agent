package linux

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// adapterPattern accepts what the kernel allows as the name of a network adapter (15 bytes at
// most, no slash or space), so a name never reaches a program as an option.
var adapterPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,14}$`)

func validAdapter(name string) bool { return adapterPattern.MatchString(name) }

// adapterIsUp reads the flags file of an adapter in /sys/class/net (hex, "0x1003"): bit 0 is IFF_UP.
func adapterIsUp(flags string) bool {
	var value uint64
	if _, err := fmt.Sscanf(strings.TrimSpace(flags), "0x%x", &value); err != nil {
		return false
	}
	return value&0x1 != 0
}

const isolationTable = "muninnward_isolation"

// isolationRules is the firewall lock: nothing in or out except the machine's own loopback, an
// adapter getting an address (DHCP, and neighbour discovery for IPv6), and the agent's
// connection to the platform's gateway. The chains run before every other firewall (priority
// -300) and drop what they do not accept; anything the machine's own firewall drops stays
// dropped. The table is rebuilt in one step, so it is never open in between.
func isolationRules(gateway []netip.Addr, port int) string {
	return isolationRulesFor(gateway, port, -1)
}

// isolationRulesFor is isolationRules where, when relayUID is not negative, only the relay's account may open the
// connection to the platform: the machine is cut off, and the one way out is the one that carries signed frames only.
func isolationRulesFor(gateway []netip.Addr, port int, relayUID int) string {
	owner := ""
	if relayUID >= 0 {
		owner = fmt.Sprintf(" meta skuid %d", relayUID)
	}
	var v4, v6 []string
	for _, addr := range gateway {
		addr = addr.Unmap()
		if addr.Is4() {
			v4 = append(v4, addr.String())
		} else {
			v6 = append(v6, addr.String())
		}
	}
	var b strings.Builder
	t := "inet " + isolationTable
	fmt.Fprintf(&b, "add table %s\ndelete table %s\nadd table %s\n", t, t, t)
	for _, hook := range []string{"input", "output", "forward"} {
		fmt.Fprintf(&b, "add chain %s %s { type filter hook %s priority -300; policy drop; }\n", t, hook, hook)
	}
	fmt.Fprintf(&b, "add rule %s input iifname \"lo\" accept\n", t)
	fmt.Fprintf(&b, "add rule %s output oifname \"lo\" accept\n", t)
	// An adapter that is brought up needs an address, and for IPv6 its neighbours.
	fmt.Fprintf(&b, "add rule %s output udp sport 68 udp dport 67 accept\n", t)
	fmt.Fprintf(&b, "add rule %s input udp sport 67 udp dport 68 accept\n", t)
	fmt.Fprintf(&b, "add rule %s output icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n", t)
	fmt.Fprintf(&b, "add rule %s input icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n", t)
	if len(v4) > 0 {
		set := strings.Join(v4, ", ")
		fmt.Fprintf(&b, "add rule %s output ip daddr { %s } tcp dport %d%s accept\n", t, set, port, owner)
		fmt.Fprintf(&b, "add rule %s input ct state established,related ip saddr { %s } accept\n", t, set)
	}
	if len(v6) > 0 {
		set := strings.Join(v6, ", ")
		fmt.Fprintf(&b, "add rule %s output ip6 daddr { %s } tcp dport %d%s accept\n", t, set, port, owner)
		fmt.Fprintf(&b, "add rule %s input ct state established,related ip6 saddr { %s } accept\n", t, set)
	}
	return b.String()
}

// earlyLockUnit is the systemd unit that puts the firewall lock back at boot, before the
// network is configured: the agent itself starts later than that. It does nothing unless the
// isolation state file exists.
func earlyLockUnit(binary, stateFile string) string {
	return `[Unit]
Description=MuninnWard agent: firewall lock of an isolated machine
Documentation=https://github.com/MunninWard/MunninWard-agent
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target
ConditionPathExists=` + stateFile + `

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=` + binary + ` isolation apply

[Install]
WantedBy=sysinit.target
`
}
