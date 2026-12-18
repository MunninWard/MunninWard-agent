package windows

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Everything in this file builds or reads text and runs nothing, so it is tested on any system.

// forbiddenInAccountName are the characters Windows does not allow in a local account name; they
// also keep a name from reaching a program as an option.
const forbiddenInAccountName = "\"/\\[]:|<>+=;,?*@"

// validAccountName accepts what a local Windows account can be called.
func validAccountName(name string) bool {
	if name == "" || len(name) > 64 || strings.TrimSpace(name) != name || strings.HasPrefix(name, "-") {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsControl(r) || strings.ContainsRune(forbiddenInAccountName, r)
	})
}

var sessionNumber = regexp.MustCompile(`^[0-9]{1,6}$`)

func validSessionNumber(id string) bool { return sessionNumber.MatchString(id) }

// netUserArgs enables or disables a local account (the accounts that are not active cannot sign
// in, whatever the method).
func netUserArgs(name string, active bool) []string {
	state := "/active:no"
	if active {
		state = "/active:yes"
	}
	return []string{"user", name, state}
}

// --- addresses ------------------------------------------------------------------------------

// ruleName is the name of the firewall rule for a block; the name is how the rule is found again.
func ruleName(target netip.Prefix, direction string) string {
	text := strings.NewReplacer("/", "_", ":", "-").Replace(target.String())
	return "MuninnWard block " + direction + " " + text
}

// netshAddBlock adds one rule that drops traffic to or from a network (direction in or out).
func netshAddBlock(target netip.Prefix, direction string) []string {
	return []string{"advfirewall", "firewall", "add", "rule",
		"name=" + ruleName(target, direction), "dir=" + direction, "action=block",
		"remoteip=" + target.String(), "profile=any", "enable=yes"}
}

func netshDeleteRule(name string) []string {
	return []string{"advfirewall", "firewall", "delete", "rule", "name=" + name}
}

// --- isolation --------------------------------------------------------------------------------

const (
	isolationRuleOut  = "MuninnWard isolation gateway"
	isolationRuleDHCP = "MuninnWard isolation dhcp"
	isolationRuleDHCI = "MuninnWard isolation dhcp reply"
)

// isolationRules are the netsh commands that lock the firewall. Every rule there is goes off
// first: in Windows a rule that allows something wins over "block by default", so a machine
// would otherwise still answer on remote desktop or SSH. Then come the rules that let the agent's
// connection to the platform through (replies come back by themselves, the firewall keeps
// state), and last the policy that blocks everything else. Windows keeps the firewall across
// restarts, so no early unit is needed.
func isolationRules(gateway []netip.Addr, port int) [][]string {
	return isolationRulesFor(gateway, port, "")
}

// isolationRulesFor is isolationRules where, when relay is set, only that service may open the connection to the platform.
func isolationRulesFor(gateway []netip.Addr, port int, relay string) [][]string {
	var remote []string
	for _, addr := range gateway {
		remote = append(remote, addr.Unmap().String())
	}
	allowOut := []string{"advfirewall", "firewall", "add", "rule", "name=" + isolationRuleOut, "dir=out", "action=allow",
		"protocol=TCP", "remoteip=" + strings.Join(remote, ","), "remoteport=" + strconv.Itoa(port), "profile=any", "enable=yes"}
	if relay != "" {
		// Only the relay's service: the connection to the platform is the relay's, and nothing else on the machine may use it.
		allowOut = append(allowOut, "service="+relay)
	}
	return [][]string{
		{"advfirewall", "set", "allprofiles", "state", "on"},
		{"advfirewall", "firewall", "set", "rule", "name=all", "new", "enable=no"},
		allowOut,
		{"advfirewall", "firewall", "add", "rule", "name=" + isolationRuleDHCP, "dir=out", "action=allow",
			"protocol=UDP", "localport=68", "remoteport=67", "profile=any", "enable=yes"},
		{"advfirewall", "firewall", "add", "rule", "name=" + isolationRuleDHCI, "dir=in", "action=allow",
			"protocol=UDP", "localport=68", "remoteport=67", "profile=any", "enable=yes"},
		{"advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"},
	}
}

// isolationRelease puts the Windows default policy back and removes the agent's rules. A policy
// the machine's owner had set differently is not remembered: it is documented that releasing
// restores the default (block inbound, allow outbound).
func isolationRelease() [][]string {
	return [][]string{
		{"advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"},
		netshDeleteRule(isolationRuleOut),
		netshDeleteRule(isolationRuleDHCP),
		netshDeleteRule(isolationRuleDHCI),
	}
}

// adapterNameOK accepts the name of an adapter ("Ethernet", "Wi-Fi", "vEthernet (Default Switch)")
// for netsh: no quotation marks or control characters.
func adapterNameOK(name string) bool {
	if name == "" || len(name) > 128 || strings.TrimSpace(name) != name {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || r == '"' })
}

func netshAdapter(name string, enable bool) []string {
	state := "admin=disabled"
	if enable {
		state = "admin=enabled"
	}
	return []string{"interface", "set", "interface", "name=" + name, state}
}

// --- what the machine depends on --------------------------------------------------------------

// routeGateways reads the default gateways from the output of \`route print\`: the lines of the
// active routes whose destination and mask are 0.0.0.0.
func routeGateways(output string) []netip.Addr {
	var found []netip.Addr
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		if addr, err := netip.ParseAddr(fields[2]); err == nil && addr.Is4() && !addr.IsUnspecified() {
			found = append(found, addr)
		}
	}
	return found
}
