package mac

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Everything in this file builds or reads text and runs nothing, so it is tested on any system.

// --- the firewall (pf) and the network adapters -----------------------------------------------
//
// macOS ships a rule set that evaluates every anchor under "com.apple/", in alphabetical order.
// The agent's anchors live there and sort first, so /etc/pf.conf is never edited.

const isolationAnchor = "com.apple/000.muninnward-isolation"

// blockAnchor is the anchor of one blocked address or range. The name is a digest: anchor names
// are short, and the address itself does not belong in one.
func blockAnchor(target netip.Prefix) string {
	sum := sha256.Sum256([]byte(target.Masked().String()))
	return "com.apple/000.muninnward-block-" + hex.EncodeToString(sum[:8])
}

func blockRules(target netip.Prefix) string {
	address := target.Masked().String()
	return "block drop quick from any to " + address + "\nblock drop quick from " + address + " to any\n"
}

// isolationRules let the machine talk to itself, ask for an address and reach the platform on its
// port. Everything else is dropped. "flags any": the agent's connection exists already when the
// lock is made, and it has to go on working so that the agent can answer the order.
func isolationRules(gateway []netip.Addr, port int) string {
	return isolationRulesFor(gateway, port, "")
}

// isolationRulesFor is isolationRules where, when relay is set, only that account may open the connection to the platform.
func isolationRulesFor(gateway []netip.Addr, port int, relay string) string {
	owner := ""
	if relay != "" {
		owner = " user " + relay
	}
	var rules strings.Builder
	rules.WriteString("pass quick on lo0 all\n")
	rules.WriteString("pass out quick inet proto udp from any port 68 to any port 67\n")
	rules.WriteString("pass in quick inet proto udp from any port 67 to any port 68\n")
	ipv6 := false
	for _, addr := range gateway {
		addr = addr.Unmap()
		ipv6 = ipv6 || addr.Is6()
		rules.WriteString("pass out quick proto tcp from any to " + addr.String() + " port " + strconv.Itoa(port) + owner + " flags any keep state\n")
	}
	if ipv6 {
		rules.WriteString("pass quick inet6 proto icmp6 all\n")
	}
	rules.WriteString("block drop quick all\n")
	return rules.String()
}

func pfEnabled(info string) bool { return strings.Contains(info, "Status: Enabled") }

var adapterName = regexp.MustCompile(`^(en|bridge|vlan|bond)[0-9]{1,3}$`)

// wifiDevices reads the devices of the Wi-Fi ports from `networksetup -listallhardwareports`.
func wifiDevices(output string) []string {
	var devices []string
	wifi := false
	for _, line := range strings.Split(output, "\n") {
		key, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch key {
		case "Hardware Port":
			wifi = value == "Wi-Fi" || value == "AirPort"
		case "Device":
			if wifi && adapterName.MatchString(value) {
				devices = append(devices, value)
			}
		}
	}
	return devices
}

// defaultGateway reads the router from `route -n get default`.
func defaultGateway(output string) []netip.Addr {
	for _, line := range strings.Split(output, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if found && key == "gateway" {
			if addr, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
				return []netip.Addr{addr}
			}
		}
	}
	return nil
}

var (
	accountName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	terminal    = regexp.MustCompile(`^ttys[0-9]{3,4}$`)
)

func validAccountName(name string) bool { return accountName.MatchString(name) }

// validTerminal accepts a terminal the way utmpx writes it (ttys001).
func validTerminal(session string) bool { return terminal.MatchString(session) }

// pwpolicyArgs disable or enable an account: a disabled account cannot sign in at all.
func pwpolicyArgs(name string, enable bool) []string {
	flag := "-disableuser"
	if enable {
		flag = "-enableuser"
	}
	return []string{"-u", name, flag}
}

// psArgs list the processes on a terminal, one per line with the owner: "  123 bob".
func psArgs(session string) []string {
	return []string{"-t", session, "-o", "pid=,user="}
}

// parsePS reads the output of psArgs and returns the processes of the account.
func parsePS(output, account string) []int {
	var pids []int
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != account {
			continue
		}
		if pid, err := strconv.Atoi(fields[0]); err == nil && pid > 1 {
			pids = append(pids, pid)
		}
	}
	return pids
}
