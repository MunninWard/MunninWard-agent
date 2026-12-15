package linux

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Everything in this file builds or reads text and runs nothing, so it is tested on any system.

var (
	accountNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$`)
	sessionPattern     = regexp.MustCompile(`^(pts/[0-9]{1,6}|tty[0-9A-Za-z]{1,8})$`)
)

// validAccountName accepts what a Linux account can be called (also what useradd accepts), so a
// name never reaches a program as an option or with anything a shell would read.
func validAccountName(name string) bool { return accountNamePattern.MatchString(name) }

// validSession accepts a terminal the way utmp writes it.
func validSession(session string) bool { return sessionPattern.MatchString(session) }

// shadowState is what the agent needs from an account's line in /etc/shadow: whether the
// password is locked and the account's expiry date, so the account can be put back. The hash is
// never kept.
type shadowState struct {
	PasswordLocked bool
	// Expire is the day (counted from 1970-01-01) the account expires, empty when it never does.
	Expire string
}

func parseShadow(content, name string) (shadowState, bool) {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 8 || fields[0] != name {
			continue
		}
		return shadowState{PasswordLocked: strings.HasPrefix(fields[1], "!"), Expire: strings.TrimSpace(fields[7])}, true
	}
	return shadowState{}, false
}

// previousText is the text the agent keeps to put a locked account back.
func (s shadowState) previousText() string {
	locked := "0"
	if s.PasswordLocked {
		locked = "1"
	}
	return "locked=" + locked + ";expire=" + s.Expire
}

func parsePrevious(text string) (shadowState, bool) {
	var state shadowState
	var haveLocked, haveExpire bool
	for _, part := range strings.Split(text, ";") {
		key, value, _ := strings.Cut(part, "=")
		switch key {
		case "locked":
			state.PasswordLocked, haveLocked = value == "1", value == "0" || value == "1"
		case "expire":
			if value != "" {
				if _, err := strconv.ParseUint(value, 10, 32); err != nil {
					return shadowState{}, false
				}
			}
			state.Expire, haveExpire = value, true
		}
	}
	return state, haveLocked && haveExpire
}

// lockArgs make an account impossible to sign in with: the expiry date set to the first day
// (which sshd and PAM both honour, also for key logins) and the password locked.
func lockArgs(name string, state shadowState) []string {
	args := []string{"-e", "1"}
	if !state.PasswordLocked {
		args = append(args, "-L")
	}
	return append(args, name)
}

// unlockArgs put back the expiry date and, if the password was not locked before, unlock it.
func unlockArgs(name string, previous shadowState) []string {
	args := []string{"-e", previous.Expire}
	if !previous.PasswordLocked {
		args = append(args, "-U")
	}
	return append(args, name)
}

// sshdSessionMatches reports whether a command line (arguments separated by NUL) is the process
// sshd keeps for a session of the account on the terminal: "sshd: bob@pts/0".
func sshdSessionMatches(cmdline, account, session string) bool {
	text := strings.TrimSpace(strings.ReplaceAll(cmdline, "\x00", " "))
	for _, prefix := range []string{"sshd: ", "sshd-session: "} {
		rest, ok := strings.CutPrefix(text, prefix+account+"@")
		if !ok {
			continue
		}
		list, _, _ := strings.Cut(rest, " ")
		for _, terminal := range strings.Split(list, ",") {
			if terminal == session {
				return true
			}
		}
	}
	return false
}

// encodeTTY turns a device number (stat's st_rdev) into the number /proc/PID/stat shows for the
// controlling terminal.
func encodeTTY(rdev uint64) uint64 {
	major := (rdev>>8)&0xfff | (rdev>>32)&^uint64(0xfff)
	minor := rdev&0xff | (rdev>>12)&^uint64(0xff)
	return major<<8 | minor&0xff | (minor&^uint64(0xff))<<12
}

// ttyOfStat reads the controlling terminal from the contents of /proc/PID/stat. The command name
// is in parentheses and may contain anything, so the fields are counted from the last ")".
func ttyOfStat(stat string) (uint64, bool) {
	end := strings.LastIndex(stat, ")")
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 5 {
		return 0, false
	}
	tty, err := strconv.ParseUint(fields[4], 10, 64)
	return tty, err == nil
}

// --- addresses ------------------------------------------------------------------------------

const (
	nftTable = "muninnward"
	nftSet4  = "blocked4"
	nftSet6  = "blocked6"
)

// nftSetup creates the agent's own table once: sets that hold the blocked networks (with the
// kernel's own timeouts) and three chains that drop what comes from or goes to them. Only the
// agent's table is ever touched.
const nftSetup = `add table inet muninnward
add set inet muninnward blocked4 { type ipv4_addr; flags interval,timeout; }
add set inet muninnward blocked6 { type ipv6_addr; flags interval,timeout; }
add chain inet muninnward input { type filter hook input priority -10; policy accept; }
add chain inet muninnward output { type filter hook output priority -10; policy accept; }
add chain inet muninnward forward { type filter hook forward priority -10; policy accept; }
add rule inet muninnward input ip saddr @blocked4 drop
add rule inet muninnward input ip6 saddr @blocked6 drop
add rule inet muninnward output ip daddr @blocked4 drop
add rule inet muninnward output ip6 daddr @blocked6 drop
add rule inet muninnward forward ip saddr @blocked4 drop
add rule inet muninnward forward ip daddr @blocked4 drop
add rule inet muninnward forward ip6 saddr @blocked6 drop
add rule inet muninnward forward ip6 daddr @blocked6 drop
`

func nftSetFor(target netip.Prefix) string {
	if target.Addr().Is4() {
		return nftSet4
	}
	return nftSet6
}

// nftNetwork writes a network the way nft reads it: a single address without the prefix length.
func nftNetwork(target netip.Prefix) string {
	if target.IsSingleIP() {
		return target.Addr().String()
	}
	return target.String()
}

// nftAddElement adds (or, after a delete, replaces) a network. remaining is how long it stays;
// zero means until it is lifted.
func nftAddElement(target netip.Prefix, remaining time.Duration) string {
	element := nftNetwork(target)
	if remaining > 0 {
		element += fmt.Sprintf(" timeout %ds", int64(remaining.Round(time.Second)/time.Second))
	}
	return fmt.Sprintf("add element inet %s %s { %s }\n", nftTable, nftSetFor(target), element)
}

func nftDeleteElement(target netip.Prefix) string {
	return fmt.Sprintf("delete element inet %s %s { %s }\n", nftTable, nftSetFor(target), nftNetwork(target))
}

// iptablesRules are the rules the fallback adds for a network, as arguments after the iptables
// command: one for what comes from it and one for what goes to it.
func iptablesRules(target netip.Prefix) [][]string {
	network := nftNetwork(target)
	comment := []string{"-m", "comment", "--comment", "muninnward", "-j", "DROP"}
	return [][]string{
		append([]string{"INPUT", "-s", network}, comment...),
		append([]string{"OUTPUT", "-d", network}, comment...),
	}
}

// --- what the machine depends on --------------------------------------------------------------

// defaultGateways4 reads the default routes' gateways from /proc/net/route.
func defaultGateways4(route string) []netip.Addr {
	var found []netip.Addr
	for i, line := range strings.Split(route, "\n") {
		fields := strings.Fields(line)
		if i == 0 || len(fields) < 4 || fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x2 == 0 { // RTF_GATEWAY
			continue
		}
		raw, err := hex.DecodeString(fields[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		// The kernel writes the address in the machine's byte order (little endian).
		addr := netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]})
		if !addr.IsUnspecified() {
			found = append(found, addr)
		}
	}
	return found
}

// defaultGateways6 reads the default routes' gateways from /proc/net/ipv6_route.
func defaultGateways6(route string) []netip.Addr {
	var found []netip.Addr
	for _, line := range strings.Split(route, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != strings.Repeat("0", 32) || fields[1] != "00" {
			continue
		}
		raw, err := hex.DecodeString(fields[4])
		if err != nil || len(raw) != 16 {
			continue
		}
		addr := netip.AddrFrom16([16]byte(raw))
		if !addr.IsUnspecified() {
			found = append(found, addr)
		}
	}
	return found
}

// nameservers reads the resolvers from resolv.conf.
func nameservers(content string) []netip.Addr {
	var found []netip.Addr
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if addr, err := netip.ParseAddr(strings.SplitN(fields[1], "%", 2)[0]); err == nil {
			found = append(found, addr.Unmap())
		}
	}
	return found
}
