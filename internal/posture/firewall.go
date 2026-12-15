package posture

import (
	"context"
	"strings"
)

// The firewall the agent builds for its own orders (blocked addresses, isolation) is not the
// machine's firewall: it must never make a machine without one look protected.
func ownTable(name string) bool { return strings.HasPrefix(name, "muninnward") }

// firewallCheck tells whether the machine has a host firewall that does something: an input chain
// that drops by default or holds rules (nftables or iptables), or ufw switched on. A machine behind
// a network firewall can still fail it: the check is about the machine itself.
func (e Env) firewallCheck(ctx context.Context, snapshot *Snapshot) {
	asked, answered := 0, 0
	if nft, ok := e.find("nft"); ok && e.Run != nil {
		asked++
		if out, err := e.Run(ctx, nft, "list", "ruleset"); err == nil {
			answered++
			if nftInputActive(out) {
				snapshot.Add(FirewallEnabled, Pass, "nftables")
				return
			}
		}
	}
	for _, name := range []string{"iptables", "ip6tables"} {
		if tool, ok := e.find(name); ok && e.Run != nil {
			asked++
			if out, err := e.Run(ctx, tool, "-S"); err == nil {
				answered++
				if iptablesInputActive(out) {
					snapshot.Add(FirewallEnabled, Pass, "iptables")
					return
				}
			}
		}
	}
	if text, err := e.readFile("/etc/ufw/ufw.conf"); err == nil && ufwEnabled(text) {
		snapshot.Add(FirewallEnabled, Pass, "ufw")
		return
	}
	switch {
	case asked == 0:
		snapshot.Add(FirewallEnabled, Unknown, "no_tool")
		snapshot.Note("firewall_no_tool")
	case answered == 0:
		snapshot.Add(FirewallEnabled, Unknown, "unreadable")
		snapshot.Note("firewall_unreadable")
	default:
		snapshot.Add(FirewallEnabled, Fail, "none")
	}
}

func ufwEnabled(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "ENABLED") {
			return strings.EqualFold(strings.Trim(strings.TrimSpace(value), "\""), "yes")
		}
	}
	return false
}

// nftInputActive reads the output of `nft list ruleset` and tells whether a filter chain that hooks
// into input (not one of the agent's own tables) drops by default or holds a rule.
func nftInputActive(output string) bool {
	table := ""
	depth, rules := 0, 0
	inChain, isInput, dropsByDefault := false, false, false
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "}":
			depth--
			if inChain && depth == 1 {
				if isInput && !ownTable(table) && (dropsByDefault || rules > 0) {
					return true
				}
				inChain = false
			}
			if depth <= 0 {
				depth, table = 0, ""
			}
		case strings.HasSuffix(line, "{"):
			switch {
			case depth == 0 && strings.HasPrefix(line, "table "):
				if fields := strings.Fields(line); len(fields) >= 3 {
					table = fields[2]
				}
			case depth == 1 && strings.HasPrefix(line, "chain "):
				inChain, isInput, dropsByDefault, rules = true, false, false, 0
			case inChain && depth >= 2:
				rules++
			}
			depth++
		case inChain && depth == 2 && strings.HasPrefix(line, "type "):
			fields := strings.Fields(strings.ReplaceAll(line, ";", " ; "))
			for i, field := range fields {
				switch field {
				case "hook":
					isInput = len(fields) > i+1 && fields[i+1] == "input" && fields[1] == "filter"
				case "policy":
					dropsByDefault = len(fields) > i+1 && fields[i+1] == "drop"
				}
			}
		case inChain && depth == 2 && line != "":
			rules++
		}
	}
	return false
}

// iptablesInputActive reads the output of `iptables -S` and tells whether the INPUT chain drops by
// default or holds a rule that is not the agent's own.
func iptablesInputActive(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "-P INPUT "):
			if strings.HasSuffix(line, " DROP") || strings.HasSuffix(line, " REJECT") {
				return true
			}
		case strings.HasPrefix(line, "-A INPUT "):
			if !strings.Contains(line, "muninnward") {
				return true
			}
		}
	}
	return false
}
