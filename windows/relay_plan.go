package windows

import "strings"

// The split agent (0.5.10, docs/agent-split-plan.md) on Windows: the core is the service the agent has always been
// (LocalSystem) with an outbound firewall block; the relay is a second service that runs as its own virtual account
// and has the network and nothing else.
const (
	// RelayServiceName is the relay's service.
	RelayServiceName = "muninnward-relay"
	// RelayAccount is the relay's virtual service account: it has no password, cannot sign in, and is a member of no group.
	RelayAccount = `NT SERVICE\` + RelayServiceName
	// CorePipe is the core's pipe.
	CorePipe = `\\.\pipe\muninnward-core`
	// FirewallRuleName is the rule that keeps the core off the network.
	FirewallRuleName = "MuninnWard core: no network"
	splitMarker      = "split"
	relayDisplayName = "MuninnWard relay"
	relayDescription = "Holds the connection from the MuninnWard monitoring agent to MuninnWard. It has no other rights on this machine."
)

// relayCommandArgs are the arguments of the relay's service.
func relayCommandArgs() []string {
	return []string{"run", "--role", "relay", "--socket", CorePipe}
}

// coreCommandArgs are the arguments of the core's service in the split agent.
func coreCommandArgs() []string {
	return []string{"run", "--role", "core", "--relay-user", RelayAccount, "--socket", CorePipe}
}

// relayDirSDDL is the access list of the relay's directory (its log): the system and the administrators have it all, the
// relay's account may read and write in it, nobody else may even look.
func relayDirSDDL(relaySID string) string {
	return "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;" + relaySID + ")"
}

// corePipeSDDL is the pipe's access list: the system, and the relay's account to read and write.
func corePipeSDDL(relaySID string) string {
	return "D:P(A;;GA;;;SY)(A;;GRGW;;;" + relaySID + ")"
}

// requiredPrivileges is the multi-string of the privileges the relay's service keeps: only the one that every process needs
// to walk through folders (SeChangeNotifyPrivilege). Everything else in its token is taken away by the service manager.
func requiredPrivileges() []uint16 {
	text := "SeChangeNotifyPrivilege"
	units := make([]uint16, 0, len(text)+2)
	for _, r := range text {
		units = append(units, uint16(r))
	}
	return append(units, 0, 0)
}

// firewallArgs are the arguments of netsh for the rule that blocks every outbound connection of the core's service.
func firewallArgs(service string) []string {
	return []string{
		"advfirewall", "firewall", "add", "rule", "name=" + FirewallRuleName,
		"dir=out", "action=block", "service=" + service, "enable=yes", "profile=any",
	}
}

// ownRelayAccount says whether an account name is the relay's (any spelling of the domain).
func ownRelayAccount(name string) bool {
	return strings.EqualFold(strings.TrimSpace(name), RelayAccount)
}
