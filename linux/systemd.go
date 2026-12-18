package linux

import (
	"fmt"
	"path/filepath"
	"strings"
)

// UnitPath is where the systemd unit is installed.
const UnitPath = "/etc/systemd/system/muninnward-agent.service"

// The split agent (0.5.10, docs/agent-split-plan.md) runs as two systemd services: the core, as before but without a
// network, and the relay, which holds the connection to the platform and runs as an account that can do nothing else.
const (
	RelayServiceName = "muninnward-relay.service"
	// RelayUnitPath is where the relay's unit is installed.
	RelayUnitPath = UnitDir + "/" + RelayServiceName
	// RelayUser is the relay's account: a system account without a login, a password, a home or any group but its own.
	RelayUser = "muninnward"
	// RelayStateName is the state directory systemd makes for the relay (under /var/lib); the relay keeps its downloads there.
	RelayStateName = "muninnward-relay"
	// CoreSocket is where the core listens for the relay.
	CoreSocket = "/run/muninnward/core.sock"
	// relayComment marks the account as the agent's own, so that it is not removed or taken over by mistake.
	relayComment = "MuninnWard relay (no privileges)"
	splitMarker  = "split"
	sshdDropIn   = "/etc/ssh/sshd_config.d/50-muninnward-relay.conf"
)

// SystemdSplitUnit renders the core's unit in the split agent: the same as the whole agent's, except that it has no
// network and no way to make one (it only talks to the relay over a local socket), and the relay's account may reach
// the socket.
func SystemdSplitUnit(binary, stateDir string) string {
	return systemdUnit(binary, stateDir, true)
}

// SystemdRelayUnit renders the relay's unit. The relay has the network and nothing else: no key, no state, no
// capabilities, no view of other processes, no way to write anywhere but its own directory.
func SystemdRelayUnit(binary string) string {
	lines := []string{
		"[Unit]",
		"Description=MuninnWard relay (connection to the platform, no rights on this machine)",
		"Documentation=https://github.com/MunninWard/MunninWard-agent",
		"Wants=network-online.target",
		"After=network-online.target " + agentUnitName,
		// The relay has no business running without its core, and follows it when it is stopped, restarted or replaced.
		"BindsTo=" + agentUnitName,
		"PartOf=" + agentUnitName,
		"StartLimitIntervalSec=0",
		"",
		"[Service]",
		"Type=simple",
		"User=" + RelayUser,
		"Group=" + RelayUser,
		fmt.Sprintf("ExecStart=%s run --role relay --socket %s", quoteSystemd(binary), CoreSocket),
		"Restart=always",
		"RestartSec=5",
		"StateDirectory=" + RelayStateName,
		"StateDirectoryMode=0700",
		"UMask=0077",
		"NoNewPrivileges=yes",
		"CapabilityBoundingSet=",
		"AmbientCapabilities=",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"PrivateDevices=yes",
		"PrivateUsers=no",
		"ProtectKernelTunables=yes",
		"ProtectKernelModules=yes",
		"ProtectKernelLogs=yes",
		"ProtectControlGroups=yes",
		"ProtectClock=yes",
		"ProtectHostname=yes",
		"ProtectProc=invisible",
		"ProcSubset=pid",
		"RestrictNamespaces=yes",
		"RestrictRealtime=yes",
		"RestrictSUIDSGID=yes",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"LockPersonality=yes",
		"MemoryDenyWriteExecute=yes",
		"SystemCallArchitectures=native",
		"SystemCallFilter=@system-service",
		"SystemCallErrorNumber=EPERM",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	}
	return strings.Join(lines, "\n")
}

// agentUnitName is the core's (or the whole agent's) unit.
const agentUnitName = "muninnward-agent.service"

// UnitDir is where the agent's and the guard's unit files are.
const UnitDir = "/etc/systemd/system"

// SystemdUnit renders the service definition: starts at boot after the network is up, runs
// without a logged-in user, restarts after crashes, and may write only to its state directory.
// It runs as root because system logs and some metrics need it.
func SystemdUnit(binary, stateDir string) string {
	return systemdUnit(binary, stateDir, false)
}

func systemdUnit(binary, stateDir string, split bool) string {
	// The split agent's core has no network: it does not wait for one, and it runs as the relay's other half.
	unit := []string{"Wants=network-online.target", "After=network-online.target"}
	run := "run"
	if split {
		unit = []string{"Before=" + RelayServiceName}
		run = "run --role core --relay-user " + RelayUser
	}
	lines := []string{
		"[Unit]",
		"Description=MuninnWard monitoring agent",
		"Documentation=https://github.com/MunninWard/MunninWard-agent",
	}
	lines = append(lines, unit...)
	lines = append(lines,
		"StartLimitIntervalSec=0",
		"",
		"[Service]",
		"Type=simple",
		fmt.Sprintf("ExecStart=%s %s", quoteSystemd(binary), run),
		fmt.Sprintf("Environment=MUNINNWARD_STATE_DIR=%s", quoteSystemd(stateDir)),
		"Restart=always",
		"RestartSec=5",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ProtectHome=read-only",
		"PrivateTmp=yes",
		// The binary's own directory too: updates replace the binary (the installer puts it in a
		// directory of its own, /usr/local/lib/muninnward-agent).
		// The unit directory too: the agent puts its lock and the guard's unit files back when somebody
		// lifted or removed them (see lock.go). Without it ProtectSystem=strict makes /etc read-only to the agent.
		fmt.Sprintf("ReadWritePaths=%s %s %s", quoteSystemd(stateDir), quoteSystemd(filepath.Dir(binary)), UnitDir),
		"StateDirectoryMode=0700",
		"UMask=0077",
	)
	if split {
		lines = append(lines,
			// The socket the relay connects to. The directory is made for the core and closed to everybody else.
			"RuntimeDirectory=muninnward",
			"RuntimeDirectoryMode=0750",
			// No traffic on the network at all, whatever the code does: the connection to the platform is the relay's.
			// (Firewall changes are not traffic, so isolation and blocking still work.)
			"IPAddressDeny=any",
			"RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6",
		)
	}
	lines = append(lines,
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	)
	return strings.Join(lines, "\n")
}

// quoteSystemd quotes a path for a unit file when it contains spaces.
func quoteSystemd(value string) string {
	if !strings.ContainsAny(value, " \t\"") {
		return value
	}
	return `"` + strings.ReplaceAll(value, `"`, `\"`) + `"`
}
