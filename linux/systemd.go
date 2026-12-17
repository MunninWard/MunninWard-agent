package linux

import (
	"fmt"
	"path/filepath"
	"strings"
)

// UnitPath is where the systemd unit is installed.
const UnitPath = "/etc/systemd/system/muninnward-agent.service"

// UnitDir is where the agent's and the guard's unit files are.
const UnitDir = "/etc/systemd/system"

// SystemdUnit renders the service definition: starts at boot after the network is up, runs
// without a logged-in user, restarts after crashes, and may write only to its state directory.
// It runs as root because system logs and some metrics need it.
func SystemdUnit(binary, stateDir string) string {
	lines := []string{
		"[Unit]",
		"Description=MuninnWard monitoring agent",
		"Documentation=https://github.com/MunninWard/MunninWard-agent",
		"Wants=network-online.target",
		"After=network-online.target",
		"StartLimitIntervalSec=0",
		"",
		"[Service]",
		"Type=simple",
		fmt.Sprintf("ExecStart=%s run", quoteSystemd(binary)),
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
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	}
	return strings.Join(lines, "\n")
}

// quoteSystemd quotes a path for a unit file when it contains spaces.
func quoteSystemd(value string) string {
	if !strings.ContainsAny(value, " \t\"") {
		return value
	}
	return `"` + strings.ReplaceAll(value, `"`, `\"`) + `"`
}
