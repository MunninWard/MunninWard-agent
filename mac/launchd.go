package mac

import (
	"encoding/xml"
	"strconv"
	"strings"
)

const (
	// DefaultStateDir holds the key, identity, configuration and buffer (0700, root).
	DefaultStateDir = "/Library/Application Support/MuninnWard/agent"
	// LogDir receives the agent's own output (not the logs it reports).
	LogDir = "/Library/Logs/MuninnWard"
	// Label is the launchd job label.
	Label = "se.muninnward.agent"
	// PlistPath is where the daemon definition is installed.
	PlistPath = "/Library/LaunchDaemons/" + Label + ".plist"
)

// LaunchdPlist renders the daemon: started at boot without a logged-in user, restarted whenever
// it exits (crash or update), at most every 10 seconds, with a private umask.
func LaunchdPlist(binary, stateDir string) string {
	return renderPlist(Label, "", "agent.log", []string{binary, "run"}, stateDir)
}

// renderPlist renders a daemon of the agent: the whole agent, the core or the relay of the split agent. user is the
// account the daemon runs as ("" for root); no stateDir means the daemon is given no state.
func renderPlist(label, user, logName string, arguments []string, stateDir string) string {
	esc := func(value string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(value))
		return b.String()
	}
	logFile := esc(LogDir + "/" + logName)
	var argumentList strings.Builder
	for _, argument := range arguments {
		argumentList.WriteString("<string>" + esc(argument) + "</string>")
	}
	lines := []string{
		`<?xml version="1.0" encoding="UTF-8"?>`,
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`,
		`<plist version="1.0">`,
		`<dict>`,
		`  <key>Label</key><string>` + label + `</string>`,
		`  <key>ProgramArguments</key>`,
		`  <array>` + argumentList.String() + `</array>`,
	}
	if user != "" {
		lines = append(lines,
			`  <key>UserName</key><string>`+esc(user)+`</string>`,
			`  <key>GroupName</key><string>`+esc(user)+`</string>`,
		)
	}
	if stateDir != "" {
		lines = append(lines,
			`  <key>EnvironmentVariables</key>`,
			`  <dict><key>MUNINNWARD_STATE_DIR</key><string>`+esc(stateDir)+`</string></dict>`,
		)
	}
	lines = append(lines,
		`  <key>RunAtLoad</key><true/>`,
		`  <key>KeepAlive</key><true/>`,
		`  <key>ThrottleInterval</key><integer>10</integer>`,
		`  <key>Umask</key><integer>63</integer>`,
		`  <key>StandardOutPath</key><string>`+logFile+`</string>`,
		`  <key>StandardErrorPath</key><string>`+logFile+`</string>`,
		`</dict>`,
		`</plist>`,
		``,
	)
	return strings.Join(lines, "\n")
}

// The split agent (0.5.10, docs/agent-split-plan.md) on macOS: the core is the daemon the agent has always been (root)
// run inside a sandbox that denies every network operation but keeps local sockets; the relay is a second daemon that runs
// as its own hidden account and has the network and nothing else.
const (
	// RelayLabel is the relay's launchd job.
	RelayLabel = "se.muninnward.relay"
	// RelayPlistPath is where the relay's daemon definition is installed.
	RelayPlistPath = "/Library/LaunchDaemons/" + RelayLabel + ".plist"
	// RelayUser is the relay's account: a hidden service account without a shell, a password or a home.
	RelayUser = "_muninnward"
	// RelayComment marks the account as the agent's own.
	RelayComment = "MuninnWard relay (no privileges)"
	// CoreSocket is where the core listens for the relay.
	CoreSocket = "/var/run/muninnward/core.sock"
	// SandboxExec runs the core in its sandbox.
	SandboxExec = "/usr/bin/sandbox-exec"
	// LogTapLabel is the log helper's launchd job: it runs /usr/bin/log for the core, which is sandboxed and so cannot.
	LogTapLabel = "se.muninnward.logtap"
	// LogTapPlistPath is where the log helper's daemon definition is installed.
	LogTapPlistPath = "/Library/LaunchDaemons/" + LogTapLabel + ".plist"
	// LogTapSocket is where the log helper listens (root only).
	LogTapSocket = "/var/run/muninnward-logtap/tap.sock"
	// CoreProfileName is the sandbox profile's file in the state directory.
	CoreProfileName = "core.sb"
	splitMarker     = "split"
)

// CoreSandboxProfile is the sandbox the core runs in: everything it did before, except network operations. Sockets on this
// machine (the one to the relay) are still allowed. The file is locked with the rest of the agent's files.
func CoreSandboxProfile() string {
	return strings.Join([]string{
		"(version 1)",
		"(allow default)",
		"; The core has no network: the connection to MuninnWard is the relay's.",
		"(deny network*)",
		"(allow network* (local unix-socket) (remote unix-socket))",
		"",
	}, "\n")
}

// SplitCorePlist renders the core's daemon: the same as the whole agent's, started through the sandbox, and told who the
// relay is by number (a daemon that has no network cannot ask the directory service, and a name could be changed).
func SplitCorePlist(binary, stateDir, profile string, uid, gid int) string {
	return renderPlist(Label, "", "agent.log", []string{
		SandboxExec, "-f", profile, binary, "run", "--role", "core",
		"--relay-uid", strconv.Itoa(uid), "--relay-gid", strconv.Itoa(gid), "--socket", CoreSocket,
	}, stateDir)
}

// RelayPlist renders the relay's daemon: its own account, no state, the socket and nothing else.
func RelayPlist(binary string) string {
	return renderPlist(RelayLabel, RelayUser, "relay.log", []string{binary, "run", "--role", "relay", "--socket", CoreSocket}, "")
}

// LogTapPlist renders the log helper's daemon: root, outside the core's sandbox, with nothing but its socket.
func LogTapPlist(binary string) string {
	return renderPlist(LogTapLabel, "", "logtap.log", []string{binary, "run", "--role", "logtap"}, "")
}

// freeAccountID picks the first number from 300 to 399 that no user and no group has, so that the relay's account and
// its group can have the same one. (Below 500 is where macOS keeps its service accounts.)
func freeAccountID(usedUsers, usedGroups map[int]bool) (int, bool) {
	for id := 300; id < 400; id++ {
		if !usedUsers[id] && !usedGroups[id] {
			return id, true
		}
	}
	return 0, false
}

// parseDsclIDs reads the output of `dscl . -list /Users UniqueID` (or `/Groups PrimaryGroupID`): a name and a number per
// line. It returns the numbers in use and, for a name, its number.
func parseDsclIDs(output, name string) (used map[int]bool, id int, found bool) {
	used = map[int]bool{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		number, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		used[number] = true
		if fields[0] == name {
			id, found = number, true
		}
	}
	return used, id, found
}
