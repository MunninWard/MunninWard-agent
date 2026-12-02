package mac

import (
	"encoding/xml"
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
	esc := func(value string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(value))
		return b.String()
	}
	logFile := esc(LogDir + "/agent.log")
	lines := []string{
		`<?xml version="1.0" encoding="UTF-8"?>`,
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`,
		`<plist version="1.0">`,
		`<dict>`,
		`  <key>Label</key><string>` + Label + `</string>`,
		`  <key>ProgramArguments</key>`,
		`  <array><string>` + esc(binary) + `</string><string>run</string></array>`,
		`  <key>EnvironmentVariables</key>`,
		`  <dict><key>MUNINNWARD_STATE_DIR</key><string>` + esc(stateDir) + `</string></dict>`,
		`  <key>RunAtLoad</key><true/>`,
		`  <key>KeepAlive</key><true/>`,
		`  <key>ThrottleInterval</key><integer>10</integer>`,
		`  <key>Umask</key><integer>63</integer>`,
		`  <key>StandardOutPath</key><string>` + logFile + `</string>`,
		`  <key>StandardErrorPath</key><string>` + logFile + `</string>`,
		`</dict>`,
		`</plist>`,
		``,
	}
	return strings.Join(lines, "\n")
}
