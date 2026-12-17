package mac

import (
	"encoding/xml"
	"strings"
)

// GuardLabel is the launchd job that runs `muninnward-agent guard` (see package guard).
const GuardLabel = "se.muninnward.agent.guard"

// GuardPlistPath is where the guard's job is installed.
const GuardPlistPath = "/Library/LaunchDaemons/" + GuardLabel + ".plist"

// GuardPlist renders the guard: launchd runs one pass at load and then every 15 seconds. The job
// does not stay up (no KeepAlive); each pass ends.
func GuardPlist(binary, stateDir, logDir string) string {
	esc := func(value string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(value))
		return b.String()
	}
	logFile := esc(logDir + "/guard.log")
	lines := []string{
		`<?xml version="1.0" encoding="UTF-8"?>`,
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`,
		`<plist version="1.0">`,
		`<dict>`,
		`  <key>Label</key><string>` + GuardLabel + `</string>`,
		`  <key>ProgramArguments</key>`,
		`  <array><string>` + esc(binary) + `</string><string>guard</string></array>`,
		`  <key>EnvironmentVariables</key>`,
		`  <dict><key>MUNINNWARD_STATE_DIR</key><string>` + esc(stateDir) + `</string></dict>`,
		`  <key>RunAtLoad</key><true/>`,
		`  <key>StartInterval</key><integer>15</integer>`,
		`  <key>Umask</key><integer>63</integer>`,
		`  <key>StandardOutPath</key><string>` + logFile + `</string>`,
		`  <key>StandardErrorPath</key><string>` + logFile + `</string>`,
		`</dict>`,
		`</plist>`,
		``,
	}
	return strings.Join(lines, "\n")
}

// parseJobRunning reads `launchctl print system/<label>`: the job is up, or launchd is about to
// start it again (a job with KeepAlive that was killed waits out its throttle).
func parseJobRunning(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.TrimSpace(key) != "state" {
			continue
		}
		switch strings.TrimSpace(value) {
		case "running", "spawn scheduled", "xpcproxy", "spawning":
			return true
		}
		return false
	}
	return false
}

// parseJobDisabled reads `launchctl print-disabled system`: lines like `"label" => disabled`.
func parseJobDisabled(output, label string) bool {
	for _, line := range strings.Split(output, "\n") {
		name, state, ok := strings.Cut(strings.TrimSpace(line), "=>")
		if !ok || strings.Trim(strings.TrimSpace(name), `"`) != label {
			continue
		}
		state = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(state), ","))
		return state == "disabled" || state == "true"
	}
	return false
}
