package mac

import (
	"strings"
	"testing"
)

func TestAJobIsRunningWhenLaunchdSaysSoOrIsAboutToStartIt(t *testing.T) {
	for state, want := range map[string]bool{
		"running": true, "spawn scheduled": true, "xpcproxy": true, "waiting": false, "not running": false, "": false,
	} {
		output := "system/se.muninnward.agent = {\n\tactive count = 1\n\tpath = /Library/LaunchDaemons/x.plist\n\tstate = " + state + "\n\n\tprogram = /x\n}\n"
		if state == "" {
			output = "system/se.muninnward.agent = {\n\tpath = /x\n}\n"
		}
		if got := parseJobRunning(output); got != want {
			t.Errorf("state %q: got %v, want %v", state, got, want)
		}
	}
}

func TestADisabledJobIsRecognised(t *testing.T) {
	output := "disabled services = {\n\t\"com.apple.foo\" => enabled\n\t\"se.muninnward.agent\" => disabled\n\t\"se.muninnward.agent.guard\" => enabled\n}\n"
	if !parseJobDisabled(output, "se.muninnward.agent") {
		t.Error("a disabled job was not recognised")
	}
	if parseJobDisabled(output, "se.muninnward.agent.guard") {
		t.Error("an enabled job was read as disabled")
	}
	if parseJobDisabled(output, "se.muninnward.other") {
		t.Error("an unknown job was read as disabled")
	}
	if !parseJobDisabled("\t\"se.muninnward.agent\" => true\n", "se.muninnward.agent") {
		t.Error("the true form was not recognised")
	}
}

func TestTheGuardJobRunsEveryFifteenSecondsAndDoesNotStayUp(t *testing.T) {
	plist := GuardPlist("/usr/local/lib/muninnward-agent/muninnward-agent", "/Library/Application Support/MuninnWard/agent", "/Library/Logs/MuninnWard")
	for _, want := range []string{
		"<string>se.muninnward.agent.guard</string>",
		"<array><string>/usr/local/lib/muninnward-agent/muninnward-agent</string><string>guard</string></array>",
		"<key>StartInterval</key><integer>15</integer>",
		"<key>RunAtLoad</key><true/>",
		"/Library/Logs/MuninnWard/guard.log",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("the guard job lacks %q", want)
		}
	}
	if strings.Contains(plist, "KeepAlive") {
		t.Error("the guard is kept alive: each pass must end")
	}
}
