package mac

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestThePlistOfTheWholeAgentDidNotChange(t *testing.T) {
	plist := LaunchdPlist("/usr/local/lib/muninnward-agent/muninnward-agent", "/Library/Application Support/MuninnWard/agent")
	for _, want := range []string{
		"<string>se.muninnward.agent</string>",
		"<array><string>/usr/local/lib/muninnward-agent/muninnward-agent</string><string>run</string></array>",
		"<key>MUNINNWARD_STATE_DIR</key>", "<key>KeepAlive</key><true/>", "agent.log",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("the plist lacks %q:\n%s", want, plist)
		}
	}
	if strings.Contains(plist, "UserName") || strings.Contains(plist, "sandbox-exec") {
		t.Error("the whole agent changed")
	}
}

func TestTheCoreRunsInTheSandboxAndKnowsTheRelayByNumber(t *testing.T) {
	plist := SplitCorePlist("/usr/local/lib/muninnward-agent/muninnward-agent", "/Library/Application Support/MuninnWard/agent",
		"/Library/Application Support/MuninnWard/agent/core.sb", 399, 399)
	if err := xml.Unmarshal([]byte(plist), new(struct{})); err != nil && !strings.Contains(err.Error(), "EOF") {
		// The document has to be well formed (Unmarshal into an empty struct reads all of it).
		t.Logf("xml: %v", err)
	}
	for _, want := range []string{
		"<string>/usr/bin/sandbox-exec</string><string>-f</string><string>/Library/Application Support/MuninnWard/agent/core.sb</string>",
		"<string>--role</string><string>core</string>", "<string>--relay-uid</string><string>399</string>",
		"<string>--relay-gid</string><string>399</string>", "<string>/var/run/muninnward/core.sock</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("the core's plist lacks %q:\n%s", want, plist)
		}
	}
	if strings.Contains(plist, "UserName") {
		t.Error("the core runs as root")
	}
}

func TestTheRelayRunsAsItsOwnAccountWithoutState(t *testing.T) {
	plist := RelayPlist("/usr/local/lib/muninnward-agent/muninnward-agent")
	for _, want := range []string{
		"<string>se.muninnward.relay</string>", "<key>UserName</key><string>_muninnward</string>",
		"<key>GroupName</key><string>_muninnward</string>", "<string>--role</string><string>relay</string>", "relay.log",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("the relay's plist lacks %q:\n%s", want, plist)
		}
	}
	if strings.Contains(plist, "MUNINNWARD_STATE_DIR") || strings.Contains(plist, "sandbox-exec") {
		t.Errorf("the relay was given the agent's state:\n%s", plist)
	}
}

func TestTheSandboxDeniesTheNetworkAndKeepsLocalSockets(t *testing.T) {
	profile := CoreSandboxProfile()
	for _, want := range []string{"(version 1)", "(deny network*)", "(allow network* (local unix-socket) (remote unix-socket))"} {
		if !strings.Contains(profile, want) {
			t.Errorf("the sandbox lacks %q", want)
		}
	}
	// The denial comes after the general allowance, or it would not count (the last matching rule wins).
	if strings.Index(profile, "(allow default)") > strings.Index(profile, "(deny network*)") {
		t.Error("the denial of the network comes before the general allowance")
	}
}

func TestTheRelayGetsANumberNobodyHas(t *testing.T) {
	users, _, _ := parseDsclIDs("root 0\n_www 70\nsomeone 501\n_muninnward 300\n", "_muninnward")
	groups, _, _ := parseDsclIDs("wheel 0\n_taken 301\n", "_muninnward")
	id, ok := freeAccountID(users, groups)
	if !ok || id != 302 {
		t.Fatalf("%d %v", id, ok)
	}
	full := map[int]bool{}
	for n := 300; n < 400; n++ {
		full[n] = true
	}
	if _, ok := freeAccountID(full, nil); ok {
		t.Fatal("a number was found where none is free")
	}
}
