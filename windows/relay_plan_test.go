package windows

import (
	"strings"
	"testing"
)

func TestTheRelayAndTheCoreHaveTheirOwnArguments(t *testing.T) {
	core := strings.Join(coreCommandArgs(), " ")
	if !strings.Contains(core, "--role core") || !strings.Contains(core, `--relay-user NT SERVICE\muninnward-relay`) {
		t.Fatalf("the core's arguments: %s", core)
	}
	relay := strings.Join(relayCommandArgs(), " ")
	if !strings.Contains(relay, "--role relay") || strings.Contains(relay, "--relay-user") {
		t.Fatalf("the relay's arguments: %s", relay)
	}
}

func TestOnlyTheSystemAndTheRelayAreOnThePipe(t *testing.T) {
	sddl := corePipeSDDL("S-1-5-80-111")
	if sddl != "D:P(A;;GA;;;SY)(A;;GRGW;;;S-1-5-80-111)" {
		t.Fatal(sddl)
	}
	// The access list is protected (it takes nothing from a parent) and has no ACE for Everyone, Users or Administrators.
	for _, other := range []string{";WD)", ";BU)", ";BA)", ";AU)", ";IU)", ";NU)"} {
		if strings.Contains(sddl, other) {
			t.Fatalf("the pipe is open to %s", other)
		}
	}
}

func TestTheRelayCanOnlyWriteInItsOwnDirectory(t *testing.T) {
	sddl := relayDirSDDL("S-1-5-80-111")
	if !strings.HasPrefix(sddl, "D:P(") || !strings.Contains(sddl, "S-1-5-80-111") || strings.Contains(sddl, ";;;WD)") || strings.Contains(sddl, ";;;BU)") {
		t.Fatal(sddl)
	}
}

func TestTheRelayKeepsOnePrivilege(t *testing.T) {
	units := requiredPrivileges()
	if len(units) < 3 || units[len(units)-1] != 0 || units[len(units)-2] != 0 {
		t.Fatal("a multi-string ends with two zeros")
	}
}

func TestTheFirewallRuleBlocksOutboundForTheCoreService(t *testing.T) {
	args := strings.Join(firewallArgs("muninnward-agent"), " ")
	for _, want := range []string{"dir=out", "action=block", "service=muninnward-agent", "profile=any", "enable=yes"} {
		if !strings.Contains(args, want) {
			t.Fatalf("%s lacks %s", args, want)
		}
	}
}

func TestOnlyTheRelaysOwnAccountCountsAsTheRelay(t *testing.T) {
	if !ownRelayAccount(`nt service\MuninnWard-Relay`) || ownRelayAccount(`NT SERVICE\other`) || ownRelayAccount("") {
		t.Fatal("wrong")
	}
}
