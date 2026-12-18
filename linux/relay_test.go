//go:build linux

package linux

import (
	"github.com/MunninWard/MunninWard-agent/internal/guard"
	"strings"
	"testing"
)

func TestTheRelayUnitGivesTheRelayNothingButTheNetwork(t *testing.T) {
	unit := SystemdRelayUnit("/usr/local/lib/muninnward-agent/muninnward-agent")
	for _, want := range []string{
		"User=muninnward", "Group=muninnward",
		"ExecStart=/usr/local/lib/muninnward-agent/muninnward-agent run --role relay --socket /run/muninnward/core.sock",
		"NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "AmbientCapabilities=\n",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectProc=invisible",
		"RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes", "MemoryDenyWriteExecute=yes",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "SystemCallFilter=@system-service",
		"BindsTo=muninnward-agent.service", "PartOf=muninnward-agent.service", "StateDirectory=muninnward-relay", "UMask=0077",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("the relay's unit lacks %q:\n%s", want, unit)
		}
	}
	// The relay never gets a way to write anywhere but its own directory, nor the agent's state.
	for _, forbidden := range []string{"ReadWritePaths", "/var/lib/muninnward-agent", "MUNINNWARD_STATE_DIR", "User=root", "AF_NETLINK"} {
		if strings.Contains(unit, forbidden) {
			t.Errorf("the relay's unit has %q", forbidden)
		}
	}
}

func TestTheCoreOfASplitAgentHasNoNetwork(t *testing.T) {
	unit := SystemdSplitUnit("/usr/local/lib/muninnward-agent/muninnward-agent", "/var/lib/muninnward-agent")
	for _, want := range []string{
		"run --role core --relay-user muninnward", "IPAddressDeny=any", "RuntimeDirectory=muninnward", "RuntimeDirectoryMode=0750",
		"RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6", "Before=muninnward-relay.service",
		"ProtectSystem=strict", "NoNewPrivileges=yes",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("the core's unit lacks %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "network-online") {
		t.Error("the core has no network to wait for")
	}
	// The whole agent is as it was.
	whole := SystemdUnit("/usr/local/bin/muninnward-agent", "/var/lib/muninnward-agent")
	if strings.Contains(whole, "IPAddressDeny") || strings.Contains(whole, "--role") || !strings.Contains(whole, "network-online.target") {
		t.Errorf("the whole agent's unit changed:\n%s", whole)
	}
}

func TestOnlyARealServiceAccountCanRunTheRelay(t *testing.T) {
	good := relayAccount{UID: 998, GID: 998, Shell: "/usr/sbin/nologin", Groups: 1}
	if err := checkRelayAccount(good); err != nil {
		t.Fatalf("a service account was refused: %v", err)
	}
	for name, bad := range map[string]relayAccount{
		"root":               {UID: 0, GID: 0, Shell: "/usr/sbin/nologin", Groups: 1},
		"root's group":       {UID: 998, GID: 0, Shell: "/usr/sbin/nologin", Groups: 1},
		"a person":           {UID: 1001, GID: 1001, Shell: "/usr/sbin/nologin", Groups: 1},
		"one who can log in": {UID: 998, GID: 998, Shell: "/bin/bash", Groups: 1},
		"one in groups":      {UID: 998, GID: 998, Shell: "/usr/sbin/nologin", Groups: 3},
	} {
		if err := checkRelayAccount(bad); err == nil {
			t.Errorf("%s was accepted as the relay's account", name)
		}
	}
}

func TestThePasswdLineOfTheRelayIsFound(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nmuninnward:x:998:998:MuninnWard relay (no privileges):/nonexistent:/usr/sbin/nologin\n"
	shell, comment, ok := readPasswd(passwd, "muninnward")
	if !ok || shell != "/usr/sbin/nologin" || comment != relayComment {
		t.Fatalf("%q %q %v", shell, comment, ok)
	}
	if _, _, ok := readPasswd(passwd, "nobody"); ok {
		t.Fatal("found a line that is not there")
	}
}

func TestLockingTheRelayLooksLikeLockingTheCore(t *testing.T) {
	locked := withRefuseStop(SystemdRelayUnit("/usr/local/bin/muninnward-agent"))
	if !strings.Contains(locked, RefuseStopLine+"\n") || withoutRefuseStop(locked) != SystemdRelayUnit("/usr/local/bin/muninnward-agent") {
		t.Fatal("the relay's unit cannot be locked and unlocked")
	}
}

func TestTheGuardsKeeperKeepsTheRelayToo(t *testing.T) {
	var keeper guard.Keeper = New().Keeper()
	if _, ok := keeper.(guard.RelayKeeper); !ok {
		t.Fatal("the guard cannot keep the relay running: the keeper has no relay methods")
	}
}
