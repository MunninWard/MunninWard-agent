//go:build linux

package linux

import (
	"strings"
	"testing"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
)

func TestServiceStateIsReadFromSystemctl(t *testing.T) {
	for name, tc := range map[string]struct {
		output string
		want   guard.ServiceState
	}{
		"running":               {"LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n", guard.ServiceState{Present: true, Running: true, Enabled: true}},
		"between two restarts":  {"LoadState=loaded\nActiveState=activating\nUnitFileState=enabled\n", guard.ServiceState{Present: true, Running: true, Enabled: true}},
		"stopped":               {"LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\n", guard.ServiceState{Present: true, Enabled: true}},
		"failed":                {"LoadState=loaded\nActiveState=failed\nUnitFileState=enabled\n", guard.ServiceState{Present: true, Enabled: true}},
		"disabled and stopped":  {"LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n", guard.ServiceState{Present: true}},
		"disabled but running":  {"LoadState=loaded\nActiveState=active\nUnitFileState=disabled\n", guard.ServiceState{Present: true, Running: true}},
		"masked":                {"LoadState=masked\nActiveState=inactive\nUnitFileState=masked\n", guard.ServiceState{Present: true}},
		"the unit file is gone": {"LoadState=not-found\nActiveState=inactive\nUnitFileState=\n", guard.ServiceState{}},
		"nothing came back":     {"", guard.ServiceState{}},
		"enabled for this boot": {"LoadState=loaded\nActiveState=active\nUnitFileState=enabled-runtime\n", guard.ServiceState{Present: true, Running: true, Enabled: true}},
		"windows line endings":  {"LoadState=loaded\r\nActiveState=active\r\nUnitFileState=enabled\r\n", guard.ServiceState{Present: true, Running: true, Enabled: true}},
	} {
		if got := parseServiceState(tc.output); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestTheGuardUnitsRunOnePassAndAreTriggeredOften(t *testing.T) {
	service := GuardServiceUnit("/usr/local/lib/muninnward-agent/muninnward-agent", "/var/lib/muninnward-agent")
	for _, want := range []string{
		"Type=oneshot",
		"ExecStart=/usr/local/lib/muninnward-agent/muninnward-agent guard",
		"MUNINNWARD_STATE_DIR=/var/lib/muninnward-agent",
		"NoNewPrivileges=yes",
	} {
		if !strings.Contains(service, want) {
			t.Errorf("the guard service lacks %q:\n%s", want, service)
		}
	}
	timer := GuardTimerUnit()
	for _, want := range []string{"OnBootSec=30s", "OnUnitActiveSec=15s", "Unit=" + GuardServiceName, "WantedBy=timers.target"} {
		if !strings.Contains(timer, want) {
			t.Errorf("the guard timer lacks %q:\n%s", want, timer)
		}
	}
}

func TestAPathWithSpacesIsQuotedInTheGuardUnit(t *testing.T) {
	if got := GuardServiceUnit("/opt/my agent/bin", "/var/lib/x"); !strings.Contains(got, `ExecStart="/opt/my agent/bin" guard`) {
		t.Errorf("the path is not quoted:\n%s", got)
	}
}
