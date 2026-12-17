//go:build linux

package linux

import (
	"strings"
	"testing"
)

func TestTheLockLineGoesIntoTheUnitSectionOnceAndComesOutAgain(t *testing.T) {
	unit := SystemdUnit("/usr/local/lib/muninnward-agent/muninnward-agent", "/var/lib/muninnward-agent")
	locked := withRefuseStop(unit)
	if strings.Count(locked, RefuseStopLine) != 1 {
		t.Fatalf("the unit does not hold the line exactly once:\n%s", locked)
	}
	unitSection := locked[:strings.Index(locked, "[Service]")]
	if !strings.Contains(unitSection, RefuseStopLine) {
		t.Fatalf("the line is not in the [Unit] section:\n%s", locked)
	}
	if again := withRefuseStop(locked); again != locked {
		t.Fatal("locking twice changes the unit")
	}
	if got := withoutRefuseStop(locked); got != unit {
		t.Fatalf("unlocking does not give the original unit back:\n%s", got)
	}
}

func TestTheIntegrityCheckDoesNotCountTheLockAsAChange(t *testing.T) {
	unit := SystemdUnit("/usr/local/bin/muninnward-agent", "/var/lib/muninnward-agent")
	if string(withoutLockLine([]byte(withRefuseStop(unit)))) != unit {
		t.Fatal("a locked unit does not hash like an unlocked one")
	}
}
