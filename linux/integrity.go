//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/integrity"
)

// unitDirs are the places systemd looks for a drop-in directory of the unit, strongest first.
var unitDropinDirs = []string{
	"/etc/systemd/system/muninnward-agent.service.d",
	"/run/systemd/system/muninnward-agent.service.d",
	"/usr/lib/systemd/system/muninnward-agent.service.d",
	"/lib/systemd/system/muninnward-agent.service.d",
}

// unitCopies are other places a unit of the same name could be read from.
var unitCopies = []string{
	"/run/systemd/system/muninnward-agent.service",
	"/usr/lib/systemd/system/muninnward-agent.service",
}

// IntegrityProbe follows the systemd unit and everything that can override it.
func (p *Platform) IntegrityProbe() integrity.Probe {
	return unitProbe{unit: UnitPath, dropinDirs: unitDropinDirs, copies: unitCopies}
}

type unitProbe struct {
	unit       string
	dropinDirs []string
	copies     []string
}

// Fingerprints hashes the unit, every drop-in that can change it and any other unit of the same
// name. A machine without the unit (the agent started by hand, in a container) has none.
func (u unitProbe) Fingerprints(string) ([]integrity.Fingerprint, error) {
	var found []integrity.Fingerprint
	var errs []error
	add := func(label, what, path string) {
		content, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("read %s: %w", what, err))
			return
		}
		// Locking the unit adds a line; the lock has its own check, so it is not a change of the unit.
		content = withoutLockLine(content)
		found = append(found, integrity.Fingerprint{
			Label: label, Kind: integrity.KindService, Hash: integrity.HashBytes(content), What: what,
		})
	}
	add("unit", "The agent's systemd unit", u.unit)
	if u.unit == UnitPath {
		// The relay of a split agent: its unit is as much the agent's as the core's (it holds the connection).
		add("relay-unit", "The relay's systemd unit", RelayUnitPath)
		add("relay-dropin", "A systemd drop-in that changes the relay's unit", "/etc/systemd/system/"+RelayServiceName+".d/override.conf")
	}
	for _, path := range u.copies {
		add("unit-copy:"+path, "Another systemd unit named like the agent's ("+path+")", path)
	}
	for _, dir := range u.dropinDirs {
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("list %s: %w", dir, err))
			continue
		}
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".conf") {
				names = append(names, entry.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			path := filepath.Join(dir, name)
			add("dropin:"+path, "A systemd drop-in that changes the agent's unit ("+path+")", path)
		}
	}
	return found, errors.Join(errs...)
}

// Problems: a masked unit (the service cannot start) and a unit that others may change.
func (u unitProbe) Problems(string) ([]integrity.Problem, error) {
	var problems []integrity.Problem
	var errs []error
	if target, err := os.Readlink(u.unit); err == nil && target == "/dev/null" {
		problems = append(problems, integrity.Problem{Key: "unit:masked", Message: "the agent's service is masked, so it cannot start again"})
	}
	if info, err := os.Lstat(u.unit); err == nil && info.Mode()&os.ModeSymlink == 0 {
		found, err := integrity.UnixFileProblems("unit", u.unit, "The agent's systemd unit", 0o022)
		problems = append(problems, found...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return problems, errors.Join(errs...)
}

// ShuttingDown reports whether the machine is going down, so a stop of the agent is part of it.
func (p *Platform) ShuttingDown() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// "stopping" is printed (with a non-zero exit status) while the machine shuts down or reboots.
	out, _ := exec.CommandContext(ctx, sysTool("systemctl"), "is-system-running").Output()
	return strings.TrimSpace(string(out)) == "stopping"
}
