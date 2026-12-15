//go:build darwin

package mac

import (
	"errors"
	"fmt"
	"os"

	"github.com/MunninWard/MunninWard-agent/internal/integrity"
)

// IntegrityProbe follows the launchd job definition.
func (p *Platform) IntegrityProbe() integrity.Probe { return plistProbe{path: PlistPath} }

type plistProbe struct{ path string }

// Fingerprints hashes the job definition. A machine without it (the agent started by hand) has none.
func (p plistProbe) Fingerprints(string) ([]integrity.Fingerprint, error) {
	content, err := os.ReadFile(p.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the launchd job definition: %w", err)
	}
	return []integrity.Fingerprint{{
		Label: "plist", Kind: integrity.KindService, Hash: integrity.HashBytes(content),
		What: "The agent's launchd job definition",
	}}, nil
}

// Problems: a job definition that others may change would let them run a program as root.
func (p plistProbe) Problems(string) ([]integrity.Problem, error) {
	return integrity.UnixFileProblems("plist", p.path, "The agent's launchd job definition", 0o022)
}

// ShuttingDown: macOS gives no cheap way to tell, so a stop is reported as a stop.
func (p *Platform) ShuttingDown() bool { return false }
