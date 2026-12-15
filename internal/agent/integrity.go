package agent

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/integrity"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/update"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// integrityEvery is how often the agent looks at its own program file, service definition and
// file permissions. The first check runs at start.
const integrityEvery = time.Hour

// integrityLoop checks that the agent and what keeps it running are as they were. Changes become
// events (always sent, like the agent's other events about itself).
func (a *Agent) integrityLoop(ctx context.Context) {
	checker := &integrity.Checker{
		Files:    a.Store,
		Binary:   a.Binary,
		Version:  a.Version,
		StateDir: a.Store.Dir,
	}
	if prober, ok := a.Platform.(platform.IntegrityProber); ok {
		checker.Probe = prober.IntegrityProbe()
	}
	atStart := true
	for {
		a.checkIntegrity(checker, atStart)
		atStart = false
		select {
		case <-ctx.Done():
			return
		case <-time.After(integrityEvery):
		}
	}
}

// checkIntegrity runs one check and records what it found. A failing check is logged and tried
// again at the next interval; it never stops the agent.
func (a *Agent) checkIntegrity(checker *integrity.Checker, atStart bool) {
	_ = logging.Catch("integrity check", func() error {
		// An update replaces the program file on purpose: the new version starts from what it finds.
		if !atStart && (a.updating.Load() || updateInProgress(a.Store.Dir)) {
			return nil
		}
		alerts, err := checker.Check(atStart)
		if err != nil {
			a.Logger.Warn("the agent's integrity could not be checked completely", "err", err)
		}
		for _, alert := range alerts {
			a.Logger.Warn("agent integrity", "action", alert.Action, "message", alert.Message)
			a.agentEvent(alert.Action, alert.Severity, alert.Message, alert.Fields)
		}
		return nil
	})
}

// hashBinary takes the SHA-256 of the program file this process started from. The platform
// compares it with the signed release of this version. A development build is rebuilt all the
// time and has no release to compare with, so it reports nothing.
func (a *Agent) hashBinary() {
	if a.Binary == "" || !integrity.IsRelease(a.Version) {
		return
	}
	_ = logging.Catch("hash the program file", func() error {
		hash, err := integrity.HashFile(a.Binary)
		if err != nil {
			a.Logger.Warn("could not hash the program file; the platform cannot check it", "err", err)
			return nil
		}
		a.binarySHA256 = hash
		return nil
	})
}

// protectKey has the operating system encrypt a key that is stored as plain base64 (Windows).
// It runs only when the previous version cannot be put back: an update that is not confirmed yet
// can still roll back, and the old version cannot read the protected file. A failure is reported
// and tried again at the next start; the agent keeps working with the file it has.
func (a *Agent) protectKey() {
	_ = logging.Catch("protect the key", func() error {
		changed, err := a.Store.ProtectKeys()
		if err != nil {
			a.Logger.Error("could not have the operating system protect the agent key", "err", err)
			a.agentEvent("agent.key.protect_failed", "warning",
				"The agent key could not be encrypted by the operating system: "+err.Error(), nil)
			return nil
		}
		if changed {
			a.Logger.Info("the agent key is now encrypted by the operating system")
			a.agentEvent("agent.key.protected", "info", "The agent key is now encrypted by the operating system", nil)
		}
		return nil
	})
}

// updateInProgress reports whether an update marker is waiting to be settled.
func updateInProgress(stateDir string) bool {
	_, err := os.Stat(filepath.Join(stateDir, update.MarkerFile))
	return err == nil
}
