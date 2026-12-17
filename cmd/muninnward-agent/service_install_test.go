package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/agent"
	"github.com/MunninWard/MunninWard-agent/internal/config"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/logs"
	"github.com/MunninWard/MunninWard-agent/internal/metrics"
	"github.com/MunninWard/MunninWard-agent/platform"
)

type installPlatform struct {
	dir         string
	installErr  error
	uninstalled int
	onInstall   func()
}

func (p *installPlatform) OS() string                   { return "linux" }
func (p *installPlatform) StateDir() string             { return p.dir }
func (p *installPlatform) Collector() metrics.Collector { return nil }
func (p *installPlatform) HostInfo() map[string]any     { return nil }
func (p *installPlatform) InstallService(string) error {
	if p.onInstall != nil {
		p.onInstall()
	}
	return p.installErr
}
func (p *installPlatform) UninstallService() error { p.uninstalled++; return nil }
func (p *installPlatform) LogSource(config.LogSource, string, *logs.StateStore) (logs.Source, error) {
	return nil, platform.ErrNotSupported
}

// agentStore is a state directory that Purge treats as the agent's own.
func agentStore(t *testing.T) identity.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "muninnward-agent")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return identity.Store{Dir: dir}
}

func TestRequireElevatedRefusesBeforeAnythingIsSent(t *testing.T) {
	err := requireElevated(func() bool { return false })
	if err == nil || !strings.Contains(err.Error(), "full administrator rights") {
		t.Fatalf("want a refusal about administrator rights, got %v", err)
	}
	if err := requireElevated(func() bool { return true }); err != nil {
		t.Fatalf("an elevated process is accepted: %v", err)
	}
}

func TestStartServiceUndoesTheInstallationWhenTheServiceCannotBeInstalled(t *testing.T) {
	store := agentStore(t)
	if err := os.WriteFile(filepath.Join(store.Dir, "identity.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	plat := &installPlatform{dir: store.Dir, installErr: errors.New("access denied")}
	err := startService(context.Background(), plat, store, true)
	if err == nil || !strings.Contains(err.Error(), "the installation was undone") || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("want an undone installation, got %v", err)
	}
	if plat.uninstalled != 1 {
		t.Fatalf("the service is removed once, got %d", plat.uninstalled)
	}
	if _, statErr := os.Stat(store.Dir); !os.IsNotExist(statErr) {
		t.Fatalf("the agent's data is removed: %v", statErr)
	}
}

func TestStartServiceUndoesTheInstallationWhenTheAgentNeverConnects(t *testing.T) {
	old := connectTimeout
	connectTimeout = 600 * time.Millisecond
	defer func() { connectTimeout = old }()
	store := agentStore(t)
	plat := &installPlatform{dir: store.Dir}
	err := startService(context.Background(), plat, store, true)
	if err == nil || !strings.Contains(err.Error(), "did not connect") {
		t.Fatalf("want a refusal because the agent did not connect, got %v", err)
	}
	if plat.uninstalled != 1 {
		t.Fatalf("the service is removed, got %d", plat.uninstalled)
	}
}

func TestStartServiceKeepsTheInstallationOnceTheAgentHasConnected(t *testing.T) {
	store := agentStore(t)
	plat := &installPlatform{dir: store.Dir}
	plat.onInstall = func() {
		go func() {
			time.Sleep(700 * time.Millisecond)
			_ = store.WriteFile(agent.ConnectedFile, []byte(`{"at":"2026-12-17T10:00:00Z"}`))
		}()
	}
	if err := startService(context.Background(), plat, store, true); err != nil {
		t.Fatalf("a connected agent stays installed: %v", err)
	}
	if plat.uninstalled != 0 {
		t.Fatal("nothing is removed")
	}
}

func TestStartServiceForgetsAMarkerFromEarlierInstallations(t *testing.T) {
	store := agentStore(t)
	if err := store.WriteFile(agent.ConnectedFile, []byte(`{"at":"2026-12-01T10:00:00Z"}`)); err != nil {
		t.Fatal(err)
	}
	old := connectTimeout
	connectTimeout = 600 * time.Millisecond
	defer func() { connectTimeout = old }()
	plat := &installPlatform{dir: store.Dir}
	if err := startService(context.Background(), plat, store, true); err == nil {
		t.Fatal("an old marker does not count as a connection")
	}
}
