//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/isolation"
)

// Network is the machine's network for the isolation: the firewall lock with nftables, and the
// adapters with the ip tool.
func (p *Platform) Network() isolation.Network {
	if p.root != "" {
		return nil // a container that sees the host does not cut the host off
	}
	return &network{run: execRun, find: tool, sys: "/sys/class/net", relayUID: p.relayUIDForFirewall()}
}

type network struct {
	run  runFunc
	find func(name string) (string, bool)
	sys  string
	// relayUID is the relay's account when the agent runs split (-1: the whole agent, which any process of root may do).
	relayUID int
}

func (n *network) Lock(ctx context.Context, gateway []netip.Addr, port int) error {
	nft, ok := n.find("nft")
	if !ok {
		return errors.New("nft is not installed, so the firewall lock cannot be made")
	}
	if port <= 0 || port > 65535 || len(gateway) == 0 {
		return errors.New("the platform's address is not known")
	}
	_, err := n.run(ctx, isolationRulesFor(gateway, port, n.relayUID), nft, "-f", "-")
	return err
}

func (n *network) Unlock(ctx context.Context) error {
	nft, ok := n.find("nft")
	if !ok {
		return nil
	}
	stderr, err := n.run(ctx, "delete table inet "+isolationTable+"\n", nft, "-f", "-")
	if err != nil && !elementIsGone(stderr) && !strings.Contains(stderr, "No such file") {
		return err
	}
	return nil
}

func (n *network) Up(context.Context) ([]string, error) {
	entries, err := os.ReadDir(n.sys)
	if err != nil {
		return nil, fmt.Errorf("list the network adapters: %w", errors.Unwrap(err))
	}
	var up []string
	for _, entry := range entries {
		name := entry.Name()
		if name == "lo" || !validAdapter(name) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(n.sys, name, "flags"))
		if err == nil && adapterIsUp(string(raw)) {
			up = append(up, name)
		}
	}
	slices.Sort(up)
	return up, nil
}

func (n *network) Down(ctx context.Context, adapters []string) error {
	return n.set(ctx, adapters, "down")
}
func (n *network) Raise(ctx context.Context, adapters []string) error {
	return n.set(ctx, adapters, "up")
}

func (n *network) set(ctx context.Context, adapters []string, state string) error {
	ip, ok := n.find("ip")
	if !ok {
		return errors.New("the ip tool is not installed")
	}
	var failed int
	for _, name := range adapters {
		if !validAdapter(name) || name == "lo" {
			continue
		}
		if _, err := n.run(ctx, "", ip, "link", "set", "dev", name, state); err != nil {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d network adapters could not be set %s", failed, state)
	}
	return nil
}

// InstallEarlyLock is called by the agent while the platform allows isolation: a unit that puts the firewall lock back
// before the network comes up. The unit does nothing on a machine that is not isolated.
func (p *Platform) InstallEarlyLock(binary string) error {
	if p.root != "" {
		return nil
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil
	}
	unit := earlyLockUnit(binary, filepath.Join(p.stateDir, isolation.StateFile))
	if err := os.WriteFile(earlyUnitPath, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write the early lock unit: %w", errors.Unwrap(err))
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	return systemctl("enable", earlyUnit)
}

// RemoveEarlyLock takes the unit away again (the platform no longer allows isolation, or the agent is removed).
func (p *Platform) RemoveEarlyLock() error {
	if p.root != "" {
		return nil
	}
	if _, err := os.Stat(earlyUnitPath); err != nil {
		return nil
	}
	_ = systemctl("disable", earlyUnit)
	if err := os.Remove(earlyUnitPath); err != nil {
		return fmt.Errorf("remove the early lock unit: %w", errors.Unwrap(err))
	}
	return systemctl("daemon-reload")
}

const (
	earlyUnit     = "muninnward-isolation.service"
	earlyUnitPath = "/etc/systemd/system/" + earlyUnit
)

func systemctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, sysTool("systemctl"), args...).Run(); err != nil {
		return fmt.Errorf("systemctl %s failed", args[0])
	}
	return nil
}
