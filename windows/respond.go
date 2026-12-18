//go:build windows

package windows

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/isolation"
	"github.com/MunninWard/MunninWard-agent/internal/response"
)

// Responder carries out the platform's orders with the system's own programs (net, logoff and
// netsh in System32, by their full path and never through a shell). Nothing here puts an
// account name or an address in an error: those reach the logs. Not yet tried on a real Windows
// machine: the commands are tested as text, and the machine's owner is told so.
func (p *Platform) Responder() response.Responder {
	return &responder{run: response.ExecRun(systemEnv()), system: systemDirectory(), now: time.Now}
}

// Network is the machine's network for the isolation: the Windows firewall and the adapters.
func (p *Platform) Network() isolation.Network {
	relay := ""
	if p.Split() {
		relay = RelayServiceName
	}
	return &network{run: response.ExecRun(systemEnv()), system: systemDirectory(), dir: p.stateDir, relay: relay}
}

func systemDirectory() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32")
}

func systemEnv() []string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return []string{"SystemRoot=" + root, "windir=" + root, "PATH=" + filepath.Join(root, "System32")}
}

type responder struct {
	run    response.RunFunc
	system string
	now    func() time.Time
}

func (r *responder) program(name string) string { return filepath.Join(r.system, name) }

func (r *responder) Supported() []string {
	return []string{response.PermLockAccount, response.PermKillSession, response.PermBlockIP}
}

func (r *responder) LockAccount(ctx context.Context, name string) (string, error) {
	if !validAccountName(name) {
		return "", response.ErrNotFound
	}
	// The executor only locks an account that is active, so "active" is what is put back.
	if _, err := r.run(ctx, "", r.program("net.exe"), netUserArgs(name, false)...); err != nil {
		return "", err
	}
	return "active", nil
}

func (r *responder) UnlockAccount(ctx context.Context, name, _ string) error {
	if !validAccountName(name) {
		return response.ErrNotFound
	}
	_, err := r.run(ctx, "", r.program("net.exe"), netUserArgs(name, true)...)
	return err
}

func (r *responder) EndSession(ctx context.Context, _, session string) error {
	if !validSessionNumber(session) {
		return response.ErrNotFound
	}
	_, err := r.run(ctx, "", r.program("logoff.exe"), session)
	return err
}

func (r *responder) BlockIP(ctx context.Context, target netip.Prefix, until time.Time) error {
	if !until.IsZero() && until.Sub(r.now()) < time.Second {
		return nil // it has ended already
	}
	netsh := r.program("netsh.exe")
	var failed bool
	for _, direction := range []string{"in", "out"} {
		// A block that exists is replaced; the end of a block is kept by the agent (Windows
		// rules have no timeout), which lifts it when the time is over.
		_, _ = r.run(ctx, "", netsh, netshDeleteRule(ruleName(target, direction))...)
		if _, err := r.run(ctx, "", netsh, netshAddBlock(target, direction)...); err != nil {
			failed = true
		}
	}
	if failed {
		return errors.New("the firewall rule could not be added")
	}
	return nil
}

func (r *responder) UnblockIP(ctx context.Context, target netip.Prefix) error {
	netsh := r.program("netsh.exe")
	for _, direction := range []string{"in", "out"} {
		// A rule that is already gone is as good as lifted.
		_, _ = r.run(ctx, "", netsh, netshDeleteRule(ruleName(target, direction))...)
	}
	return nil
}

// ProtectedAddrs are the default gateways.
func (r *responder) ProtectedAddrs(ctx context.Context) []netip.Addr {
	output, err := response.ExecOutput(ctx, systemEnv(), r.program("route.exe"), "print", "-4")
	if err != nil {
		return nil
	}
	return routeGateways(output)
}

type network struct {
	run    response.RunFunc
	system string
	// dir is the agent's state directory: the firewall as it was before an isolation is kept there.
	dir string
	// relay is the relay's service when the agent runs split ("": the whole agent).
	relay string
}

// firewallBackup is the firewall as it was before the isolation.
func (n *network) firewallBackup() string {
	return filepath.Join(n.dir, "firewall-before-isolation.wfw")
}

// saveFirewall keeps the firewall as it is now, once: a lock that is repeated must not replace
// it with the locked firewall.
func (n *network) saveFirewall(ctx context.Context, netsh string) error {
	backup := n.firewallBackup()
	if _, err := os.Stat(backup); err == nil {
		return nil
	}
	temporary := backup + ".tmp"
	_ = os.Remove(temporary) // netsh does not write over a file
	if _, err := n.run(ctx, "", netsh, "advfirewall", "export", temporary); err != nil {
		return errors.New("the firewall settings could not be saved, so the firewall was not locked")
	}
	if err := os.Rename(temporary, backup); err != nil {
		return errors.New("the saved firewall settings could not be kept, so the firewall was not locked")
	}
	return nil
}

func (n *network) Lock(ctx context.Context, gateway []netip.Addr, port int) error {
	if port <= 0 || port > 65535 || len(gateway) == 0 {
		return errors.New("the platform's address is not known")
	}
	netsh := filepath.Join(n.system, "netsh.exe")
	if err := n.saveFirewall(ctx, netsh); err != nil {
		return err
	}
	// Earlier rules of the agent go first, so that a changed address replaces the old one.
	for _, command := range isolationRelease()[1:] {
		_, _ = n.run(ctx, "", netsh, command...)
	}
	for _, command := range isolationRulesFor(gateway, port, n.relay) {
		if _, err := n.run(ctx, "", netsh, command...); err != nil {
			return err
		}
	}
	return nil
}

func (n *network) Unlock(ctx context.Context) error {
	netsh := filepath.Join(n.system, "netsh.exe")
	backup := n.firewallBackup()
	if _, err := os.Stat(backup); err == nil {
		// Reading the saved firewall back removes the lock and switches the owner's rules on again.
		if _, err := n.run(ctx, "", netsh, "advfirewall", "import", backup); err != nil {
			return errors.New("the firewall settings from before the isolation could not be put back")
		}
		if err := os.Remove(backup); err != nil {
			return errors.New("the saved firewall settings could not be removed")
		}
		return nil
	}
	var first error
	for _, command := range isolationRelease() {
		if _, err := n.run(ctx, "", netsh, command...); err != nil && first == nil && command[0] == "advfirewall" && command[1] == "set" {
			first = err // the policy matters; a rule that is not there does not
		}
	}
	return first
}

func (n *network) Up(context.Context) ([]string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list the network adapters: %w", errors.Unwrap(err))
	}
	var up []string
	for _, adapter := range interfaces {
		if adapter.Flags&net.FlagLoopback != 0 || adapter.Flags&net.FlagUp == 0 || !adapterNameOK(adapter.Name) {
			continue
		}
		up = append(up, adapter.Name)
	}
	slices.Sort(up)
	return up, nil
}

func (n *network) Down(ctx context.Context, adapters []string) error {
	return n.set(ctx, adapters, false)
}
func (n *network) Raise(ctx context.Context, adapters []string) error {
	err := n.set(ctx, adapters, true)
	n.renew(ctx, adapters)
	return err
}

// renew asks for an address again. An adapter that is switched on after it was cut off can sit
// without one until Windows tries DHCP again by itself, minutes later: a machine whose isolation
// was lifted would stay unreachable. An adapter with a fixed address refuses, which is fine.
func (n *network) renew(ctx context.Context, adapters []string) {
	ipconfig := filepath.Join(n.system, "ipconfig.exe")
	for _, name := range adapters {
		if !adapterNameOK(name) {
			continue
		}
		for attempt := 0; attempt < 3; attempt++ {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			attemptCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			_, err := n.run(attemptCtx, "", ipconfig, "/renew", name)
			cancel()
			if err == nil {
				break
			}
		}
	}
}

func (n *network) set(ctx context.Context, adapters []string, enable bool) error {
	netsh := filepath.Join(n.system, "netsh.exe")
	failed := 0
	for _, name := range adapters {
		if !adapterNameOK(name) {
			continue
		}
		if _, err := n.run(ctx, "", netsh, netshAdapter(name, enable)...); err != nil {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d network adapters could not be switched", failed)
	}
	return nil
}
