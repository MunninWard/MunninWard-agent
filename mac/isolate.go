//go:build darwin

package mac

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/isolation"
	"github.com/MunninWard/MunninWard-agent/internal/response"
)

const pfctl = "/sbin/pfctl"

var systemEnv = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}

// ensurePF makes sure that pf is on and that its rule set looks at the anchors under com.apple/.
func ensurePF(ctx context.Context, run response.RunFunc) error {
	info, err := response.ExecOutput(ctx, systemEnv, pfctl, "-s", "info")
	if err != nil {
		return errors.New("the state of the firewall could not be read")
	}
	rules, err := response.ExecOutput(ctx, systemEnv, pfctl, "-s", "rules")
	if err != nil {
		return errors.New("the firewall rules could not be read")
	}
	if !strings.Contains(string(rules), "com.apple/*") {
		if _, err := run(ctx, "", pfctl, "-f", "/etc/pf.conf"); err != nil {
			return errors.New("the firewall rules could not be loaded")
		}
	}
	if !pfEnabled(string(info)) {
		if _, err := run(ctx, "", pfctl, "-E"); err != nil {
			return errors.New("the firewall could not be switched on")
		}
	}
	return nil
}

// Network is the machine's network for the isolation: pf and the network adapters.
func (p *Platform) Network() isolation.Network {
	relay := ""
	if p.Split() {
		relay = RelayUser
	}
	return &network{run: response.ExecRun(systemEnv), relay: relay}
}

type network struct {
	run response.RunFunc
	// relay is the relay's account when the agent runs split ("": the whole agent).
	relay string
}

func (n *network) Lock(ctx context.Context, gateway []netip.Addr, port int) error {
	if port <= 0 || port > 65535 || len(gateway) == 0 {
		return errors.New("the platform's address is not known")
	}
	if err := ensurePF(ctx, n.run); err != nil {
		return err
	}
	if _, err := n.run(ctx, isolationRulesFor(gateway, port, n.relay), pfctl, "-a", isolationAnchor, "-f", "-"); err != nil {
		return errors.New("the firewall could not be locked")
	}
	// Connections that were allowed before the lock would otherwise live on.
	_, _ = n.run(ctx, "", pfctl, "-F", "states")
	return nil
}

func (n *network) Unlock(ctx context.Context) error {
	if _, err := n.run(ctx, "", pfctl, "-a", isolationAnchor, "-F", "rules"); err != nil {
		return errors.New("the firewall lock could not be removed")
	}
	return nil
}

func (n *network) Up(context.Context) ([]string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, errors.New("the network adapters could not be listed")
	}
	var up []string
	for _, adapter := range interfaces {
		if adapter.Flags&net.FlagUp != 0 && adapterName.MatchString(adapter.Name) {
			up = append(up, adapter.Name)
		}
	}
	slices.Sort(up)
	return up, nil
}

func (n *network) Down(ctx context.Context, adapters []string) error {
	return n.set(ctx, adapters, "down")
}

func (n *network) Raise(ctx context.Context, adapters []string) error {
	err := n.set(ctx, adapters, "up")
	// Wi-Fi also has a power switch of its own.
	if output, listErr := response.ExecOutput(ctx, systemEnv, "/usr/sbin/networksetup", "-listallhardwareports"); listErr == nil {
		for _, device := range wifiDevices(string(output)) {
			if slices.Contains(adapters, device) {
				_, _ = n.run(ctx, "", "/usr/sbin/networksetup", "-setairportpower", device, "on")
			}
		}
	}
	return err
}

func (n *network) set(ctx context.Context, adapters []string, state string) error {
	failed := 0
	for _, name := range adapters {
		if !adapterName.MatchString(name) {
			continue
		}
		if _, err := n.run(ctx, "", "/sbin/ifconfig", name, state); err != nil {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d network adapters could not be switched", failed)
	}
	return nil
}
