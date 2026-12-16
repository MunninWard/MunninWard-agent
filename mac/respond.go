//go:build darwin

package mac

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/response"
)

// Responder carries out the platform's orders on macOS. Only locking an account and ending a
// session are done here; blocking addresses and isolating the machine need the pf firewall set
// up in a way that has to be tried on a real Mac first, so those are refused with "unsupported"
// until then. Not yet tried on a real Mac either: the commands are tested as text.
func (p *Platform) Responder() response.Responder {
	return &responder{run: response.ExecRun([]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}), killGrace: 3 * time.Second}
}

type responder struct {
	response.Unsupported
	run       response.RunFunc
	killGrace time.Duration
}

func (r *responder) Supported() []string {
	return []string{response.PermLockAccount, response.PermKillSession, response.PermBlockIP}
}

func (r *responder) LockAccount(ctx context.Context, name string) (string, error) {
	if !validAccountName(name) {
		return "", response.ErrNotFound
	}
	if _, err := r.run(ctx, "", "/usr/bin/pwpolicy", pwpolicyArgs(name, false)...); err != nil {
		return "", err
	}
	return "enabled", nil
}

func (r *responder) UnlockAccount(ctx context.Context, name, _ string) error {
	if !validAccountName(name) {
		return response.ErrNotFound
	}
	_, err := r.run(ctx, "", "/usr/bin/pwpolicy", pwpolicyArgs(name, true)...)
	return err
}

// EndSession hangs up the account's processes on the terminal (SIGHUP, then SIGKILL after a few
// seconds), never the agent itself.
func (r *responder) EndSession(ctx context.Context, account, session string) error {
	if !validAccountName(account) || !validTerminal(session) {
		return response.ErrNotFound
	}
	output, err := response.ExecOutput(ctx, []string{"PATH=/usr/bin:/bin"}, "/bin/ps", psArgs(session)...)
	if err != nil {
		return err
	}
	var pids []int
	for _, pid := range parsePS(output, account) {
		if pid != os.Getpid() {
			pids = append(pids, pid)
		}
	}
	if len(pids) == 0 {
		return response.ErrNotFound
	}
	for _, pid := range pids {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(r.killGrace):
	}
	for _, pid := range pids {
		if err := syscall.Kill(pid, 0); err == nil || errors.Is(err, syscall.EPERM) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	return nil
}

// BlockIP drops all traffic to and from the address. pf forgets its rules at a restart and has no
// timeout for them: the agent puts blocks back when it starts and lifts them when their time is over.
func (r *responder) BlockIP(ctx context.Context, target netip.Prefix, until time.Time) error {
	if !until.IsZero() && time.Until(until) < time.Second {
		return nil // it has ended already
	}
	if err := ensurePF(ctx, r.run); err != nil {
		return err
	}
	if _, err := r.run(ctx, blockRules(target), pfctl, "-a", blockAnchor(target), "-f", "-"); err != nil {
		return errors.New("the firewall rule could not be added")
	}
	// Connections that are open already are cut too.
	address := target.Masked().String()
	_, _ = r.run(ctx, "", pfctl, "-k", address)
	_, _ = r.run(ctx, "", pfctl, "-k", "0.0.0.0/0", "-k", address)
	return nil
}

func (r *responder) UnblockIP(ctx context.Context, target netip.Prefix) error {
	if _, err := r.run(ctx, "", pfctl, "-a", blockAnchor(target), "-F", "rules"); err != nil {
		return errors.New("the firewall rule could not be removed")
	}
	return nil
}

// ProtectedAddrs is the default gateway.
func (r *responder) ProtectedAddrs(ctx context.Context) []netip.Addr {
	output, err := response.ExecOutput(ctx, systemEnv, "/sbin/route", "-n", "get", "default")
	if err != nil {
		return nil
	}
	return defaultGateway(string(output))
}
