//go:build linux

package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/response"
)

// Responder carries out the platform's orders with the system's own tools: usermod, the kernel's
// firewall (nft, or iptables where there is no nft) and signals. Nothing runs through a shell and
// nothing here puts an account name or an address in an error: those reach the logs.
func (p *Platform) Responder() response.Responder {
	// Inside a container that sees the host's files the agent does not change the host.
	if p.root != "" {
		return response.Unsupported{}
	}
	return &responder{run: outsideSandbox(execRun, tool, underSystemd()), find: tool, now: time.Now, shadow: "/etc/shadow", resolv: "/etc/resolv.conf", proc: "/proc"}
}

// runFunc runs a program (a full path) with arguments and the given input, and returns what it
// wrote to standard error (kept in memory only, to tell "not found" from other failures).
type runFunc func(ctx context.Context, stdin, program string, args ...string) (stderr string, err error)

type responder struct {
	run runFunc
	// find locates a system tool (a full path).
	find                 func(name string) (string, bool)
	now                  func() time.Time
	shadow, resolv, proc string
	killGrace            time.Duration
}

// exitError is a failed program without anything it printed.
type exitError struct {
	program string
	code    int
}

func (e *exitError) Error() string {
	return fmt.Sprintf("%s exited with status %d", filepath.Base(e.program), e.code)
}

func execRun(ctx context.Context, stdin, program string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &cappedBuffer{buf: &stderr, limit: 4096}
	cmd.Stdout = &cappedBuffer{buf: &bytes.Buffer{}, limit: 4096}
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return stderr.String(), &exitError{program: program, code: exit.ExitCode()}
		}
		return stderr.String(), fmt.Errorf("run %s: %w", filepath.Base(program), errors.Unwrap(err))
	}
	return stderr.String(), nil
}

// underSystemd reports whether the agent runs as a systemd service.
func underSystemd() bool {
	if os.Getenv("INVOCATION_ID") == "" {
		return false
	}
	info, err := os.Stat("/run/systemd/system")
	return err == nil && info.IsDir()
}

// outsideSandbox hands usermod to systemd to run. The agent's service sees /etc read-only
// (ProtectSystem=strict) and usermod has to write there; this way only that one program runs
// outside the sandbox. The description keeps the account name out of systemd's journal lines.
func outsideSandbox(run runFunc, find func(string) (string, bool), service bool) runFunc {
	return func(ctx context.Context, stdin, program string, args ...string) (string, error) {
		if service && filepath.Base(program) == "usermod" {
			if systemdRun, ok := find("systemd-run"); ok {
				wrapped := []string{"--quiet", "--wait", "--pipe", "--collect", "--description=MuninnWard agent account change", "--", program}
				return run(ctx, stdin, systemdRun, append(wrapped, args...)...)
			}
		}
		return run(ctx, stdin, program, args...)
	}
}

// cappedBuffer keeps at most limit bytes and drops the rest.
type cappedBuffer struct {
	buf   *bytes.Buffer
	limit int
}

func (l *cappedBuffer) Write(data []byte) (int, error) {
	if room := l.limit - l.buf.Len(); room > 0 {
		l.buf.Write(data[:min(room, len(data))])
	}
	return len(data), nil
}

// tool finds a program in the places the system keeps its administration tools. A program found
// anywhere else (a PATH an attacker controls) is never run.
func tool(name string) (string, bool) {
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0 {
			return path, true
		}
	}
	return "", false
}

// --- accounts -------------------------------------------------------------------------------

func (r *responder) LockAccount(ctx context.Context, name string) (string, error) {
	if !validAccountName(name) {
		return "", response.ErrNotFound
	}
	usermod, ok := r.find("usermod")
	if !ok {
		return "", response.ErrUnsupported
	}
	raw, err := os.ReadFile(r.shadow)
	if err != nil {
		return "", fmt.Errorf("read the shadow file: %w", errors.Unwrap(err))
	}
	state, found := parseShadow(string(raw), name)
	if !found {
		return "", response.ErrNotFound
	}
	if _, err := r.run(ctx, "", usermod, lockArgs(name, state)...); err != nil {
		return "", err
	}
	return state.previousText(), nil
}

func (r *responder) UnlockAccount(ctx context.Context, name, previous string) error {
	if !validAccountName(name) {
		return response.ErrNotFound
	}
	state, ok := parsePrevious(previous)
	if !ok {
		return errors.New("the kept account state cannot be read")
	}
	usermod, found := r.find("usermod")
	if !found {
		return response.ErrUnsupported
	}
	raw, err := os.ReadFile(r.shadow)
	if err != nil {
		return fmt.Errorf("read the shadow file: %w", errors.Unwrap(err))
	}
	if _, exists := parseShadow(string(raw), name); !exists {
		return response.ErrNotFound
	}
	_, err = r.run(ctx, "", usermod, unlockArgs(name, state)...)
	return err
}

// --- sessions -------------------------------------------------------------------------------

// EndSession ends the processes of the account that belong to the session: the ones on its
// terminal and the process sshd keeps for it. They get SIGHUP (what happens when a terminal is
// closed) and, if they do not leave within a few seconds, SIGKILL. Never the agent itself.
func (r *responder) EndSession(ctx context.Context, account, session string) error {
	if !validAccountName(account) || !validSession(session) {
		return response.ErrNotFound
	}
	owner, err := user.Lookup(account)
	if err != nil {
		return response.ErrNotFound
	}
	uid, err := strconv.ParseUint(owner.Uid, 10, 32)
	if err != nil || uid == 0 && account != "root" {
		return response.ErrNotFound
	}
	var rdev uint64
	if info, err := os.Stat(filepath.Join("/dev", session)); err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			rdev = uint64(stat.Rdev)
		}
	}
	pids, err := r.sessionProcesses(uint32(uid), account, session, rdev)
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		return response.ErrNotFound
	}
	for _, pid := range pids {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
	grace := r.killGrace
	if grace == 0 {
		grace = 3 * time.Second
	}
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if len(r.stillRunning(pids, uint32(uid))) == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	for _, pid := range r.stillRunning(pids, uint32(uid)) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	return nil
}

// sessionProcesses finds the processes of a user on a terminal (and sshd's own for it).
func (r *responder) sessionProcesses(uid uint32, account, session string, rdev uint64) ([]int, error) {
	entries, err := os.ReadDir(r.proc)
	if err != nil {
		return nil, fmt.Errorf("read the process list: %w", errors.Unwrap(err))
	}
	wantTTY := uint64(0)
	if rdev != 0 {
		wantTTY = encodeTTY(rdev)
	}
	self := os.Getpid()
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 || pid == self {
			continue
		}
		dir := filepath.Join(r.proc, entry.Name())
		info, err := os.Stat(dir)
		if err != nil {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != uid {
			continue
		}
		onTerminal := false
		if wantTTY != 0 {
			if raw, err := os.ReadFile(filepath.Join(dir, "stat")); err == nil {
				if tty, ok := ttyOfStat(string(raw)); ok && tty == wantTTY {
					onTerminal = true
				}
			}
		}
		if !onTerminal {
			if raw, err := os.ReadFile(filepath.Join(dir, "cmdline")); err != nil || !sshdSessionMatches(string(raw), account, session) {
				continue
			}
		}
		pids = append(pids, pid)
	}
	return pids, nil
}

// stillRunning are the processes from before that are still there and still the user's.
func (r *responder) stillRunning(pids []int, uid uint32) []int {
	var left []int
	for _, pid := range pids {
		info, err := os.Stat(filepath.Join(r.proc, strconv.Itoa(pid)))
		if err != nil {
			continue
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid == uid {
			left = append(left, pid)
		}
	}
	return left
}

// --- addresses ------------------------------------------------------------------------------

func (r *responder) BlockIP(ctx context.Context, target netip.Prefix, until time.Time) error {
	var remaining time.Duration
	if !until.IsZero() {
		remaining = until.Sub(r.now())
		if remaining < time.Second {
			// It has ended already; there is nothing to block.
			return nil
		}
	}
	if nft, ok := r.find("nft"); ok {
		return r.nftBlock(ctx, nft, target, remaining)
	}
	return r.iptablesBlock(ctx, target)
}

func (r *responder) UnblockIP(ctx context.Context, target netip.Prefix) error {
	if nft, ok := r.find("nft"); ok {
		if _, err := r.run(ctx, "", nft, "list", "table", "inet", nftTable); err != nil {
			return nil // no table, so nothing is blocked
		}
		stderr, err := r.run(ctx, nftDeleteElement(target), nft, "-f", "-")
		if err != nil && !elementIsGone(stderr) {
			return err
		}
		return nil
	}
	return r.iptablesUnblock(ctx, target)
}

// elementIsGone recognises nft's answer to deleting something that is not there (the wording
// differs between versions).
func elementIsGone(stderr string) bool {
	return strings.Contains(stderr, "No such file or directory") || strings.Contains(stderr, "does not exist")
}

func (r *responder) nftBlock(ctx context.Context, nft string, target netip.Prefix, remaining time.Duration) error {
	if _, err := r.run(ctx, "", nft, "list", "table", "inet", nftTable); err != nil {
		if _, err := r.run(ctx, nftSetup, nft, "-f", "-"); err != nil {
			return err
		}
	}
	// A network that is blocked already gets its new end: out first, then in with the time left.
	_, _ = r.run(ctx, nftDeleteElement(target), nft, "-f", "-")
	_, err := r.run(ctx, nftAddElement(target, remaining), nft, "-f", "-")
	return err
}

func (r *responder) iptablesBlock(ctx context.Context, target netip.Prefix) error {
	program, ok := r.iptablesFor(target)
	if !ok {
		return response.ErrUnsupported
	}
	for _, rule := range iptablesRules(target) {
		if _, err := r.run(ctx, "", program, append([]string{"-C"}, rule...)...); err == nil {
			continue
		}
		insert := append([]string{"-I", rule[0], "1"}, rule[1:]...)
		if _, err := r.run(ctx, "", program, insert...); err != nil {
			return err
		}
	}
	return nil
}

func (r *responder) iptablesUnblock(ctx context.Context, target netip.Prefix) error {
	program, ok := r.iptablesFor(target)
	if !ok {
		return response.ErrUnsupported
	}
	for _, rule := range iptablesRules(target) {
		for i := 0; i < 4; i++ {
			if _, err := r.run(ctx, "", program, append([]string{"-D"}, rule...)...); err != nil {
				break
			}
		}
	}
	return nil
}

func (r *responder) iptablesFor(target netip.Prefix) (string, bool) {
	if target.Addr().Is4() {
		return r.find("iptables")
	}
	return r.find("ip6tables")
}

// Supported: everything a Linux machine can do.
func (r *responder) Supported() []string {
	return []string{response.PermLockAccount, response.PermKillSession, response.PermBlockIP}
}

// ProtectedAddrs are the machine's default gateways and resolvers: blocking them cuts it off.
func (r *responder) ProtectedAddrs(context.Context) []netip.Addr {
	var addrs []netip.Addr
	if raw, err := os.ReadFile(filepath.Join(r.proc, "net/route")); err == nil {
		addrs = append(addrs, defaultGateways4(string(raw))...)
	}
	if raw, err := os.ReadFile(filepath.Join(r.proc, "net/ipv6_route")); err == nil {
		addrs = append(addrs, defaultGateways6(string(raw))...)
	}
	if raw, err := os.ReadFile(r.resolv); err == nil {
		addrs = append(addrs, nameservers(string(raw))...)
	}
	return addrs
}
