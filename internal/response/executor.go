package response

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/user"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/inventory"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

// actionTimeout bounds one action; the operating system's tools are given no more time than this.
const actionTimeout = 25 * time.Second

// Executor checks and carries out orders. It handles one order at a time.
type Executor struct {
	// Dir is the agent's state directory.
	Dir string
	// Mode is the agent's mode; a dev agent refuses every order.
	Mode      func() string
	Verifier  Verifier
	Responder Responder
	// Accounts takes a current snapshot of the accounts and sessions (what the checks rely on).
	Accounts func(ctx context.Context) (inventory.Snapshot, error)
	// Protected are addresses that are never blocked besides the machine's own (the platform's
	// gateway).
	Protected func() []netip.Addr
	// Isolation cuts the machine off from the network; nil where the system cannot.
	Isolation Isolation
	// Gateway is the platform's address and port, which an isolated machine can still reach.
	Gateway func() ([]netip.Addr, int)
	// Self is the account the agent runs as; empty finds it.
	Self   string
	Now    func() time.Time
	Logger *slog.Logger

	mu    sync.Mutex
	state *State
}

// Open reads the remembered state. A damaged state starts over and is reported.
func (e *Executor) Open() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.Now == nil {
		e.Now = time.Now
	}
	state, err := loadState(e.Dir)
	e.state = state
	return err
}

// Allowed lists the permissions this machine gives, as the heartbeat reports them. A dev agent
// reports none, and so does one whose actions file cannot be trusted.
func (e *Executor) Allowed() []string {
	allowed := []string{}
	if e.Mode != nil && e.Mode() == identity.ModeDev {
		return allowed
	}
	policy, err := LoadPolicy(e.Dir)
	if err != nil {
		e.Logger.Warn("the actions file cannot be used; no action is allowed", "err", err)
		return allowed
	}
	for _, permission := range policy.Allowed {
		if e.canDo(permission) {
			allowed = append(allowed, permission)
		}
	}
	return allowed
}

// canDo reports whether this machine can carry out what a permission covers.
func (e *Executor) canDo(permission string) bool {
	if permission == PermIsolate {
		return e.Isolation != nil
	}
	if capable, ok := e.Responder.(Capable); ok {
		return slices.Contains(capable.Supported(), permission)
	}
	return e.Responder != nil
}

// Handle checks an order and carries it out. It always returns a result; a panic becomes a failed
// result instead of ending the agent.
func (e *Executor) Handle(ctx context.Context, order protocol.ActionOrder) (result protocol.ActionResult) {
	e.mu.Lock()
	defer e.mu.Unlock()
	result = protocol.ActionResult{ID: order.ID, State: StateFailed, Code: CodeInternalError}
	defer func() {
		if recovered := recover(); recovered != nil {
			logging.Logger().Error("panic while handling an order", "panic", fmt.Sprint(recovered))
			result = protocol.ActionResult{ID: order.ID, State: StateFailed, Code: CodeInternalError}
		}
		e.log(order, result)
	}()
	if e.state == nil {
		if err := e.Open(); err != nil {
			e.Logger.Error("the action state could not be read", "err", err)
		}
	}
	now := e.Now()
	outcome, code := e.handle(ctx, order, now)
	return protocol.ActionResult{ID: order.ID, State: outcome, Code: code}
}

func (e *Executor) handle(ctx context.Context, order protocol.ActionOrder, now time.Time) (string, string) {
	if e.Mode != nil && e.Mode() == identity.ModeDev {
		return StateRefused, CodeDevMode
	}
	if err := e.Verifier.Verify(order); err != nil {
		return refusalOf(err)
	}
	// An order seen before gets the answer it got then and is not carried out again.
	e.state.prune(now)
	if earlier, seen := e.state.Handled[order.ID]; seen {
		return earlier.State, earlier.Code
	}
	state, code := e.decide(ctx, order, now)
	e.state.Handled[order.ID] = handledOrder{Expires: order.ExpiresAt, State: state, Code: code}
	if err := e.state.save(e.Dir); err != nil {
		e.Logger.Error("could not save the action state", "err", err)
	}
	return state, code
}

// decide runs the checks that depend on the machine and then the action.
func (e *Executor) decide(ctx context.Context, order protocol.ActionOrder, now time.Time) (string, string) {
	permission, known := PermissionFor(order.Action)
	if !known {
		return StateRefused, CodeUnknown
	}
	policy, err := LoadPolicy(e.Dir)
	if err != nil {
		e.Logger.Warn("the actions file cannot be used; the order is refused", "err", err)
		return StateRefused, CodeNotAllowed
	}
	if !policy.Allows(permission) {
		return StateRefused, CodeNotAllowed
	}
	parsed, err := ParseParams(order.Action, order.Params, now)
	if err != nil {
		return refusalOf(err)
	}
	if len(e.state.Recent) >= maxPerWindow {
		return StateRefused, CodeRateLimited
	}
	e.state.Recent = append(e.state.Recent, now.UnixMilli())

	actionCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()
	switch order.Action {
	case LockAccount:
		err = e.lock(actionCtx, parsed, now)
	case UnlockAccount:
		err = e.unlock(actionCtx, parsed)
	case KillSession:
		err = e.kill(actionCtx, parsed)
	case BlockIP:
		err = e.block(actionCtx, parsed, now)
	case UnblockIP:
		err = e.unblock(actionCtx, parsed)
	case Isolate:
		err = e.isolate(actionCtx)
	case Release:
		err = e.release(actionCtx)
	default:
		err = refuse(CodeUnknown)
	}
	if err == nil {
		return StateDone, CodeOK
	}
	return refusalOf(err)
}

// refusalOf turns an error into a result: a Refusal is the agent saying no, an unchanged order is
// done, anything else is a failure.
func refusalOf(err error) (string, string) {
	var refusal *Refusal
	switch {
	case errors.As(err, &refusal):
		if refusal.Code == CodeUnchanged {
			return StateDone, CodeUnchanged
		}
		return StateRefused, refusal.Code
	case errors.Is(err, ErrUnsupported):
		return StateRefused, CodeUnsupported
	case errors.Is(err, ErrNotFound):
		return StateRefused, CodeNotFound
	default:
		logging.Logger().Warn("an order failed", "err", err)
		return StateFailed, CodeFailed
	}
}

// --- accounts -------------------------------------------------------------------------------

func (e *Executor) snapshot(ctx context.Context) (inventory.Snapshot, error) {
	if e.Accounts == nil {
		return inventory.Snapshot{}, refuse(CodeCannotVerify)
	}
	snapshot, err := e.Accounts(ctx)
	if err != nil || len(snapshot.Accounts) == 0 {
		return inventory.Snapshot{}, refuse(CodeCannotVerify)
	}
	return snapshot, nil
}

func sameName(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (e *Executor) self() string {
	if e.Self != "" {
		return e.Self
	}
	if current, err := user.Current(); err == nil {
		return current.Username
	}
	return ""
}

// agentAccounts are the accounts the agent makes for itself (the relay of the split agent, agent 0.5.10): locking one
// would cut the agent off from the platform, and the platform must not be able to order that.
var agentAccounts = []string{"muninnward", "_muninnward", "MuninnWardRelay"}

// protectedAccount is an account that is never locked: the administrator of the machine (root,
// UID 0, the built-in Windows administrator), the account the agent runs as and the accounts it made for itself.
func (e *Executor) protectedAccount(account inventory.Account) bool {
	if account.ID == "0" || account.Name == "root" || strings.HasSuffix(account.ID, "-500") {
		return true
	}
	for _, own := range agentAccounts {
		if sameName(account.Name, own) {
			return true
		}
	}
	self := e.self()
	if self == "" {
		return false
	}
	// On Windows the name may carry a domain ("MACHINE\name").
	if index := strings.LastIndex(self, `\`); index >= 0 {
		self = self[index+1:]
	}
	return sameName(account.Name, self)
}

func (e *Executor) lock(ctx context.Context, order ParsedOrder, now time.Time) error {
	snapshot, err := e.snapshot(ctx)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(snapshot.Accounts, func(a inventory.Account) bool { return sameName(a.Name, order.Account) })
	if index < 0 {
		return refuse(CodeNotFound)
	}
	account := snapshot.Accounts[index]
	if e.protectedAccount(account) {
		return refuse(CodeProtected)
	}
	if account.Disabled {
		return refuse(CodeUnchanged)
	}
	// Locking the last administrator that can sign in would lock the owner out of the machine.
	if account.Admin {
		others := 0
		for i, other := range snapshot.Accounts {
			if i != index && other.Admin && !other.Disabled && other.Type != inventory.TypeExternal {
				others++
			}
		}
		if others == 0 {
			return refuse(CodeLastAdmin)
		}
	}
	previous, err := e.Responder.LockAccount(ctx, account.Name)
	if err != nil {
		return err
	}
	e.state.Locked[account.Name] = lockedAccount{Previous: previous, At: now.UnixMilli()}
	return nil
}

func (e *Executor) unlock(ctx context.Context, order ParsedOrder) error {
	locked, ours := e.state.Locked[order.Account]
	if !ours {
		return refuse(CodeNotOurs)
	}
	err := e.Responder.UnlockAccount(ctx, order.Account, locked.Previous)
	if errors.Is(err, ErrNotFound) {
		// The account is gone: there is nothing left to put back.
		delete(e.state.Locked, order.Account)
		return err
	}
	if err != nil {
		return err
	}
	delete(e.state.Locked, order.Account)
	return nil
}

func (e *Executor) kill(ctx context.Context, order ParsedOrder) error {
	snapshot, err := e.snapshot(ctx)
	if err != nil {
		return err
	}
	if snapshot.Sessions == nil {
		return refuse(CodeCannotVerify)
	}
	found := slices.ContainsFunc(snapshot.Sessions, func(s inventory.Session) bool {
		return sameName(s.User, order.Account) && s.ID == order.Session
	})
	if !found {
		return refuse(CodeNotFound)
	}
	return e.Responder.EndSession(ctx, order.Account, order.Session)
}

// --- addresses ------------------------------------------------------------------------------

// ownAddresses are the machine's own addresses and those it depends on.
func (e *Executor) ownAddresses(ctx context.Context) []netip.Addr {
	var addrs []netip.Addr
	if interfaces, err := net.InterfaceAddrs(); err == nil {
		for _, value := range interfaces {
			if network, ok := value.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(network.IP); ok {
					addrs = append(addrs, addr.Unmap())
				}
			}
		}
	}
	if e.Protected != nil {
		addrs = append(addrs, e.Protected()...)
	}
	if e.Responder != nil {
		addrs = append(addrs, e.Responder.ProtectedAddrs(ctx)...)
	}
	return addrs
}

func (e *Executor) block(ctx context.Context, order ParsedOrder, now time.Time) error {
	for _, addr := range e.ownAddresses(ctx) {
		if order.Target.Contains(addr.Unmap()) {
			return refuse(CodeOwnAddress)
		}
	}
	if err := e.Responder.BlockIP(ctx, order.Target, order.Until); err != nil {
		return err
	}
	var until int64
	if !order.Until.IsZero() {
		until = order.Until.UnixMilli()
	}
	e.state.Blocked[order.Target.String()] = until
	return nil
}

func (e *Executor) unblock(ctx context.Context, order ParsedOrder) error {
	key := order.Target.String()
	if _, ours := e.state.Blocked[key]; !ours {
		return refuse(CodeNotOurs)
	}
	if err := e.Responder.UnblockIP(ctx, order.Target); err != nil {
		return err
	}
	delete(e.state.Blocked, key)
	return nil
}

// isolate orders the isolation. Repeating it while the machine is isolated cuts the network again
// (the platform does that when a machine that should be isolated connects).
func (e *Executor) isolate(ctx context.Context) error {
	if e.Isolation == nil {
		return refuse(CodeUnsupported)
	}
	var gateway []netip.Addr
	var port int
	if e.Gateway != nil {
		gateway, port = e.Gateway()
	}
	if len(gateway) == 0 && !e.Isolation.Isolated() {
		return refuse(CodeNoGateway)
	}
	return e.Isolation.Begin(ctx, gateway, port)
}

func (e *Executor) release(ctx context.Context) error {
	if e.Isolation == nil {
		return refuse(CodeUnsupported)
	}
	if !e.Isolation.Isolated() {
		return refuse(CodeUnchanged)
	}
	return e.Isolation.Release(ctx)
}

// Restore puts blocks back that are still in force (a restart, or rules that were flushed) and
// forgets the ones that ended. It runs at start.
func (e *Executor) Restore(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state == nil || e.Responder == nil {
		return
	}
	now := e.Now()
	for key, until := range e.state.Blocked {
		target, err := netip.ParsePrefix(key)
		if err != nil {
			delete(e.state.Blocked, key)
			continue
		}
		if until != 0 && until <= now.UnixMilli() {
			delete(e.state.Blocked, key)
			_ = e.Responder.UnblockIP(ctx, target)
			continue
		}
		var end time.Time
		if until != 0 {
			end = time.UnixMilli(until)
		}
		if err := e.Responder.BlockIP(ctx, target, end); err != nil && !errors.Is(err, ErrUnsupported) {
			e.Logger.Warn("a block could not be put back", "err", err)
		}
	}
	if err := e.state.save(e.Dir); err != nil {
		e.Logger.Error("could not save the action state", "err", err)
	}
}

// Sweep removes the blocks that have ended (the kernel may already have done it). It runs from
// time to time.
func (e *Executor) Sweep(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state == nil || e.Responder == nil {
		return
	}
	now := e.Now().UnixMilli()
	changed := false
	for key, until := range e.state.Blocked {
		if until == 0 || until > now {
			continue
		}
		if target, err := netip.ParsePrefix(key); err == nil {
			_ = e.Responder.UnblockIP(ctx, target)
		}
		delete(e.state.Blocked, key)
		changed = true
	}
	if changed {
		if err := e.state.save(e.Dir); err != nil {
			e.Logger.Error("could not save the action state", "err", err)
		}
	}
}

// log writes the local action log line for an order.
func (e *Executor) log(order protocol.ActionOrder, result protocol.ActionResult) {
	entry := logEntry{Time: e.Now().UTC().Format(time.RFC3339), ID: order.ID, Action: truncate(order.Action, 32), State: result.State, Code: result.Code}
	if err := appendLog(e.Dir, entry); err != nil {
		e.Logger.Warn("could not write the action log", "err", err)
	}
	e.Logger.Info("order handled", "id", order.ID, "action", entry.Action, "state", result.State, "code", result.Code)
}

func truncate(text string, limit int) string {
	if len(text) > limit {
		return text[:limit]
	}
	return text
}
