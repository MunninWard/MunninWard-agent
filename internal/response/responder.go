package response

import (
	"context"
	"net/netip"
	"time"
)

// Responder is what an operating system does for an order. Each method does one thing, with fixed
// programs and arguments (never through a shell), and returns ErrUnsupported for what it cannot
// do. The checks that protect the machine (who may be locked, what may be blocked) are made before
// a Responder is called, by the Executor; a Responder only carries the action out.
type Responder interface {
	// LockAccount makes it impossible to sign in as the account, with a password or any other
	// method, and returns what UnlockAccount needs to put it back (kept by the agent, at most 256
	// characters, never a password or hash).
	LockAccount(ctx context.Context, name string) (previous string, err error)
	// UnlockAccount puts an account the agent locked back the way it was.
	UnlockAccount(ctx context.Context, name, previous string) error
	// EndSession ends the session of the account on the terminal (or session number).
	EndSession(ctx context.Context, account, session string) error
	// BlockIP drops traffic to and from the network. until is when the block ends (zero: when it
	// is lifted). Blocking a network that is already blocked changes its end.
	BlockIP(ctx context.Context, target netip.Prefix, until time.Time) error
	// UnblockIP lifts a block the agent made.
	UnblockIP(ctx context.Context, target netip.Prefix) error
	// ProtectedAddrs are addresses the machine depends on and that must never be blocked
	// (its default router, resolvers).
	ProtectedAddrs(ctx context.Context) []netip.Addr
}
