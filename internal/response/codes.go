// Package response carries out the actions the platform orders on this machine: lock an account,
// end a session, block an address, and (later) isolate the machine from the network.
//
// Nothing here is a general remote control. The set of actions is fixed, every parameter is
// checked, nothing is run through a shell, and the machine's owner decides which actions are
// allowed at all (policy.go): a file only the service account can change, that the platform can
// never switch on or widen. Orders are signed by the platform with the pinned key, expire, and
// can only be used once. The agent undoes only what it did itself.
//
// Results carry a short fixed code, never anything about the account or address involved, and
// nothing in this package logs a name, an address or a key.
package response

import "errors"

// Order actions. A permission (see policy.go) covers the order that undoes it.
const (
	LockAccount   = "lock_account"
	UnlockAccount = "unlock_account"
	KillSession   = "kill_session"
	BlockIP       = "block_ip"
	UnblockIP     = "unblock_ip"
	Isolate       = "isolate"
	Release       = "release"
)

// Result states.
const (
	StateDone    = "done"
	StateRefused = "refused" // the agent would not do it
	StateFailed  = "failed"  // the agent tried and it did not work
)

// Result codes: a fixed vocabulary, shown by the platform as it is.
const (
	CodeOK            = "ok"
	CodeUnchanged     = "unchanged" // already the way it was ordered; nothing was changed
	CodeDevMode       = "dev_mode"
	CodeSignature     = "bad_signature"
	CodeExpired       = "expired"
	CodeNotAllowed    = "not_allowed" // the machine's owner has not allowed this action
	CodeRateLimited   = "rate_limited"
	CodeParams        = "bad_params"
	CodeUnknown       = "unknown_action"
	CodeUnsupported   = "unsupported" // this operating system cannot do it (yet)
	CodeProtected     = "protected_target"
	CodeLastAdmin     = "last_admin"
	CodeNotFound      = "not_found"
	CodeNotOurs       = "not_ours" // the agent did not make this change, so it does not undo it
	CodeCannotVerify  = "cannot_verify"
	CodeTooWide       = "range_too_wide"
	CodeOwnAddress    = "own_address"
	CodeNoGateway     = "no_gateway" // the platform's address is not known, so isolating would be unsafe
	CodeFailed        = "failed"
	CodeInternalError = "internal_error"
)

// Refusal is an order the agent will not carry out; Code says why.
type Refusal struct{ Code string }

func (r *Refusal) Error() string { return "order refused: " + r.Code }

func refuse(code string) error { return &Refusal{Code: code} }

// ErrUnsupported is returned by a Responder for an action its operating system does not have.
var ErrUnsupported = errors.New("not supported on this operating system")

// ErrNotFound is returned by a Responder when the account or session it was asked about is gone.
var ErrNotFound = errors.New("target not found")
