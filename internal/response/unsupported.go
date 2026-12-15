package response

import (
	"context"
	"net/netip"
	"time"
)

// Unsupported is the Responder of an operating system that cannot carry out actions (yet): every
// order is refused with the code "unsupported".
type Unsupported struct{}

func (Unsupported) LockAccount(context.Context, string) (string, error) {
	return "", ErrUnsupported
}
func (Unsupported) UnlockAccount(context.Context, string, string) error { return ErrUnsupported }
func (Unsupported) EndSession(context.Context, string, string) error    { return ErrUnsupported }
func (Unsupported) BlockIP(context.Context, netip.Prefix, time.Time) error {
	return ErrUnsupported
}
func (Unsupported) UnblockIP(context.Context, netip.Prefix) error { return ErrUnsupported }

// Supported: nothing.
func (Unsupported) Supported() []string                         { return nil }
func (Unsupported) ProtectedAddrs(context.Context) []netip.Addr { return nil }
