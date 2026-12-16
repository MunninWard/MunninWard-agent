package response

import (
	"context"
	"errors"
	"net/netip"
)

// LiftAllBlocks removes every firewall block the agent has made, from what it wrote down in dir.
// It is for an uninstall that deletes the agent's data: nobody could lift the blocks afterwards.
func LiftAllBlocks(ctx context.Context, dir string, responder Responder) error {
	state, err := loadState(dir)
	if err != nil {
		return errors.New("the list of blocked addresses cannot be read")
	}
	failed := false
	for key := range state.Blocked {
		target, err := netip.ParsePrefix(key)
		if err != nil {
			continue
		}
		if err := responder.UnblockIP(ctx, target); err != nil {
			failed = true
		}
	}
	if failed {
		return errors.New("some blocked addresses could not be unblocked")
	}
	return nil
}
