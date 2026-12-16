package response

import (
	"context"
	"net/netip"
	"testing"
)

type unblockRecorder struct {
	Unsupported
	lifted []string
}

func (u *unblockRecorder) UnblockIP(_ context.Context, target netip.Prefix) error {
	u.lifted = append(u.lifted, target.String())
	return nil
}

func TestLiftAllBlocksUnblocksWhatTheAgentBlocked(t *testing.T) {
	dir := t.TempDir()
	state := newState()
	state.Blocked["203.0.113.7/32"] = 0
	if err := state.save(dir); err != nil {
		t.Fatal(err)
	}
	recorder := &unblockRecorder{}
	if err := LiftAllBlocks(context.Background(), dir, recorder); err != nil {
		t.Fatal(err)
	}
	if len(recorder.lifted) != 1 || recorder.lifted[0] != "203.0.113.7/32" {
		t.Fatalf("lifted %v", recorder.lifted)
	}
}

func TestLiftAllBlocksWithoutAnyStateDoesNothing(t *testing.T) {
	if err := LiftAllBlocks(context.Background(), t.TempDir(), &unblockRecorder{}); err != nil {
		t.Fatal(err)
	}
}
