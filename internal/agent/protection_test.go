package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

func TestAGuardNoteBecomesACriticalEventOnce(t *testing.T) {
	gateway := &fakeGateway{}
	gateway.respond = acknowledging(nil)
	a, store := setup(t, gateway)
	if err := guard.RecordMarker(store.Dir, guard.HowStopped, "the service was not running", time.Now().Add(-20*time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	_, actions := collect(t, gateway.received, func(actions map[string]string, _ []protocol.Envelope) bool {
		return actions["agent.stopped.unauthorized"] != ""
	})
	if actions["agent.stopped.unauthorized"] != "critical" {
		t.Fatalf("the guard's note is not a critical event: %v", actions)
	}
	if _, ok, _ := guard.TakeMarker(store.Dir); ok {
		t.Fatal("the note stayed after it was reported")
	}
}

func TestStoppingTheServiceIsCriticalAndLeavesTheReasonForTheGuard(t *testing.T) {
	gateway := &fakeGateway{}
	gateway.respond = acknowledging(nil)
	a, store := setup(t, gateway)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = a.Run(ctx); close(done) }()
	waitFor(t, gateway.received, "heartbeat")
	cancel()
	<-done
	raw, err := store.ReadFile(guard.LastStopFile)
	if err != nil {
		t.Fatalf("the reason for the stop was not recorded: %v", err)
	}
	var stop guard.LastStop
	if err := json.Unmarshal(raw, &stop); err != nil || stop.Reason != StopService {
		t.Fatalf("wrong reason recorded: %+v %v", stop, err)
	}
	if guard.LegitStop(store.Dir, time.Now()) {
		t.Fatal("somebody stopping the service is read as a stop that needs no alarm")
	}
}
