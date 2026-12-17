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

func TestHeartbeatSaysHowTheAgentIsProtectedOnlyWhereThePlatformShowsIt(t *testing.T) {
	for name, c := range map[string]struct {
		features []string
		want     bool
	}{
		"a gateway that does not know it": {nil, false},
		"a gateway that shows protection": {[]string{protocol.FeatureProtection}, true},
	} {
		gateway := &fakeGateway{features: c.features}
		a, store := setup(t, gateway)
		stoppedAt := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
		if err := store.WriteFile(unauthorizedFile, []byte(stoppedAt.Format(time.RFC3339))); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() { _ = a.Run(ctx) }()
		var beat protocol.Heartbeat
		_ = json.Unmarshal(waitFor(t, gateway.received, "heartbeat").Payload, &beat)
		cancel()
		a.running.Wait()
		if (beat.Protection != nil) != c.want {
			t.Fatalf("%s: protection sent = %v", name, beat.Protection != nil)
		}
		if c.want {
			// A test machine has no installed service: nothing is claimed that is not there.
			if beat.Protection.Service || beat.Protection.Guard || beat.Protection.Locked {
				t.Errorf("%s: claims protection that is not there: %+v", name, *beat.Protection)
			}
			if beat.Protection.LastUnauthorizedAt != stoppedAt.Format(time.RFC3339) {
				t.Errorf("%s: last stop = %q, want %q", name, beat.Protection.LastUnauthorizedAt, stoppedAt.Format(time.RFC3339))
			}
		}
	}
}
