package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

func TestAnAgentFromBeforeModesKeepsConnectingAsDevAndSaysSo(t *testing.T) {
	for _, c := range []struct {
		name     string
		features []string
		want     string
	}{
		{"gateway with the mode feature", []string{protocol.FeatureMode}, identity.ModeDev},
		{"older gateway", nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			gateway := &fakeGateway{features: c.features}
			a, store := setup(t, gateway)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- a.Run(ctx) }()

			var beat protocol.Heartbeat
			if err := json.Unmarshal(waitFor(t, gateway.received, "heartbeat").Payload, &beat); err != nil {
				t.Fatal(err)
			}
			if beat.Mode != c.want {
				t.Errorf("heartbeat mode %q, want %q", beat.Mode, c.want)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatalf("run returned %v", err)
			}
			_, state, err := store.Load()
			if err != nil || state.Mode != identity.ModeDev {
				t.Errorf("stored mode %q (%v), want dev", state.Mode, err)
			}
		})
	}
}

func TestAProdAgentNeverConnectsUnencrypted(t *testing.T) {
	gateway := &fakeGateway{}
	a, store := setup(t, gateway)
	key, state, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	state.Mode = identity.ModeProd
	if err := store.Save(key, state); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if err := a.Run(ctx); err != nil {
		t.Fatalf("run returned %v", err)
	}
	if len(gateway.received) != 0 {
		t.Fatalf("a prod agent sent %d frames over ws", len(gateway.received))
	}
}
