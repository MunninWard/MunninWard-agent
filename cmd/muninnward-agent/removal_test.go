package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/removal"
)

// runningAgent plays the service: it takes the request the command wrote and answers it.
func runningAgent(t *testing.T, dir string, answer func(removal.Request)) {
	t.Helper()
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if request, ok, _ := removal.TakeRequest(dir); ok {
				answer(request)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
}

func TestTheCommandWaitsForTheProofAndChecksItItself(t *testing.T) {
	store := agentStore(t)
	signPublic, signPrivate, _ := ed25519.GenerateKey(rand.Reader)
	agentPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	who := removal.Identity{AgentID: "agent-1", PublicKey: base64.RawURLEncoding.EncodeToString(agentPublic), SigningKey: base64.RawURLEncoding.EncodeToString(signPublic)}

	sign := func(request removal.Request, forged bool) {
		now := time.Now()
		params, _ := json.Marshal(removal.Params{RequestID: request.ID, Purge: request.Purge})
		order := protocol.ActionOrder{ID: "order-12345678", Action: removal.ActionRemove, Params: params, IssuedAt: now.UnixMilli(), ExpiresAt: now.Add(5 * time.Minute).UnixMilli()}
		text, _ := protocol.ActionOrderSignaturePayload(who.AgentID, order)
		key := signPrivate
		if forged {
			_, key, _ = ed25519.GenerateKey(rand.Reader)
		}
		order.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(text)))
		_ = removal.WriteApproval(store.Dir, removal.Approval{Kind: removal.KindOrder, Order: &order, Purge: request.Purge, At: now})
	}

	runningAgent(t, store.Dir, func(request removal.Request) { sign(request, false) })
	if err := askPlatform(context.Background(), store, who, true, "GOOD-CODE"); err != nil {
		t.Fatalf("a proof from the platform is refused: %v", err)
	}
	// The proof stays until the service has been stopped: the running agent has to see it then, or the
	// stop would be counted as one nobody approved (and the guard would start the agent again).
	if !removal.Approved(store.Dir, who, time.Now()) {
		t.Fatal("the approval was cleared before the service was stopped")
	}
	if _, ok, _ := removal.TakeRequest(store.Dir); ok {
		t.Fatal("the request stayed behind")
	}
	removal.Clear(store.Dir)

	runningAgent(t, store.Dir, func(request removal.Request) { sign(request, true) })
	if err := askPlatform(context.Background(), store, who, true, "GOOD-CODE"); err == nil || !strings.Contains(err.Error(), "nothing is removed") {
		t.Fatalf("a forged proof is accepted: %v", err)
	}

	runningAgent(t, store.Dir, func(request removal.Request) {
		_ = removal.WriteDenial(store.Dir, removal.Denial{RequestID: request.ID, Code: "invalid", AttemptsLeft: 1})
	})
	if err := askPlatform(context.Background(), store, who, false, "WRONG"); err == nil || !strings.Contains(err.Error(), "1 attempts left") {
		t.Fatalf("a refusal is not reported: %v", err)
	}
}

func TestACodeOfTheWrongShapeIsSaidToBeNoCodeAtAll(t *testing.T) {
	store := agentStore(t)
	runningAgent(t, store.Dir, func(request removal.Request) {
		_ = removal.WriteDenial(store.Dir, removal.Denial{RequestID: request.ID, Code: "invalid", AttemptsLeft: 0})
	})
	err := askPlatform(context.Background(), store, removal.Identity{AgentID: "agent-1"}, false, "ZZZZ-0001")
	if err == nil || !strings.Contains(err.Error(), "not a removal code") || strings.Contains(err.Error(), "attempts left") {
		t.Fatalf("a malformed code is reported as a wrong guess: %v", err)
	}
	if _, ok, _ := removal.ReadApproval(store.Dir); ok {
		t.Fatal("an approval appeared")
	}
}

func TestWithoutACodeTheAttemptIsStillHandedToTheAgentAndNothingIsRemoved(t *testing.T) {
	store := agentStore(t)
	taken := make(chan removal.Request, 1)
	runningAgent(t, store.Dir, func(request removal.Request) { taken <- request })
	err := askPlatform(context.Background(), store, removal.Identity{AgentID: "agent-1"}, false, "")
	if err == nil || !strings.Contains(err.Error(), "removal code is required") {
		t.Fatalf("a missing code is accepted: %v", err)
	}
	select {
	case request := <-taken:
		if request.Code != "" || request.Origin.PID == 0 {
			t.Fatalf("the attempt does not say who ran it: %+v", request)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the agent never saw the attempt")
	}
}

func TestTheAttemptIsReportedBeforeTheCodeIsAskedFor(t *testing.T) {
	store := agentStore(t)
	taken := make(chan removal.Request, 1)
	runningAgent(t, store.Dir, func(request removal.Request) { taken <- request })
	announceAttempt(context.Background(), store, true)
	select {
	case request := <-taken:
		if request.Code != "" || !request.Purge || request.Origin.PID == 0 {
			t.Fatalf("the announced attempt is wrong: %+v", request)
		}
	default:
		t.Fatal("the agent was not told before the prompt")
	}
}

func TestThePromptEndsWhenTheCommandIsStopped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan string, 1)
	go func() { done <- askForCode(ctx) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case code := <-done:
		if code != "" {
			t.Fatalf("a stopped prompt gave a code: %q", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the prompt kept waiting for a line after the command was stopped")
	}
}
