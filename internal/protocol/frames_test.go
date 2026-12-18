package protocol

import "testing"

// The gateway (apps/backend/src/agent-gateway/frames.ts) builds the same texts; both test files hold these strings.
func TestFrameTextsMatchTheGateway(t *testing.T) {
	got := FrameText("agent-1", "gnonce", "anonce", DirGatewayToAgent, 3, "action.order", "ord-9", `{"action":"isolate","text":"åäö \"q\""}`)
	const want = "muninnward-frame:v1:agent-1:gnonce:anonce:g2a:3:action.order:ord-9:19dea80a1f08e9e0fac26eb562be4009c63eef72f384c10efa11388106617f6e"
	if got != want {
		t.Fatalf("got %s", got)
	}
	if a := AuthChallengeSigned("gnonce", "agent-1", 1700000000000, "anonce"); a != "muninnward-agent-auth-signed:v1:signed-v1:gnonce:agent-1:1700000000000:anonce" {
		t.Fatalf("auth challenge: %s", a)
	}
}
