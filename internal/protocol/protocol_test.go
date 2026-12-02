package protocol

import (
	"encoding/json"
	"os"
	"testing"
)

// The fixture is produced by the gateway's own TypeScript code (signer, canonicalJson and the
// frame as JSON.stringify sends it), so this test fails when the two sides drift apart.
type fixture struct {
	ConfigSigningKey string `json:"configSigningKey"`
	AgentID          string `json:"agentId"`
	Frame            string `json:"frame"`
	Canonical        string `json:"canonical"`
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/config_fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestCanonicalJSONMatchesGateway(t *testing.T) {
	f := loadFixture(t)
	var envelope Envelope
	if err := json.Unmarshal([]byte(f.Frame), &envelope); err != nil {
		t.Fatal(err)
	}
	var message ConfigMessage
	if err := json.Unmarshal(envelope.Payload, &message); err != nil {
		t.Fatal(err)
	}
	got, err := CanonicalJSON(message.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got != f.Canonical {
		t.Fatalf("canonical JSON differs from the gateway's:\n go: %s\n ts: %s", got, f.Canonical)
	}
}

func TestCanonicalJSONSortsKeysAndKeepsNumbers(t *testing.T) {
	got, err := CanonicalJSON([]byte(`{"b":[3,1.50,{"z":null,"a":true}],"a":"<&>"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":"<&>","b":[3,1.50,{"a":true,"z":null}]}`
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestAuthChallengeFormat(t *testing.T) {
	got := AuthChallenge("n0nce", "agent-1", 1700000000000)
	if got != "muninnward-agent-auth:v1:n0nce:agent-1:1700000000000" {
		t.Fatalf("unexpected challenge %q", got)
	}
}
