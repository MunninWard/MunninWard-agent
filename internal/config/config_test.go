package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/internal/protocol"
)

func TestVerifyAcceptsTheGatewaysSignature(t *testing.T) {
	raw, err := os.ReadFile("../protocol/testdata/config_fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		ConfigSigningKey string `json:"configSigningKey"`
		AgentID          string `json:"agentId"`
		Frame            string `json:"frame"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	var envelope protocol.Envelope
	if err := json.Unmarshal([]byte(f.Frame), &envelope); err != nil {
		t.Fatal(err)
	}
	var signed Signed
	if err := json.Unmarshal(envelope.Payload, &signed); err != nil {
		t.Fatal(err)
	}
	cfg, err := Verify(f.ConfigSigningKey, f.AgentID, signed)
	if err != nil {
		t.Fatalf("gateway signature rejected: %v", err)
	}
	if cfg.Monitoring.CPU.Threshold != 90 || cfg.Reporting.MetricsIntervalSec != 30 {
		t.Fatalf("unexpected config %+v", cfg)
	}

	// The same configuration for another agent or version is not accepted.
	if _, err := Verify(f.ConfigSigningKey, "other-agent", signed); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected bad signature for another agent, got %v", err)
	}
	signed.Version++
	if _, err := Verify(f.ConfigSigningKey, f.AgentID, signed); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected bad signature for another version, got %v", err)
	}
}

func TestVerifyRejectsTamperingAndForeignKeys(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	key := base64.RawURLEncoding.EncodeToString(public)
	raw := json.RawMessage(`{"schemaVersion":1,"reporting":{"metricsIntervalSec":30,"heartbeatIntervalSec":30}}`)
	text, _ := protocol.ConfigSignaturePayload("a1", 1, raw)
	signed := Signed{Version: 1, Raw: raw, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, []byte(text)))}
	if _, err := Verify(key, "a1", signed); err != nil {
		t.Fatal(err)
	}
	tampered := signed
	tampered.Raw = json.RawMessage(strings.Replace(string(raw), "30", "10", 1))
	if _, err := Verify(key, "a1", tampered); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered config accepted: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(base64.RawURLEncoding.EncodeToString(other), "a1", signed); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("foreign key accepted: %v", err)
	}
}
