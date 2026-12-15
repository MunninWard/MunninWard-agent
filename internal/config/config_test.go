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
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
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
	// The log rules the gateway signed are decoded exactly as sent.
	if len(cfg.Logs.Rules) != 2 || cfg.Logs.Rules[0].MinSeverity != "notice" || !cfg.Logs.Rules[1].Drop ||
		cfg.Logs.Rules[1].Match["message"].Contains[0] != `å <x> & "y"` {
		t.Fatalf("unexpected rules %+v", cfg.Logs.Rules)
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

func signedConfig(t *testing.T, raw string) (string, Signed) {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	body := json.RawMessage(raw)
	text, err := protocol.ConfigSignaturePayload("a1", 1, body)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(public),
		Signed{Version: 1, Raw: body, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, []byte(text)))}
}

func TestVerifyReadsLogRulesAndRefusesInvalidOnes(t *testing.T) {
	good := `{"schemaVersion":1,"logs":{"enabled":true,"minSeverity":"critical","profile":"recommended","sources":[],` +
		`"rules":[{"match":{"process":{"equals":["sshd"]}},"minSeverity":"notice"}]}}`
	key, signed := signedConfig(t, good)
	cfg, err := Verify(key, "a1", signed)
	if err != nil {
		t.Fatalf("valid rules refused: %v", err)
	}
	if cfg.Logs.Profile != "recommended" || len(cfg.Logs.Rules) != 1 || cfg.Logs.Rules[0].MinSeverity != "notice" {
		t.Fatalf("rules not decoded: %+v", cfg.Logs)
	}

	for name, raw := range map[string]string{
		"unknown field":   `{"schemaVersion":1,"logs":{"enabled":true,"minSeverity":"info","sources":[],"rules":[{"match":{"pid":{"equals":["1"]}},"drop":true}]}}`,
		"no action":       `{"schemaVersion":1,"logs":{"enabled":true,"minSeverity":"info","sources":[],"rules":[{"match":{"process":{"equals":["a"]}}}]}}`,
		"unknown minimum": `{"schemaVersion":1,"logs":{"enabled":true,"minSeverity":"loud","sources":[]}}`,
	} {
		key, signed := signedConfig(t, raw)
		if _, err := Verify(key, "a1", signed); err == nil {
			t.Errorf("%s: invalid log settings accepted", name)
		}
	}

	// A configuration from before rules existed still verifies (and logs stay off when disabled).
	key, signed = signedConfig(t, `{"schemaVersion":1,"logs":{"enabled":false,"minSeverity":"","sources":[]}}`)
	if _, err := Verify(key, "a1", signed); err != nil {
		t.Fatalf("disabled logs should not be validated: %v", err)
	}
}

func TestPersistenceSettingsDefaultToOnEveryFiveMinutes(t *testing.T) {
	enabled, interval, paths := Config{}.PersistenceSettings()
	if !enabled || interval != 5*time.Minute || len(paths) != 0 {
		t.Fatalf("default: %v %v %v", enabled, interval, paths)
	}
	c := Config{Persistence: &Persistence{Enabled: true, IntervalSec: 5, Paths: []string{"/opt/app/app.conf"}}}
	if _, interval, paths := c.PersistenceSettings(); interval != time.Minute || len(paths) != 1 {
		t.Fatalf("an interval below a minute is a minute: %v %v", interval, paths)
	}
	c.Persistence.IntervalSec = 999999
	if _, interval, _ := c.PersistenceSettings(); interval != time.Hour {
		t.Fatalf("an interval above an hour is an hour: %v", interval)
	}
	c.Persistence.Enabled = false
	if enabled, _, _ := c.PersistenceSettings(); enabled {
		t.Fatal("a disabled watch is enabled")
	}
}

func TestPostureSettingsDefaultToOnEveryHour(t *testing.T) {
	enabled, interval := Config{}.PostureSettings()
	if !enabled || interval != time.Hour {
		t.Fatalf("default = %v, %v", enabled, interval)
	}
	c := Config{Posture: &Posture{Enabled: true, IntervalSec: 10}}
	if _, interval := c.PostureSettings(); interval != 5*time.Minute {
		t.Fatalf("interval must not go below five minutes, got %v", interval)
	}
	c.Posture.IntervalSec = 10 * 86400
	if _, interval := c.PostureSettings(); interval != 24*time.Hour {
		t.Fatalf("interval must not go above a day, got %v", interval)
	}
	c.Posture = &Posture{Enabled: false}
	if enabled, _ := c.PostureSettings(); enabled {
		t.Fatal("a disabled setting must stay disabled")
	}
}
