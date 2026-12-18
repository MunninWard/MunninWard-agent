// Package protocol mirrors the agent gateway wire protocol (docs/agent-protocol.md and
// apps/backend/src/agent-gateway/protocol.ts). Bump Version only together with the gateway.
package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Version is the protocol version carried in every envelope.
const Version = 1

// Paths on the gateway.
const (
	ConnectPath = "/v1/connect"
	EnrollPath  = "/v1/enroll"
	PairPath    = "/v1/pair"
)

// Close codes sent by the gateway (RFC 6455 application range).
const (
	CloseBadMessage      = 4400
	CloseUnauthorized    = 4401
	CloseForbidden       = 4403 // revoked, deleted or organization unavailable: never reconnect
	CloseAuthTimeout     = 4408
	CloseReplaced        = 4409
	CloseTooManyRequests = 4429
	CloseShuttingDown    = 1012
)

// Envelope is one JSON text frame.
type Envelope struct {
	V       int             `json:"v"`
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Payload json.RawMessage `json:"payload"`
}

// NewEnvelope encodes payload into a frame of the given type.
func NewEnvelope(kind, id string, payload any) (Envelope, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("encode %s payload: %w", kind, err)
	}
	return Envelope{V: Version, Type: kind, ID: id, Payload: raw}, nil
}

// --- gateway -> agent ------------------------------------------------------------------

type Hello struct {
	Nonce           string `json:"nonce"`
	ServerTime      int64  `json:"serverTime"`
	ProtocolVersion int    `json:"protocolVersion"`
	// Frames are the frame modes the gateway offers (FramesSigned); an older gateway offers none.
	Frames []string `json:"frames,omitempty"`
}

type AuthOK struct {
	AgentID              string `json:"agentId"`
	HeartbeatIntervalSec int    `json:"heartbeatIntervalSec"`
	ConfigVersion        int    `json:"configVersion"`
	// RotateKey: the platform wants a new agent key now (age or a member's request).
	RotateKey bool `json:"rotateKey"`
	// Features are the optional parts of the protocol this gateway understands. The agent only
	// sends what is listed: an older gateway rejects fields and frames it does not know.
	Features []string `json:"features,omitempty"`
}

// Gateway features.
const (
	FeatureMode      = "mode"      // heartbeat.mode
	FeatureInventory = "inventory" // inventory.snapshot
	// FeaturePersistence: the platform takes persistence.snapshot (services, scheduled jobs,
	// autostart entries and configuration files).
	FeaturePersistence = "persistence"
	// FeatureExposure: the platform takes exposure.snapshot (listening ports and installed packages).
	FeatureExposure = "exposure"
	// FeaturePosture: the platform takes posture.snapshot (the results of the security checks).
	FeaturePosture = "posture"
	// FeatureIntegrity: the platform checks the hash of the agent's program file against the
	// signed release (heartbeat.binarySha256 and heartbeat.platform).
	FeatureIntegrity = "integrity"
	// FeatureResponse: the platform may order actions on the machine (action.order, answered with
	// action.result) and the heartbeat says which ones the machine allows (heartbeat.actions).
	FeatureResponse = "response"
	// FeatureRemoval: the platform verifies a removal code typed on the machine (removal.verify,
	// answered with a signed remove_agent order or removal.denied) and signs the revoked message.
	FeatureRemoval = "removal"
	// FeatureProtection: the platform shows how well the agent is protected (heartbeat.protection).
	FeatureProtection = "protection"
)

// Protection is what keeps the agent running and hard to switch off, as the agent sees it. The
// platform shows it on the agent's page; it never reads anything else from it.
type Protection struct {
	// Service: the agent runs as an installed service (systemd, Windows service, launchd), not from a terminal.
	Service bool `json:"service"`
	// Guard: the job that starts the agent again when somebody stops it is installed and active.
	Guard bool `json:"guard"`
	// Locked: the service refuses to be stopped and its files cannot be changed (where the system can lock them).
	Locked bool `json:"locked"`
	// LastUnauthorizedAt is when the guard last had to start the agent after a stop nobody had approved.
	LastUnauthorizedAt string `json:"lastUnauthorizedAt,omitempty"`
}

// Revoked is the platform telling the agent it was revoked or deleted. It is signed with the pinned
// key, so that nobody who can reach the connection can make an agent remove itself.
type Revoked struct {
	IssuedAt  int64  `json:"issuedAt"`  // Unix milliseconds
	ExpiresAt int64  `json:"expiresAt"` // Unix milliseconds
	Signature string `json:"signature"`
}

// RevokedSignaturePayload is the text the platform signs for a revoked message. It names the agent
// and its current public key, so the message is no use against the same agent id installed again
// with another key.
func RevokedSignaturePayload(agentID, publicKey string, issuedAt, expiresAt int64) string {
	return fmt.Sprintf("muninnward-agent-revoked:v%d:%s:%s:%d:%d", Version, agentID, publicKey, issuedAt, expiresAt)
}

// RemovalVerify asks the platform whether a removal code typed on the machine is good (feature
// "removal"). The answer is a remove_agent action.order for RequestID, or removal.denied.
type RemovalVerify struct {
	RequestID string `json:"requestId"`
	Code      string `json:"code"`
	Purge     bool   `json:"purge"`
}

// RemovalDenied says the code was refused. Code is one of invalid, expired, locked, none (no code was
// created), unavailable or unsupported.
type RemovalDenied struct {
	RequestID    string `json:"requestId"`
	Code         string `json:"code"`
	AttemptsLeft int    `json:"attemptsLeft"`
}

// ActionOrder is an action the platform asks the agent to carry out (gateway feature "response").
// Params stays raw: the signature covers its canonical form, computed from exactly what was
// received. The agent refuses an order that is not signed with the pinned key, is out of date,
// was seen before, or is for something the machine does not allow.
type ActionOrder struct {
	ID        string          `json:"id"`
	Action    string          `json:"action"`
	Params    json.RawMessage `json:"params"`
	IssuedAt  int64           `json:"issuedAt"`  // Unix milliseconds
	ExpiresAt int64           `json:"expiresAt"` // Unix milliseconds
	Signature string          `json:"signature"`
}

// ActionOrderSignaturePayload is the text the platform signs (with the pinned configuration key)
// for an order. The prefix keeps a signature for an order from ever passing as one for a
// configuration or anything else.
func ActionOrderSignaturePayload(agentID string, order ActionOrder) (string, error) {
	canonical, err := CanonicalJSON(order.Params)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("muninnward-agent-order:v%d:%s:%s:%s:%d:%d:%s",
		Version, agentID, order.ID, order.Action, order.IssuedAt, order.ExpiresAt, canonical), nil
}

// KeyRotated confirms the new public key is now the agent's key.
type KeyRotated struct {
	PublicKey string `json:"publicKey"`
}

// SigningKeyUpdate hands over a new configuration signing key, signed with the pinned one.
type SigningKeyUpdate struct {
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
}

// ConfigMessage carries a configuration signed by the platform. Config stays raw: the signature
// covers its canonical form, which must be computed from exactly what was received.
type ConfigMessage struct {
	Version   int             `json:"version"`
	Config    json.RawMessage `json:"config"`
	Signature string          `json:"signature"`
}

// Update offers a release a member asked for. The agent verifies Manifest with its built-in
// release key and downloads its own platform's file from BaseURL.
type Update struct {
	Version           string `json:"version"`
	BaseURL           string `json:"baseUrl"`
	Manifest          string `json:"manifest"`
	ManifestSignature string `json:"manifestSignature"`
}

type ErrorMessage struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// RetryAfterSec: send the same batch again after this many seconds (quota, rate limit).
	RetryAfterSec int `json:"retryAfterSec"`
}

// --- agent -> gateway ------------------------------------------------------------------

type Auth struct {
	AgentID      string  `json:"agentId"`
	Timestamp    int64   `json:"timestamp"`
	Signature    string  `json:"signature"`
	AgentVersion *string `json:"agentVersion"`
	// ConfigKey is the configuration signing key the agent has pinned.
	ConfigKey string `json:"configKey,omitempty"`
	// Frames is the frame mode the agent wants (FramesSigned) and AgentNonce its own nonce; both are
	// covered by Signature when they are set (AuthChallengeSigned). Only sent to a gateway whose hello was signed.
	Frames     string `json:"frames,omitempty"`
	AgentNonce string `json:"agentNonce,omitempty"`
}

// KeyRotate proposes a new agent key; Proof is a signature with the NEW private key.
type KeyRotate struct {
	PublicKey string `json:"publicKey"`
	Proof     string `json:"proof"`
}

// SigningKeyAck confirms the agent pinned the new configuration signing key.
type SigningKeyAck struct {
	PublicKey string `json:"publicKey"`
}

type Heartbeat struct {
	AgentVersion         *string `json:"agentVersion"`
	AppliedConfigVersion *int    `json:"appliedConfigVersion"`
	Buffered             int     `json:"buffered"`
	UptimeSec            int64   `json:"uptimeSec"`
	// Mode is prod or dev; only sent to a gateway with the "mode" feature.
	Mode string `json:"mode,omitempty"`
	// BinarySHA256 is the SHA-256 (hex) of the program file the agent started from, and Platform
	// is "<goos>/<goarch>"; only sent to a gateway with the "integrity" feature, and only by a
	// released version (a development build is rebuilt all the time).
	BinarySHA256 string `json:"binarySha256,omitempty"`
	Platform     string `json:"platform,omitempty"`
	// Actions are the orders this machine allows (feature "response"); an empty list says that it
	// allows none (also in dev mode). nil: the gateway does not know the feature.
	Actions *[]string `json:"actions,omitempty"`
	// Isolated says whether the machine is cut off from the network by the agent (feature
	// "response"); the platform answers a machine that is isolated, or should be, with an order.
	Isolated *bool `json:"isolated,omitempty"`
	// Protection is how the agent is protected (feature "protection").
	Protection *Protection `json:"protection,omitempty"`
}

type ConfigGet struct {
	KnownVersion *int `json:"knownVersion"`
}

type ConfigAck struct {
	Version int     `json:"version"`
	Applied bool    `json:"applied"`
	Error   *string `json:"error"`
}

// UpdateStatus reports progress of an offered update: downloading, installed, failed or
// rolled_back.
type UpdateStatus struct {
	Version string  `json:"version"`
	State   string  `json:"state"`
	Detail  *string `json:"detail"`
}

// ActionResult is the agent's answer to an order. State is done, refused (the agent would not
// do it) or failed (it tried and could not); Code is a short fixed word (see internal/response),
// never anything about the account or address.
type ActionResult struct {
	ID    string `json:"id"`
	State string `json:"state"`
	Code  string `json:"code"`
}

type Status struct {
	State  string  `json:"state"` // "ok" or "error"
	Detail *string `json:"detail"`
}

// InventorySnapshot is the machine's user accounts at one moment (gateway feature "inventory").
// Data is the snapshot as JSON and Hash its SHA-256 in hex. The signature (agent key) covers the
// hash and the order, so a stored snapshot can be shown to come from this agent. The gateway
// answers "ack" with the frame id, or an error; ErrorInvalidInventory is final.
type InventorySnapshot struct {
	Seq          uint64 `json:"seq"`
	TakenAt      int64  `json:"takenAt"` // Unix milliseconds
	PreviousHash string `json:"previousHash"`
	Hash         string `json:"hash"`
	Data         string `json:"data"`
	Signature    string `json:"signature"`
}

// ErrorInvalidInventory is the error code for a snapshot that will never be accepted.
const ErrorInvalidInventory = "invalid_inventory"

// InventorySignaturePayload is what the agent signs for a snapshot.
func InventorySignaturePayload(agentID string, s InventorySnapshot) string {
	return fmt.Sprintf("muninnward-agent-inventory:v%d:%s:%d:%d:%s:%s", Version, agentID, s.Seq, s.TakenAt, s.PreviousHash, s.Hash)
}

// PersistenceSnapshot is what persists on the machine at one moment (gateway feature "persistence"):
// the same envelope as InventorySnapshot, with its own signature prefix and error code.
type PersistenceSnapshot = InventorySnapshot

// ExposureSnapshot is the listening ports and installed packages at one moment (gateway feature
// "exposure"): the same form as the account snapshot.
type ExposureSnapshot = InventorySnapshot

// ErrorInvalidExposure is the error code for an exposure snapshot that will never be accepted.
const ErrorInvalidExposure = "invalid_exposure"

// ExposureSignaturePayload is what the agent signs for an exposure snapshot.
func ExposureSignaturePayload(agentID string, s ExposureSnapshot) string {
	return fmt.Sprintf("muninnward-agent-exposure:v%d:%s:%d:%d:%s:%s", Version, agentID, s.Seq, s.TakenAt, s.PreviousHash, s.Hash)
}

// PostureSnapshot is the results of the security checks at one moment (gateway feature "posture"):
// the same form as the account snapshot.
type PostureSnapshot = InventorySnapshot

// ErrorInvalidPosture is the error code for a posture snapshot that will never be accepted.
const ErrorInvalidPosture = "invalid_posture"

// PostureSignaturePayload is what the agent signs for a posture snapshot.
func PostureSignaturePayload(agentID string, s PostureSnapshot) string {
	return fmt.Sprintf("muninnward-agent-posture:v%d:%s:%d:%d:%s:%s", Version, agentID, s.Seq, s.TakenAt, s.PreviousHash, s.Hash)
}

// ErrorInvalidPersistence is the error code for a persistence snapshot that will never be accepted.
const ErrorInvalidPersistence = "invalid_persistence"

// PersistenceSignaturePayload is what the agent signs for a persistence snapshot.
func PersistenceSignaturePayload(agentID string, s PersistenceSnapshot) string {
	return fmt.Sprintf("muninnward-agent-persistence:v%d:%s:%d:%d:%s:%s", Version, agentID, s.Seq, s.TakenAt, s.PreviousHash, s.Hash)
}

// LogsBatch sends buffered events (threshold alerts, later system logs). The gateway answers
// "ack" with the frame id once stored, or an error ("not_supported" before phase 4).
type LogsBatch struct {
	Seq    uint64            `json:"seq"`
	Events []json.RawMessage `json:"events"`
}

// --- HTTP ------------------------------------------------------------------------------

type EnrollRequest struct {
	AgentID      string         `json:"agentId"`
	Token        string         `json:"token"`
	PublicKey    string         `json:"publicKey"`
	AgentVersion string         `json:"agentVersion"`
	HostInfo     map[string]any `json:"hostInfo"`
}

// Identity is what the platform tells an agent about itself after enrolment or pairing.
type Identity struct {
	AgentID          string `json:"agentId"`
	OrganizationID   string `json:"organizationId"`
	ProjectID        string `json:"projectId"`
	ConnectURL       string `json:"connectUrl"`
	ConfigSigningKey string `json:"configSigningKey"`
	ProtocolVersion  int    `json:"protocolVersion"`
}

type PairRequest struct {
	PublicKey    string         `json:"publicKey"`
	OS           string         `json:"os"`
	AgentVersion string         `json:"agentVersion"`
	HostInfo     map[string]any `json:"hostInfo"`
}

type PairResponse struct {
	PairingID       string `json:"pairingId"`
	Code            string `json:"code"`
	PollSecret      string `json:"pollSecret"`
	ExpiresAt       string `json:"expiresAt"`
	PollIntervalSec int    `json:"pollIntervalSec"`
}

// PairStatus is the poll result: "pending", "paired" (with the identity) or "expired".
type PairStatus struct {
	Status string `json:"status"`
	Identity
}

// --- signed texts ----------------------------------------------------------------------

// AuthChallenge is the text an agent signs to prove possession of its key.
func AuthChallenge(nonce, agentID string, timestampMs int64) string {
	return fmt.Sprintf("muninnward-agent-auth:v%d:%s:%s:%d", Version, nonce, agentID, timestampMs)
}

// KeyRotationProof is what the agent signs with its new key, bound to the connection's nonce.
func KeyRotationProof(nonce, agentID, newPublicKey string) string {
	return fmt.Sprintf("muninnward-agent-key-rotate:v%d:%s:%s:%s", Version, nonce, agentID, newPublicKey)
}

// SigningKeyUpdatePayload is what the platform signs (with the pinned key) to hand over a new one.
func SigningKeyUpdatePayload(agentID, newPublicKey string) string {
	return fmt.Sprintf("muninnward-agent-signing-key:v%d:%s:%s", Version, agentID, newPublicKey)
}

// ConfigSignaturePayload is the text the platform signs for a configuration.
func ConfigSignaturePayload(agentID string, version int, config json.RawMessage) (string, error) {
	canonical, err := CanonicalJSON(config)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("muninnward-agent-config:v%d:%s:%d:%s", Version, agentID, version, canonical), nil
}

// CanonicalJSON re-encodes JSON with object keys sorted, matching the gateway's canonicalJson
// (JavaScript JSON.stringify with sorted keys). Numbers keep their exact text.
func CanonicalJSON(raw []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return "", fmt.Errorf("canonical json: %w", err)
	}
	var out strings.Builder
	if err := writeCanonical(&out, value); err != nil {
		return "", err
	}
	return out.String(), nil
}

func writeCanonical(out *strings.Builder, value any) error {
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case json.Number:
		out.WriteString(v.String())
	case string:
		out.WriteString(quote(v))
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeCanonical(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys) // byte order, like JavaScript's < on these ASCII keys
		out.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			out.WriteString(quote(key))
			out.WriteByte(':')
			if err := writeCanonical(out, v[key]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("canonical json: unsupported %T", value)
	}
	return nil
}

// quote encodes a string like JSON.stringify: no HTML escaping, U+2028/U+2029 kept as is.
func quote(s string) string {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(s) // strings always encode
	text := strings.TrimSuffix(buf.String(), "\n")
	// Go escapes these two line terminators; JSON.stringify keeps them.
	text = strings.ReplaceAll(text, `\u2028`, string(rune(0x2028)))
	return strings.ReplaceAll(text, `\u2029`, string(rune(0x2029)))
}
