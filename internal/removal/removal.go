// Package removal is how an agent is taken away from a machine on purpose.
//
// Nobody can stop or uninstall the agent just because they are administrator on the machine. A
// removal needs one of two proofs from the platform, both checked against the key the agent has
// pinned:
//
//   - a signed remove_agent order, which the platform only issues for a one-time code that a member
//     created in the platform for this agent and that someone typed on the machine; or
//   - a signed revoked message, which is how the platform says the agent was revoked or deleted.
//
// The command line (`muninnward-agent uninstall`) and the running service talk through small files
// in the state directory, which only the administrator can write: the command writes a request, the
// service records a critical event at once, asks the platform and writes the answer. The command
// then checks the proof itself before it removes anything.
package removal

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/response"
)

// ActionRemove is the order that says an agent may be removed.
const ActionRemove = "remove_agent"

// Files in the state directory.
const (
	RequestFile  = "removal-request.json"  // written by the command, taken by the service
	ApprovalFile = "removal-approved.json" // written by the service when the platform said yes
	DenialFile   = "removal-denied.json"   // written by the service when the platform said no
)

const (
	// RevokedMaxLifetime is the longest a revoked message may be valid.
	RevokedMaxLifetime = 15 * time.Minute
	revokedSkew        = 2 * time.Minute
	// Kinds of approval.
	KindOrder   = "order"
	KindRevoked = "revoked"
)

// Origin says who ran the command, as far as the machine can tell. It never holds a secret.
type Origin struct {
	User     string `json:"user,omitempty"`
	Terminal string `json:"terminal,omitempty"`
	Remote   string `json:"remote,omitempty"`
	PID      int    `json:"pid,omitempty"`
}

// Request is what the command writes. Code may be empty: the attempt is recorded all the same.
type Request struct {
	ID     string    `json:"id"`
	Code   string    `json:"code,omitempty"`
	Purge  bool      `json:"purge"`
	At     time.Time `json:"at"`
	Origin Origin    `json:"origin"`
}

// Approval is the proof that a removal is allowed.
type Approval struct {
	Kind    string                `json:"kind"`
	Order   *protocol.ActionOrder `json:"order,omitempty"`
	Revoked *protocol.Revoked     `json:"revoked,omitempty"`
	Purge   bool                  `json:"purge"`
	At      time.Time             `json:"at"`
}

// Denial is why a request was refused.
type Denial struct {
	RequestID    string `json:"requestId"`
	Code         string `json:"code"`
	AttemptsLeft int    `json:"attemptsLeft"`
}

// Params are the parameters of a remove_agent order.
type Params struct {
	RequestID string `json:"requestId"`
	Purge     bool   `json:"purge"`
}

// Identity is what an approval is checked against.
type Identity struct {
	AgentID string
	// PublicKey is the agent's own public key (base64url), which a revoked message names.
	PublicKey string
	// SigningKey is the pinned platform key (base64url).
	SigningKey string
}

// NewRequestID returns a random identifier for a request (UUID form).
func NewRequestID() string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16) + "-0000-4000-8000-000000000000"
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	h := hex.EncodeToString(raw)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// CaptureOrigin describes who runs this process, from what the operating system and the login
// session say. A value the environment does not give stays empty.
func CaptureOrigin() Origin {
	origin := Origin{PID: os.Getpid()}
	if current, err := user.Current(); err == nil {
		origin.User = current.Username
	}
	if connection := strings.Fields(os.Getenv("SSH_CONNECTION")); len(connection) > 0 {
		origin.Remote = connection[0]
	}
	if tty := os.Getenv("SSH_TTY"); tty != "" {
		origin.Terminal = tty
	} else if name := os.Getenv("SESSIONNAME"); name != "" {
		origin.Terminal = name
	}
	if origin.Remote == "" {
		origin.Remote = os.Getenv("CLIENTNAME")
	}
	return origin
}

// write stores a value in the state directory atomically, readable by the owner only.
func write(dir, name string, value any) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create the state directory: %w", err)
	}
	temp := filepath.Join(dir, name+".tmp")
	if err := os.WriteFile(temp, encoded, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := os.Rename(temp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("store %s: %w", name, err)
	}
	return nil
}

func read(dir, name string, into any) error {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	return nil
}

// WriteRequest hands a request to the running service.
func WriteRequest(dir string, request Request) error { return write(dir, RequestFile, request) }

// TakeRequest returns the waiting request and removes the file (the code does not stay on disk).
// ok is false when there is none.
func TakeRequest(dir string) (request Request, ok bool, err error) {
	path := filepath.Join(dir, RequestFile)
	if _, statErr := os.Stat(path); statErr != nil {
		return Request{}, false, nil
	}
	readErr := read(dir, RequestFile, &request)
	removeErr := os.Remove(path)
	if readErr != nil {
		return Request{}, false, readErr
	}
	if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return Request{}, false, fmt.Errorf("remove the request: %w", removeErr)
	}
	return request, true, nil
}

// WriteApproval stores the proof for the command (or the self-removal) to check.
func WriteApproval(dir string, approval Approval) error { return write(dir, ApprovalFile, approval) }

// ReadApproval returns the stored proof; ok is false when there is none.
func ReadApproval(dir string) (approval Approval, ok bool, err error) {
	if err := read(dir, ApprovalFile, &approval); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Approval{}, false, nil
		}
		return Approval{}, false, err
	}
	return approval, true, nil
}

// WriteDenial records that the platform refused the request.
func WriteDenial(dir string, denial Denial) error { return write(dir, DenialFile, denial) }

// ReadDenial returns the recorded refusal; ok is false when there is none.
func ReadDenial(dir string) (denial Denial, ok bool, err error) {
	if err := read(dir, DenialFile, &denial); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Denial{}, false, nil
		}
		return Denial{}, false, err
	}
	return denial, true, nil
}

// ClearRequest removes the request and the refusal, and keeps the approval.
func ClearRequest(dir string) {
	for _, name := range []string{RequestFile, DenialFile} {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// Clear removes the files of a request.
func Clear(dir string) {
	for _, name := range []string{RequestFile, ApprovalFile, DenialFile} {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// Approved says whether a proof of an approved removal is on disk right now: a removal order or a
// revoked message that verifies against the pinned key and has not run out. It is what tells a stop
// that the platform asked for from one that somebody made; a file written by whoever has no
// approval from the platform does not count.
func Approved(dir string, who Identity, now time.Time) bool {
	approval, ok, err := ReadApproval(dir)
	if err != nil || !ok {
		return false
	}
	requestID := ""
	if approval.Kind == KindOrder && approval.Order != nil {
		var params Params
		if err := json.Unmarshal(approval.Order.Params, &params); err != nil {
			return false
		}
		requestID = params.RequestID
	}
	return VerifyApproval(approval, who, requestID, now) == nil
}

// VerifyApproval checks the proof against the platform's pinned key. requestID is the request
// the proof must answer; it is empty for a revoked message, which answers nothing.
func VerifyApproval(approval Approval, who Identity, requestID string, now time.Time) error {
	switch approval.Kind {
	case KindOrder:
		if approval.Order == nil {
			return errors.New("the approval holds no order")
		}
		verifier := response.Verifier{AgentID: who.AgentID, SigningKey: func() string { return who.SigningKey }, Now: func() time.Time { return now }}
		if err := verifier.Verify(*approval.Order); err != nil {
			return fmt.Errorf("the removal order does not verify: %w", err)
		}
		if approval.Order.Action != ActionRemove {
			return errors.New("the order is not a removal order")
		}
		var params Params
		if err := json.Unmarshal(approval.Order.Params, &params); err != nil {
			return errors.New("the removal order has invalid parameters")
		}
		if requestID == "" || params.RequestID != requestID {
			return errors.New("the removal order answers another request")
		}
		if params.Purge != approval.Purge {
			return errors.New("the removal order does not match the request")
		}
		return nil
	case KindRevoked:
		return VerifyRevoked(approval.Revoked, who, now)
	}
	return errors.New("unknown kind of approval")
}

// VerifyRevoked checks a revoked message: the pinned key signed it for this agent and this key,
// and it is still valid.
func VerifyRevoked(message *protocol.Revoked, who Identity, now time.Time) error {
	if message == nil {
		return errors.New("the revoked message is empty")
	}
	key, err := base64.RawURLEncoding.DecodeString(who.SigningKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("the pinned key is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(message.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), []byte(protocol.RevokedSignaturePayload(who.AgentID, who.PublicKey, message.IssuedAt, message.ExpiresAt)), signature) {
		return errors.New("the revoked message is not signed by the platform")
	}
	issued, expires := time.UnixMilli(message.IssuedAt), time.UnixMilli(message.ExpiresAt)
	if !expires.After(issued) || expires.Sub(issued) > RevokedMaxLifetime || issued.After(now.Add(revokedSkew)) {
		return errors.New("the revoked message has an invalid lifetime")
	}
	if !expires.After(now) {
		return errors.New("the revoked message is out of date")
	}
	return nil
}
