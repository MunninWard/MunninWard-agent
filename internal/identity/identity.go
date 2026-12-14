// Package identity keeps the agent's key pair and the identity the platform assigned to it.
//
// The private key is created on the machine and never leaves it: only the public key is sent
// to the platform. Both files are written atomically and readable by the service account only.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

const (
	keyFile      = "agent.key"
	nextKeyFile  = "agent.key.next"
	identityFile = "identity.json"
)

// ErrNotEnrolled means the agent has no identity yet (run enroll or pair first).
var ErrNotEnrolled = errors.New("agent is not enrolled: run 'muninnward-agent install' or 'muninnward-agent pair'")

// State is the platform-assigned identity plus where to reach the gateway.
type State struct {
	protocol.Identity
	EnrolledAt time.Time `json:"enrolledAt"`
	// Mode is prod or dev (see mode.go); empty for agents installed before 0.5.1.
	Mode string `json:"mode,omitempty"`
}

// Store reads and writes the agent's state directory.
type Store struct {
	Dir string
}

// PublicKey returns the raw Ed25519 public key, base64url without padding (the wire format).
func PublicKey(key ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

// Sign returns an Ed25519 signature of text, base64url without padding.
func Sign(key ed25519.PrivateKey, text string) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(text)))
}

// NewKey creates a fresh key pair (each enrolment or pairing uses a new one).
func NewKey() (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return key, nil
}

func (s Store) ensureDir() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	return nil
}

// writeFileAtomic replaces path in one step, so a crash never leaves a half-written file.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Save stores the key and the identity (after a successful enrolment or pairing).
func (s Store) Save(key ed25519.PrivateKey, state State) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode identity: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, keyFile), []byte(base64.StdEncoding.EncodeToString(key.Seed()))); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, identityFile), encoded); err != nil {
		return fmt.Errorf("write identity: %w", err)
	}
	return nil
}

// Load returns the key and identity, or ErrNotEnrolled.
func (s Store) Load() (ed25519.PrivateKey, State, error) {
	var state State
	rawState, err := os.ReadFile(filepath.Join(s.Dir, identityFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, state, ErrNotEnrolled
	}
	if err != nil {
		return nil, state, fmt.Errorf("read identity: %w", err)
	}
	if err := json.Unmarshal(rawState, &state); err != nil {
		return nil, state, fmt.Errorf("decode identity: %w", err)
	}
	rawKey, err := os.ReadFile(filepath.Join(s.Dir, keyFile))
	if err != nil {
		return nil, state, fmt.Errorf("read key: %w", err)
	}
	seed, err := base64.StdEncoding.DecodeString(string(rawKey))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, state, errors.New("key file is damaged: re-install the agent")
	}
	if state.AgentID == "" || state.ConnectURL == "" || state.ConfigSigningKey == "" {
		return nil, state, errors.New("identity file is incomplete: re-install the agent")
	}
	return ed25519.NewKeyFromSeed(seed), state, nil
}

func encodeKey(key ed25519.PrivateKey) []byte {
	return []byte(base64.StdEncoding.EncodeToString(key.Seed()))
}

func decodeKey(raw []byte) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("key file is damaged")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// SaveState rewrites the identity (e.g. a new pinned configuration signing key).
func (s Store) SaveState(state State) error {
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode identity: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, identityFile), encoded); err != nil {
		return fmt.Errorf("write identity: %w", err)
	}
	return nil
}

// SaveNextKey stores a key that is being rotated in, before the platform is asked to switch:
// if the agent crashes before the switch is confirmed, it can still try the new key.
func (s Store) SaveNextKey(key ed25519.PrivateKey) error {
	if err := writeFileAtomic(filepath.Join(s.Dir, nextKeyFile), encodeKey(key)); err != nil {
		return fmt.Errorf("write rotated key: %w", err)
	}
	return nil
}

// LoadNextKey returns a pending rotated key, or nil.
func (s Store) LoadNextKey() ed25519.PrivateKey {
	raw, err := os.ReadFile(filepath.Join(s.Dir, nextKeyFile))
	if err != nil {
		return nil
	}
	key, err := decodeKey(raw)
	if err != nil {
		return nil
	}
	return key
}

// PromoteNextKey makes the pending key the agent's key (after the platform switched).
func (s Store) PromoteNextKey() error {
	if err := os.Rename(filepath.Join(s.Dir, nextKeyFile), filepath.Join(s.Dir, keyFile)); err != nil {
		return fmt.Errorf("promote rotated key: %w", err)
	}
	return nil
}

// DropNextKey forgets a pending key the platform did not accept.
func (s Store) DropNextKey() {
	_ = os.Remove(filepath.Join(s.Dir, nextKeyFile))
}

// Remove deletes key, identity and cached data (after revocation or uninstall).
func (s Store) Remove() error {
	for _, name := range []string{keyFile, nextKeyFile, identityFile} {
		if err := os.Remove(filepath.Join(s.Dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", name, err)
		}
	}
	return nil
}

// WriteFile writes a file inside the state directory atomically (used for cached config).
func (s Store) WriteFile(name string, data []byte) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, name), data); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

// ReadFile reads a file inside the state directory.
func (s Store) ReadFile(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.Dir, name))
}
