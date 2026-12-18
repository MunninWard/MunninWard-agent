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
	"strings"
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
	// Frames is protocol.FramesSigned once this agent has been connected with signed frames: from then on it
	// refuses a connection that is not signed (nobody can take the signatures away).
	Frames string `json:"frames,omitempty"`
}

// Store reads and writes the agent's state directory.
type Store struct {
	Dir string
	// Protector, when set, keeps the private key encrypted by the operating system (Windows DPAPI).
	// Where the operating system offers nothing it stays nil and the key is a file only the service
	// account can read.
	Protector Protector
}

// Protector encrypts the key with something the operating system keeps: what it protects is the
// file, once it is copied away (a backup, a disk in another computer, a virtual machine image).
// It does not stop someone who is administrator on the machine itself.
type Protector interface {
	Protect(plain []byte) ([]byte, error)
	Unprotect(sealed []byte) ([]byte, error)
}

// protectedPrefix marks a key file the operating system encrypted. A file without it holds the
// key as base64 (every version before 0.5.4 and machines without a Protector).
const protectedPrefix = "dpapi1:"

// ErrKeyProtected is returned when the key was encrypted by an operating system service that this
// process cannot use (for example after the disk was moved to another computer).
var ErrKeyProtected = errors.New("the key is protected by the operating system and cannot be read here: re-install the agent")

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
	sealed, err := s.encodeKey(key)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, keyFile), sealed); err != nil {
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
	key, _, err := s.decodeKey(rawKey)
	if errors.Is(err, ErrKeyProtected) {
		return nil, state, err
	}
	if err != nil {
		return nil, state, errors.New("key file is damaged: re-install the agent")
	}
	if state.AgentID == "" || state.ConnectURL == "" || state.ConfigSigningKey == "" {
		return nil, state, errors.New("identity file is incomplete: re-install the agent")
	}
	return key, state, nil
}

// encodeKey is what is written to a key file: protected when the Store has a Protector.
func (s Store) encodeKey(key ed25519.PrivateKey) ([]byte, error) {
	plain := []byte(base64.StdEncoding.EncodeToString(key.Seed()))
	if s.Protector == nil {
		return plain, nil
	}
	sealed, err := s.Protector.Protect(key.Seed())
	if err != nil {
		return nil, fmt.Errorf("protect the key: %w", err)
	}
	return []byte(protectedPrefix + base64.StdEncoding.EncodeToString(sealed)), nil
}

// decodeKey reads a key file. protected says the file was encrypted by the operating system.
func (s Store) decodeKey(raw []byte) (key ed25519.PrivateKey, protected bool, err error) {
	text := strings.TrimSpace(string(raw))
	var seed []byte
	if body, ok := strings.CutPrefix(text, protectedPrefix); ok {
		if s.Protector == nil {
			return nil, true, ErrKeyProtected
		}
		sealed, decodeErr := base64.StdEncoding.DecodeString(body)
		if decodeErr != nil {
			return nil, true, errors.New("key file is damaged")
		}
		if seed, err = s.Protector.Unprotect(sealed); err != nil {
			return nil, true, fmt.Errorf("%w: %v", ErrKeyProtected, err)
		}
		protected = true
	} else {
		var decodeErr error
		if seed, decodeErr = base64.StdEncoding.DecodeString(text); decodeErr != nil {
			return nil, false, errors.New("key file is damaged")
		}
	}
	if len(seed) != ed25519.SeedSize {
		return nil, protected, errors.New("key file is damaged")
	}
	return ed25519.NewKeyFromSeed(seed), protected, nil
}

// ProtectKeys encrypts a key that is still stored as plain base64 (an agent installed before the
// operating system protected it). The protected file is read back and checked before it replaces
// the old one, so a failure never costs the agent its key. It returns whether anything changed.
//
// Call it only when the previous version can no longer be put back: an older version cannot read
// the protected format.
func (s Store) ProtectKeys() (bool, error) {
	if s.Protector == nil {
		return false, nil
	}
	changed := false
	for _, name := range []string{keyFile, nextKeyFile} {
		path := filepath.Join(s.Dir, name)
		raw, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return changed, fmt.Errorf("read %s: %w", name, err)
		}
		key, protected, err := s.decodeKey(raw)
		if err != nil {
			return changed, fmt.Errorf("read %s: %w", name, err)
		}
		if protected {
			continue
		}
		sealed, err := s.encodeKey(key)
		if err != nil {
			return changed, err
		}
		// What will be written must read back as the same key before the plain file is replaced.
		check, _, err := s.decodeKey(sealed)
		if err != nil || !check.Equal(key) {
			return changed, fmt.Errorf("the protected %s did not read back correctly; the old file is kept", name)
		}
		if err := writeFileAtomic(path, sealed); err != nil {
			return changed, fmt.Errorf("write %s: %w", name, err)
		}
		changed = true
	}
	return changed, nil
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
	sealed, err := s.encodeKey(key)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.Dir, nextKeyFile), sealed); err != nil {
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
	key, _, err := s.decodeKey(raw)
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

// Purge deletes everything the agent has stored: the key and identity, and with them the cached
// configuration, queued reports and what the machine's owner allowed the platform to order, so a
// later installation starts from nothing. A directory that is not the agent's own (a state
// directory set to something shared) only loses the key and identity.
func (s Store) Purge() error {
	if err := s.Remove(); err != nil {
		return err
	}
	// The agent's own directory is named for it, or lies directly in one that is (MuninnWard/agent).
	dir := filepath.Clean(s.Dir)
	if !strings.Contains(strings.ToLower(filepath.Base(dir)), "muninnward") && !strings.EqualFold(filepath.Base(filepath.Dir(dir)), "muninnward") {
		return nil
	}
	// A service that was just stopped may still be writing its last file (why it stopped): the directory is tried again a few times.
	var removeErr error
	for attempt := 0; attempt < 8; attempt++ {
		if removeErr = os.RemoveAll(dir); removeErr == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if removeErr != nil {
		return fmt.Errorf("remove the state directory: %w", removeErr)
	}
	// The vendor directory above it goes too when nothing else is in it.
	if parent := filepath.Dir(dir); strings.EqualFold(filepath.Base(parent), "muninnward") {
		_ = os.Remove(parent)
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
