// Package release describes a published agent release: a manifest listing one binary per
// platform with its size and SHA-256, signed with the release key (Ed25519). The release key's
// public half is built into every agent, so an update is accepted only if it was published by
// the project, even if the platform or the download location were compromised.
package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// File is one platform's binary in a release.
type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest lists the binaries of one version, keyed by "<goos>/<goarch>".
type Manifest struct {
	Version    string          `json:"version"`
	ReleasedAt string          `json:"releasedAt"`
	Files      map[string]File `json:"files"`
}

// ErrBadSignature: the manifest was not signed with the release key.
var ErrBadSignature = errors.New("release manifest signature does not verify")

// Sign returns the base64url signature of the exact manifest bytes.
func Sign(seed []byte, manifest []byte) (string, error) {
	if len(seed) != ed25519.SeedSize {
		return "", errors.New("release signing key must be a 32-byte Ed25519 seed")
	}
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), manifest)), nil
}

// Verify checks the signature over the manifest bytes and decodes them.
func Verify(manifest []byte, signature, publicKey string) (Manifest, error) {
	key, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(publicKey))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return Manifest{}, errors.New("no valid release key is built into this agent")
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), manifest, sig) {
		return Manifest{}, ErrBadSignature
	}
	var decoded Manifest
	if err := json.Unmarshal(manifest, &decoded); err != nil {
		return Manifest{}, fmt.Errorf("decode release manifest: %w", err)
	}
	if _, err := ParseVersion(decoded.Version); err != nil {
		return Manifest{}, fmt.Errorf("release manifest version: %w", err)
	}
	for platform, file := range decoded.Files {
		if file.Name == "" || file.Size <= 0 || len(file.SHA256) != 64 {
			return Manifest{}, fmt.Errorf("release manifest entry %s is incomplete", platform)
		}
		if _, err := hex.DecodeString(file.SHA256); err != nil {
			return Manifest{}, fmt.Errorf("release manifest entry %s has an invalid hash", platform)
		}
	}
	return decoded, nil
}

// For returns the binary of a platform.
func (m Manifest) For(goos, goarch string) (File, bool) {
	file, ok := m.Files[goos+"/"+goarch]
	return file, ok
}

// SHA256Hex hashes content the way manifests record it.
func SHA256Hex(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// Version is a release version MAJOR.MINOR.PATCH (pre-release suffixes are not used for releases).
type Version [3]int

func ParseVersion(text string) (Version, error) {
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(text), "v"), ".")
	var version Version
	if len(parts) != 3 {
		return version, fmt.Errorf("invalid release version %q", text)
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 1_000_000 {
			return version, fmt.Errorf("invalid release version %q", text)
		}
		version[i] = n
	}
	return version, nil
}

// Newer reports whether candidate is a later release than current. A development build
// (anything that is not MAJOR.MINOR.PATCH, e.g. 0.3.0-dev) accepts any release.
func Newer(candidate, current string) bool {
	next, err := ParseVersion(candidate)
	if err != nil {
		return false
	}
	now, err := ParseVersion(current)
	if err != nil {
		return true
	}
	for i := range next {
		if next[i] != now[i] {
			return next[i] > now[i]
		}
	}
	return false
}
