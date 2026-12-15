package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

// xorProtector stands in for the operating system: it hides the seed so that the stored text
// cannot be mistaken for it.
type xorProtector struct {
	fail    bool
	corrupt bool
}

func (p xorProtector) Protect(plain []byte) ([]byte, error) {
	if p.fail {
		return nil, errors.New("not available")
	}
	out := make([]byte, len(plain))
	for i, b := range plain {
		out[i] = b ^ 0x5a
	}
	if p.corrupt {
		out[0] ^= 1
	}
	return out, nil
}

func (p xorProtector) Unprotect(sealed []byte) ([]byte, error) {
	if p.fail {
		return nil, errors.New("not available")
	}
	out := make([]byte, len(sealed))
	for i, b := range sealed {
		out[i] = b ^ 0x5a
	}
	return out, nil
}

func state() State {
	return State{Identity: protocol.Identity{
		AgentID: "agent-1", OrganizationID: "org", ProjectID: "project",
		ConnectURL: "wss://example.test/agent", ConfigSigningKey: "key", ProtocolVersion: 1,
	}}
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func readKeyFile(t *testing.T, dir, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestPlainKeyRoundTripWithoutProtector(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	key := newKey(t)
	if err := store.Save(key, state()); err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(readKeyFile(t, store.Dir, keyFile), protectedPrefix) {
		t.Fatal("a machine without a protector stores the key as before")
	}
	loaded, _, err := store.Load()
	if err != nil || !loaded.Equal(key) {
		t.Fatalf("load: %v", err)
	}
}

func TestNewKeysAreProtectedWhenAProtectorExists(t *testing.T) {
	store := Store{Dir: t.TempDir(), Protector: xorProtector{}}
	key := newKey(t)
	if err := store.Save(key, state()); err != nil {
		t.Fatal(err)
	}
	text := readKeyFile(t, store.Dir, keyFile)
	if !strings.HasPrefix(text, protectedPrefix) {
		t.Fatalf("the key file is not marked as protected: %q", text)
	}
	plain := Store{Dir: t.TempDir()}
	_ = plain.Save(key, state())
	if strings.Contains(text, strings.TrimSpace(readKeyFile(t, plain.Dir, keyFile))) {
		t.Fatal("the protected file holds the plain key")
	}
	loaded, _, err := store.Load()
	if err != nil || !loaded.Equal(key) {
		t.Fatalf("load: %v", err)
	}
}

func TestProtectedKeyCannotBeReadWithoutTheProtector(t *testing.T) {
	store := Store{Dir: t.TempDir(), Protector: xorProtector{}}
	if err := store.Save(newKey(t), state()); err != nil {
		t.Fatal(err)
	}
	_, _, err := Store{Dir: store.Dir}.Load()
	if !errors.Is(err, ErrKeyProtected) {
		t.Fatalf("expected ErrKeyProtected, got %v", err)
	}
	_, _, err = Store{Dir: store.Dir, Protector: xorProtector{fail: true}}.Load()
	if !errors.Is(err, ErrKeyProtected) {
		t.Fatalf("a failing protector (the disk was moved) is reported the same way: %v", err)
	}
}

func TestOldPlainKeyIsStillReadAndThenProtected(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t)
	// Written by 0.5.3: no protector.
	if err := (Store{Dir: dir}).Save(key, state()); err != nil {
		t.Fatal(err)
	}
	store := Store{Dir: dir, Protector: xorProtector{}}
	loaded, _, err := store.Load()
	if err != nil || !loaded.Equal(key) {
		t.Fatalf("the old format must still load: %v", err)
	}
	changed, err := store.ProtectKeys()
	if err != nil || !changed {
		t.Fatalf("protect: %v %v", changed, err)
	}
	if !strings.HasPrefix(readKeyFile(t, dir, keyFile), protectedPrefix) {
		t.Fatal("the key file was not replaced")
	}
	loaded, _, err = store.Load()
	if err != nil || !loaded.Equal(key) {
		t.Fatalf("load after protecting: %v", err)
	}
	if changed, err := store.ProtectKeys(); err != nil || changed {
		t.Fatalf("the second run changes nothing: %v %v", changed, err)
	}
}

func TestProtectKeysDoesNothingWithoutAProtector(t *testing.T) {
	dir := t.TempDir()
	store := Store{Dir: dir}
	if err := store.Save(newKey(t), state()); err != nil {
		t.Fatal(err)
	}
	before := readKeyFile(t, dir, keyFile)
	if changed, err := store.ProtectKeys(); err != nil || changed {
		t.Fatalf("%v %v", changed, err)
	}
	if readKeyFile(t, dir, keyFile) != before {
		t.Fatal("the key file changed")
	}
}

func TestAKeyIsNeverLostWhenProtectingFails(t *testing.T) {
	cases := map[string]xorProtector{
		"the system refuses":            {fail: true},
		"the result does not read back": {corrupt: true},
	}
	for name, protector := range cases {
		dir := t.TempDir()
		key := newKey(t)
		if err := (Store{Dir: dir}).Save(key, state()); err != nil {
			t.Fatal(err)
		}
		before := readKeyFile(t, dir, keyFile)
		store := Store{Dir: dir, Protector: protector}
		if _, err := store.ProtectKeys(); err == nil {
			t.Fatalf("%s: expected an error", name)
		}
		if readKeyFile(t, dir, keyFile) != before {
			t.Fatalf("%s: the old key file must stay as it was", name)
		}
		loaded, _, err := (Store{Dir: dir}).Load()
		if err != nil || !loaded.Equal(key) {
			t.Fatalf("%s: the key can still be loaded: %v", name, err)
		}
	}
}

func TestRotatedKeyFollowsTheSameFormat(t *testing.T) {
	dir := t.TempDir()
	store := Store{Dir: dir, Protector: xorProtector{}}
	if err := store.Save(newKey(t), state()); err != nil {
		t.Fatal(err)
	}
	next := newKey(t)
	if err := store.SaveNextKey(next); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(readKeyFile(t, dir, nextKeyFile), protectedPrefix) {
		t.Fatal("the rotated key is protected too")
	}
	if got := store.LoadNextKey(); got == nil || !got.Equal(next) {
		t.Fatal("the rotated key cannot be read back")
	}
	if err := store.PromoteNextKey(); err != nil {
		t.Fatal(err)
	}
	loaded, _, err := store.Load()
	if err != nil || !loaded.Equal(next) {
		t.Fatalf("the promoted key: %v", err)
	}
}

func TestDamagedKeyFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	store := Store{Dir: dir, Protector: xorProtector{}}
	if err := store.Save(newKey(t), state()); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"", "not base64 !!", protectedPrefix + "%%%", protectedPrefix + "AAAA"} {
		if err := os.WriteFile(filepath.Join(dir, keyFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.Load(); err == nil {
			t.Fatalf("%q: a damaged key file was accepted", content)
		}
	}
}

func TestProtectedFileNeverHoldsThePlainSeed(t *testing.T) {
	store := Store{Dir: t.TempDir(), Protector: xorProtector{}}
	key := newKey(t)
	if err := store.Save(key, state()); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(store.Dir, keyFile))
	if bytes.Contains(raw, key.Seed()) {
		t.Fatal("the seed is in the file")
	}
}

func TestPurgeRemovesTheStateDirectoryButOnlyTheAgentsOwn(t *testing.T) {
	base := t.TempDir()
	for _, c := range []struct {
		dir  string
		gone bool
	}{{"muninnward-agent", true}, {filepath.Join("MuninnWard", "agent"), true}, {"shared", false}} {
		dir := filepath.Join(base, c.dir)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "actions.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := (Store{Dir: dir}).Purge(); err != nil {
			t.Fatal(err)
		}
		_, err := os.Stat(filepath.Join(dir, "actions.json"))
		if os.IsNotExist(err) != c.gone {
			t.Errorf("%s: removed = %v, want %v", c.dir, os.IsNotExist(err), c.gone)
		}
	}
}
