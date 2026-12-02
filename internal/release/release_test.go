package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const manifestJSON = `{"version":"0.3.0","releasedAt":"2026-12-02T00:00:00Z","files":{"linux/amd64":{"name":"muninnward-agent-linux-amd64","size":10,"sha256":"` + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `"}}}`

func keys(t *testing.T) ([]byte, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private.Seed(), base64.RawURLEncoding.EncodeToString(public)
}

func TestSignedManifestVerifies(t *testing.T) {
	seed, public := keys(t)
	signature, err := Sign(seed, []byte(manifestJSON))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := Verify([]byte(manifestJSON), signature, public)
	if err != nil {
		t.Fatal(err)
	}
	file, ok := manifest.For("linux", "amd64")
	if !ok || file.Size != 10 || manifest.Version != "0.3.0" {
		t.Fatalf("manifest %+v", manifest)
	}
	if _, ok := manifest.For("windows", "amd64"); ok {
		t.Fatal("unexpected platform")
	}
}

func TestTamperedOrForeignManifestsAreRejected(t *testing.T) {
	seed, public := keys(t)
	signature, _ := Sign(seed, []byte(manifestJSON))
	tampered := strings.Replace(manifestJSON, `"size":10`, `"size":11`, 1)
	if _, err := Verify([]byte(tampered), signature, public); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered manifest: %v", err)
	}
	_, other := keys(t)
	if _, err := Verify([]byte(manifestJSON), signature, other); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("foreign key: %v", err)
	}
	if _, err := Verify([]byte(manifestJSON), signature, ""); err == nil {
		t.Fatal("agent without a release key accepted a manifest")
	}
}

func TestNewerComparesReleaseVersions(t *testing.T) {
	cases := []struct {
		candidate, current string
		want               bool
	}{
		{"0.3.1", "0.3.0", true},
		{"0.10.0", "0.9.9", true},
		{"0.3.0", "0.3.0", false},
		{"0.2.9", "0.3.0", false},
		{"0.3.0", "0.3.0-dev", true},
		{"garbage", "0.3.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.candidate, c.current); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.candidate, c.current, got)
		}
	}
}
