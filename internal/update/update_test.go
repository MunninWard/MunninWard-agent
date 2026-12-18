package update

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MunninWard/MunninWard-agent/internal/release"
)

type fixture struct {
	dir       string
	binary    string
	server    *httptest.Server
	publicKey string
	seed      []byte
	content   []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{dir: t.TempDir(), content: []byte("new agent binary 0.4.0"), seed: make([]byte, ed25519.SeedSize)}
	for i := range f.seed {
		f.seed[i] = byte(i + 1)
	}
	f.publicKey = base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(f.seed).Public().(ed25519.PublicKey))
	f.binary = filepath.Join(f.dir, "muninnward-agent")
	if err := os.WriteFile(f.binary, []byte("old agent binary 0.3.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/muninnward-agent-linux-amd64") {
			_, _ = w.Write(f.content)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fixture) manifest(t *testing.T, version, sha string) (string, string) {
	t.Helper()
	if sha == "" {
		sha = release.SHA256Hex(f.content)
	}
	raw, err := json.Marshal(release.Manifest{Version: version, ReleasedAt: "2026-12-02T00:00:00Z", Files: map[string]release.File{
		"linux/amd64": {Name: "muninnward-agent-linux-amd64", Size: int64(len(f.content)), SHA256: sha},
	}})
	if err != nil {
		t.Fatal(err)
	}
	signature, err := release.Sign(f.seed, raw)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), signature
}

func (f *fixture) installer(version string) Installer {
	return Installer{StateDir: f.dir, Binary: f.binary, Version: version, ReleaseKey: f.publicKey, GOOS: "linux", GOARCH: "amd64"}
}

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestInstallAndConfirm(t *testing.T) {
	f := newFixture(t)
	manifest, signature := f.manifest(t, "0.4.0", "")
	if err := f.installer("0.3.0").Install(context.Background(), "0.4.0", f.server.URL+"/agent-v0.4.0", manifest, signature); err != nil {
		t.Fatal(err)
	}
	if read(t, f.binary) != string(f.content) || !strings.HasPrefix(read(t, f.binary+".prev"), "old") {
		t.Fatal("binary was not swapped")
	}
	state, err := Startup(f.dir, f.binary, "0.4.0")
	if err != nil || !state.Pending {
		t.Fatalf("startup of the new version: %+v %v", state, err)
	}
	outcome := Confirm(f.dir, f.binary)
	if outcome == nil || outcome.State != "installed" || outcome.Version != "0.4.0" {
		t.Fatalf("outcome %+v", outcome)
	}
	if _, err := os.Stat(f.binary + ".prev"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("previous binary kept after confirmation")
	}
	if state, _ := Startup(f.dir, f.binary, "0.4.0"); state.Pending || state.Outcome != nil {
		t.Fatal("a confirmed update must not be pending again")
	}
}

func TestRollbackAfterFailedStarts(t *testing.T) {
	f := newFixture(t)
	manifest, signature := f.manifest(t, "0.4.0", "")
	if err := f.installer("0.3.0").Install(context.Background(), "0.4.0", f.server.URL, manifest, signature); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= MaxAttempts; attempt++ {
		if state, err := Startup(f.dir, f.binary, "0.4.0"); err != nil || !state.Pending {
			t.Fatalf("attempt %d: %+v %v", attempt, state, err)
		}
	}
	if _, err := Startup(f.dir, f.binary, "0.4.0"); !errors.Is(err, ErrRestart) {
		t.Fatalf("expected a rollback, got %v", err)
	}
	if !strings.HasPrefix(read(t, f.binary), "old") || read(t, f.binary+".failed") != string(f.content) {
		t.Fatal("old binary not restored")
	}
	state, err := Startup(f.dir, f.binary, "0.3.0")
	if err != nil || state.Outcome == nil || state.Outcome.State != "rolled_back" || state.Outcome.Version != "0.4.0" {
		t.Fatalf("old version should report the rollback: %+v %v", state.Outcome, err)
	}
	if state, _ := Startup(f.dir, f.binary, "0.3.0"); state.Outcome != nil {
		t.Fatal("the rollback is reported once")
	}
}

func TestRollBackOnDeadline(t *testing.T) {
	f := newFixture(t)
	manifest, signature := f.manifest(t, "0.4.0", "")
	if err := f.installer("0.3.0").Install(context.Background(), "0.4.0", f.server.URL, manifest, signature); err != nil {
		t.Fatal(err)
	}
	if err := RollBack(f.dir, f.binary, "no connection"); !errors.Is(err, ErrRestart) {
		t.Fatal(err)
	}
	state, _ := Startup(f.dir, f.binary, "0.3.0")
	if state.Outcome == nil || state.Outcome.Detail != "no connection" {
		t.Fatalf("outcome %+v", state.Outcome)
	}
}

func TestInstallRefuses(t *testing.T) {
	f := newFixture(t)
	good, goodSig := f.manifest(t, "0.4.0", "")
	badHash, badHashSig := f.manifest(t, "0.4.0", strings.Repeat("0", 64))
	cases := map[string]func() error{
		"forged signature": func() error {
			other := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
			sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(other, []byte(good)))
			return f.installer("0.3.0").Install(context.Background(), "0.4.0", f.server.URL, good, sig)
		},
		"hash mismatch": func() error {
			return f.installer("0.3.0").Install(context.Background(), "0.4.0", f.server.URL, badHash, badHashSig)
		},
		"downgrade": func() error {
			return f.installer("0.5.0").Install(context.Background(), "0.4.0", f.server.URL, good, goodSig)
		},
		"other version": func() error {
			return f.installer("0.3.0").Install(context.Background(), "0.4.1", f.server.URL, good, goodSig)
		},
		"no release key": func() error {
			in := f.installer("0.3.0")
			in.ReleaseKey = ""
			return in.Install(context.Background(), "0.4.0", f.server.URL, good, goodSig)
		},
	}
	for name, run := range cases {
		if err := run(); err == nil {
			t.Fatalf("%s: installed", name)
		}
		if !strings.HasPrefix(read(t, f.binary), "old") {
			t.Fatalf("%s: binary replaced", name)
		}
		if _, err := os.Stat(filepath.Join(f.dir, MarkerFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: marker left behind", name)
		}
	}
}

// fakeFetcher stands in for the relay: it hands over whatever it is told to.
type fakeFetcher struct {
	body  []byte
	err   error
	asked []string
}

func (f *fakeFetcher) Fetch(_ context.Context, url, mode string, maxBytes int64, w io.Writer) error {
	f.asked = append(f.asked, url+" "+mode)
	body := f.body
	if int64(len(body)) > maxBytes {
		body = body[:maxBytes]
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	return f.err
}

func TestAnUpdateDownloadedByTheRelayIsCheckedLikeAnyOther(t *testing.T) {
	f := newFixture(t)
	manifest, signature := f.manifest(t, "0.4.0", "")
	install := func(fetcher *fakeFetcher) error {
		in := f.installer("0.3.0")
		in.Fetcher, in.Mode = fetcher, "prod"
		return in.Install(context.Background(), "0.4.0", "https://releases.example.test/agent-v0.4.0", manifest, signature)
	}
	// What the relay passes on is not trusted: another file, a longer one, a shorter one and a failure are all refused,
	// and the binary in place is left as it was.
	for name, fetcher := range map[string]*fakeFetcher{
		"another file":  {body: []byte("evil agent binary 0.4.0")},
		"a longer one":  {body: append(append([]byte{}, f.content...), "more"...)},
		"a shorter one": {body: f.content[:5]},
		"a failure":     {body: f.content, err: errors.New("the relay lost the connection")},
	} {
		if err := install(fetcher); err == nil {
			t.Errorf("%s was installed", name)
		}
		if got := read(t, f.binary); got != "old agent binary 0.3.0" {
			t.Fatalf("%s changed the binary: %q", name, got)
		}
	}
	if err := install(&fakeFetcher{body: f.content}); err != nil {
		t.Fatal(err)
	}
	if read(t, f.binary) != string(f.content) || !strings.HasPrefix(read(t, f.binary+".prev"), "old") {
		t.Fatal("the checked file was not swapped in")
	}
}

func TestTheRelayIsToldTheAddressAndTheModeButNothingElse(t *testing.T) {
	f := newFixture(t)
	manifest, signature := f.manifest(t, "0.4.0", "")
	fetcher := &fakeFetcher{body: f.content}
	in := f.installer("0.3.0")
	in.Fetcher, in.Mode = fetcher, "prod"
	if err := in.Install(context.Background(), "0.4.0", "https://releases.example.test/agent-v0.4.0", manifest, signature); err != nil {
		t.Fatal(err)
	}
	if len(fetcher.asked) != 1 || fetcher.asked[0] != "https://releases.example.test/agent-v0.4.0/muninnward-agent-linux-amd64 prod" {
		t.Fatalf("%v", fetcher.asked)
	}
}
