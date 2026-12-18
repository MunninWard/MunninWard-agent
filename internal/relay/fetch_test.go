//go:build !windows

package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/ipc"
)

func fileServer(t *testing.T, content []byte) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/missing") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(content)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func fetchWith(t *testing.T, r *rig, url, mode string, max int64) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out bytes.Buffer
	err := r.server.Fetch(ctx, url, mode, max, &out)
	return out.Bytes(), err
}

func TestAFileComesThroughTheRelayWhole(t *testing.T) {
	// Larger than one part, and not a whole number of parts.
	content := bytes.Repeat([]byte("MuninnWard-release-"), 300_000)
	r := start(t, mine)
	got, err := fetchWith(t, r, fileServer(t, content)+"/agent", "dev", int64(len(content))+1)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(got) != sha256.Sum256(content) {
		t.Fatalf("the file changed on the way: %d bytes of %d", len(got), len(content))
	}
}

func TestAFileLargerThanAllowedIsCutOff(t *testing.T) {
	content := bytes.Repeat([]byte("x"), 3<<20)
	r := start(t, mine)
	got, err := fetchWith(t, r, fileServer(t, content)+"/agent", "dev", 2<<20)
	if err == nil {
		t.Fatalf("a file over the limit was passed on (%d bytes)", len(got))
	}
	if int64(len(got)) > 2<<20 {
		t.Fatalf("more than the limit came through: %d", len(got))
	}
}

func TestADownloadThatFailsSaysSo(t *testing.T) {
	r := start(t, mine)
	if _, err := fetchWith(t, r, fileServer(t, []byte("x"))+"/missing", "dev", 100); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("a missing file was not an error: %v", err)
	}
}

func TestTheRelayDoesNotDownloadOverAnUnencryptedAddressInProd(t *testing.T) {
	r := start(t, mine)
	if _, err := fetchWith(t, r, fileServer(t, []byte("x"))+"/agent", "prod", 100); err == nil {
		t.Fatal("the relay downloaded over http in production")
	}
}

func TestTwoDownloadsAtOnceDoNotMix(t *testing.T) {
	a := bytes.Repeat([]byte("a"), 2<<20)
	b := bytes.Repeat([]byte("b"), 3<<20)
	r := start(t, mine)
	urlA, urlB := fileServer(t, a)+"/a", fileServer(t, b)+"/b"
	type result struct {
		got []byte
		err error
	}
	results := make(chan result, 2)
	for _, source := range []string{urlA, urlB} {
		go func() {
			got, err := fetchWith(t, r, source, "dev", 10<<20)
			results <- result{got, err}
		}()
	}
	for range 2 {
		res := <-results
		if res.err != nil {
			t.Fatal(res.err)
		}
		if !(bytes.Equal(res.got, a) || bytes.Equal(res.got, b)) {
			t.Fatal("two downloads were mixed")
		}
	}
}

func TestARelayOfAnotherVersionIsToldToRestart(t *testing.T) {
	dir, err := os.MkdirTemp("", "mw")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o750)
	path := filepath.Join(dir, "core.sock")
	listener, err := ipc.Listen(path, ipc.ListenOptions{UID: -1, GID: -1, Allow: mine})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Listener: listener, Logger: quiet(), Version: "0.5.10"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx) }()
	ended := make(chan error, 1)
	go func() {
		ended <- Run(ctx, Config{SocketPath: path, CoreUID: os.Geteuid(), Version: "0.5.9", Logger: quiet()})
	}()
	select {
	case err := <-ended:
		if err != ErrRestart {
			t.Fatalf("the old relay ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a relay of another version was not told to restart")
	}
}

func TestTheRelayLooksANameUpForTheCore(t *testing.T) {
	r := start(t, mine)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// "localhost" is the one name every test machine knows: it answers with this machine, which the core refuses to take as
	// the platform's address, so the answer is empty and not an error.
	addrs, err := r.server.Resolve(ctx, "localhost")
	if err != nil || len(addrs) != 0 {
		t.Fatalf("%v %v", addrs, err)
	}
	if _, err := r.server.Resolve(ctx, "no-such-host.invalid"); err == nil {
		t.Fatal("a name that does not exist was found")
	}
}

func TestOnlyAddressesAGatewayCanHaveAreTaken(t *testing.T) {
	got := acceptableAddrs([]string{"198.51.100.20", "127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "169.254.1.1", "::ffff:203.0.113.9", "not an address", "2001:db8::20"})
	want := []string{"198.51.100.20", "203.0.113.9", "2001:db8::20"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("%v", got)
		}
	}
	many := make([]string, 40)
	for i := range many {
		many[i] = "198.51.100." + string(rune('1'+i%9))
	}
	if len(acceptableAddrs(many)) > maxResolved {
		t.Fatal("more addresses than the core takes")
	}
}
