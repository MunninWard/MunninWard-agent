// Package update installs a new agent release on request and rolls it back when it does not
// come up.
//
// The gateway only passes on what a member asked for; the agent decides whether to install:
// the manifest must verify with the release key built into this binary, name exactly the offered
// version, be newer than the running one (no downgrades) and contain a file for this platform
// whose size and SHA-256 match the download. The new binary replaces the old one, which is kept
// as <binary>.prev, and the agent exits so the service manager (systemd, launchd, the Windows
// service manager) starts the new version.
//
// A marker (update.json in the state directory) follows the update across restarts. The new
// version confirms it after it authenticated with the platform. When it cannot (it crashes, or
// does not connect within Deadline, over MaxAttempts starts), the old binary is put back and the
// agent exits again; the old version then reports the rollback.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/release"
)

const (
	MarkerFile = "update.json"
	// MaxAttempts: starts of a new version without confirming before it is rolled back.
	MaxAttempts = 3
	// Deadline: how long a new version has to authenticate with the platform.
	Deadline       = 5 * time.Minute
	maxBinaryBytes = 256 << 20
)

// ErrRestart asks the caller to exit with a failure status so the service manager starts the
// binary that is now in place (the new version, or the old one after a rollback).
var ErrRestart = errors.New("restarting to finish the agent update")

// Marker follows an update across restarts.
type Marker struct {
	From       string    `json:"from"`
	To         string    `json:"to"`
	Attempts   int       `json:"attempts"`
	StartedAt  time.Time `json:"startedAt"`
	RolledBack bool      `json:"rolledBack,omitempty"`
	Reason     string    `json:"reason,omitempty"`
}

// Outcome is what the agent reports to the platform (update.status).
type Outcome struct {
	Version string
	State   string // installed, failed, rolled_back
	Detail  string
}

func markerPath(stateDir string) string { return filepath.Join(stateDir, MarkerFile) }

func loadMarker(stateDir string) (*Marker, error) {
	raw, err := os.ReadFile(markerPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", MarkerFile, err)
	}
	var marker Marker
	if err := json.Unmarshal(raw, &marker); err != nil {
		return nil, fmt.Errorf("damaged %s: %w", MarkerFile, err)
	}
	return &marker, nil
}

func saveMarker(stateDir string, marker Marker) error {
	raw, err := json.Marshal(marker)
	if err != nil {
		return fmt.Errorf("encode %s: %w", MarkerFile, err)
	}
	tmp := markerPath(stateDir) + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", MarkerFile, err)
	}
	if err := os.Rename(tmp, markerPath(stateDir)); err != nil {
		return fmt.Errorf("replace %s: %w", MarkerFile, err)
	}
	return nil
}

// clearMarker forgets the update in progress. A marker that cannot be removed would make the next
// start count an attempt or report an outcome again, so the failure is logged.
func clearMarker(stateDir string) {
	if err := os.Remove(markerPath(stateDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		logging.LogError(fmt.Errorf("remove %s: %w", MarkerFile, err))
	}
}

// Fetcher downloads a file for an agent that has no network of its own (the core of the split agent): another
// program does it, and what comes back is checked here all the same.
type Fetcher interface {
	// Fetch writes the file at url to w and passes on at most maxBytes.
	Fetch(ctx context.Context, url, mode string, maxBytes int64, w io.Writer) error
}

// Installer downloads and puts a release in place of the running binary.
type Installer struct {
	StateDir string
	// Binary is the running executable (symlinks resolved).
	Binary string
	// Version is the running version.
	Version string
	// ReleaseKey is the release key's public half built into this binary.
	ReleaseKey   string
	GOOS, GOARCH string
	Client       *http.Client
	Now          func() time.Time
	// Fetcher, when set, does the download instead of this process (the core has no network). Mode is the
	// agent's mode, which the downloading program needs to know.
	Fetcher Fetcher
	Mode    string
}

func (in Installer) now() time.Time {
	if in.Now != nil {
		return in.Now()
	}
	return time.Now()
}

// Install verifies the offered release, downloads this platform's binary and swaps it in. After
// a nil return the caller must exit with ErrRestart.
func (in Installer) Install(ctx context.Context, version, baseURL, manifest, signature string) error {
	if in.ReleaseKey == "" {
		return errors.New("this agent build has no release key; install the new version manually")
	}
	parsed, err := release.Verify([]byte(manifest), signature, in.ReleaseKey)
	if err != nil {
		return fmt.Errorf("verify release manifest: %w", err)
	}
	if parsed.Version != version {
		return fmt.Errorf("the manifest is for %s, not the offered %s", parsed.Version, version)
	}
	if !release.Newer(parsed.Version, in.Version) {
		return fmt.Errorf("%s is not newer than the running %s", parsed.Version, in.Version)
	}
	file, ok := parsed.For(in.GOOS, in.GOARCH)
	if !ok {
		return fmt.Errorf("release %s has no build for %s/%s", parsed.Version, in.GOOS, in.GOARCH)
	}
	if file.Size <= 0 || file.Size > maxBinaryBytes || strings.ContainsAny(file.Name, `/\`) {
		return fmt.Errorf("release file %q is not acceptable", file.Name)
	}
	source, err := url.Parse(strings.TrimRight(baseURL, "/") + "/" + url.PathEscape(file.Name))
	if err != nil || (source.Scheme != "https" && source.Scheme != "http") {
		return fmt.Errorf("invalid download location %q", baseURL)
	}

	next := in.Binary + ".new"
	if err := in.download(ctx, source.String(), next, file); err != nil {
		_ = os.Remove(next)
		return err
	}
	if err := saveMarker(in.StateDir, Marker{From: in.Version, To: parsed.Version, StartedAt: in.now().UTC()}); err != nil {
		_ = os.Remove(next)
		return fmt.Errorf("record the update: %w", err)
	}
	if err := swap(in.Binary, next); err != nil {
		clearMarker(in.StateDir)
		_ = os.Remove(next)
		return fmt.Errorf("swap in version %s: %w", parsed.Version, err)
	}
	return nil
}

func (in Installer) download(ctx context.Context, source, target string, file release.File) error {
	// A file left from an earlier attempt (or put there by someone) is removed, and the new one must not exist:
	// the download is never written through a link into another file.
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove the old download file: %w", err)
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return fmt.Errorf("create the download file: %w", err)
	}
	hash := sha256.New()
	var written int64
	var copyErr error
	if in.Fetcher != nil {
		// The file is written by this process, into a place only it can write: the program that downloaded it never has a way
		// to change it after it was checked. At most one byte more than the manifest says is taken, so that a longer file is seen.
		counter := &countingWriter{w: io.MultiWriter(out, hash)}
		copyErr = in.Fetcher.Fetch(ctx, source, in.Mode, file.Size+1, counter)
		written = counter.n
	} else {
		client := in.Client
		if client == nil {
			client = &http.Client{Timeout: 10 * time.Minute}
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if err != nil {
			_ = out.Close()
			return fmt.Errorf("download request: %w", err)
		}
		response, err := client.Do(request)
		if err != nil {
			_ = out.Close()
			return fmt.Errorf("download: %w", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			_ = out.Close()
			return fmt.Errorf("download: HTTP %d", response.StatusCode)
		}
		written, copyErr = io.Copy(io.MultiWriter(out, hash), io.LimitReader(response.Body, file.Size+1))
	}
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("download: %w", copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("write the download file: %w", closeErr)
	}
	if written != file.Size {
		return fmt.Errorf("download has %d bytes, the manifest says %d", written, file.Size)
	}
	if sum := hex.EncodeToString(hash.Sum(nil)); sum != file.SHA256 {
		return errors.New("the download does not match the SHA-256 in the signed manifest")
	}
	if err := os.Chmod(target, 0o755); err != nil {
		return fmt.Errorf("make the download executable: %w", err)
	}
	return nil
}

// countingWriter counts what is written through it.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// swap moves the running binary to .prev and the new one in its place. Renaming a running
// executable works on Linux, macOS and Windows (it cannot be deleted on Windows, but it can be
// renamed).
func swap(binary, next string) error {
	prev := binary + ".prev"
	_ = os.Remove(prev)
	if err := os.Rename(binary, prev); err != nil {
		return fmt.Errorf("move the old binary aside: %w", err)
	}
	if err := os.Rename(next, binary); err != nil {
		_ = os.Rename(prev, binary)
		return fmt.Errorf("put the new binary in place: %w", err)
	}
	return nil
}

// rollback puts the previous binary back; the failed one is kept as .failed for inspection.
func rollback(binary string) error {
	prev := binary + ".prev"
	if _, err := os.Stat(prev); err != nil {
		return fmt.Errorf("no previous binary to roll back to: %w", err)
	}
	failed := binary + ".failed"
	_ = os.Remove(failed)
	if err := os.Rename(binary, failed); err != nil {
		return fmt.Errorf("move the failed binary aside: %w", err)
	}
	if err := os.Rename(prev, binary); err != nil {
		_ = os.Rename(failed, binary)
		return fmt.Errorf("restore the previous binary: %w", err)
	}
	return nil
}

// State is what Startup found.
type State struct {
	// Pending: this is a new version that must authenticate before Deadline (then Confirm).
	Pending bool
	// Outcome to report once connected (rollback or failure seen by the old version).
	Outcome *Outcome
}

// Startup runs before the agent starts. It counts starts of a new version and rolls back after
// MaxAttempts (returning ErrRestart; the running agent enforces Deadline), and turns an update the old version is still
// running after into an outcome to report.
func Startup(stateDir, binary, version string) (State, error) {
	marker, err := loadMarker(stateDir)
	if err != nil {
		// A damaged marker must not keep the agent from starting: forget the update, but say so.
		logging.LogError(fmt.Errorf("ignoring the update marker: %w", err))
		clearMarker(stateDir)
		return State{}, nil
	}
	if marker == nil {
		return State{}, nil
	}
	if version == marker.To && !marker.RolledBack {
		marker.Attempts++
		if marker.Attempts > MaxAttempts {
			reason := fmt.Sprintf("version %s did not connect to the platform after %d starts", marker.To, marker.Attempts-1)
			return State{}, RollBack(stateDir, binary, reason)
		}
		if err := saveMarker(stateDir, *marker); err != nil {
			return State{}, fmt.Errorf("count the start of version %s: %w", marker.To, err)
		}
		return State{Pending: true}, nil
	}
	// The old version runs: it was rolled back, or the new one never started.
	outcome := &Outcome{Version: marker.To, State: "rolled_back", Detail: marker.Reason}
	if !marker.RolledBack {
		outcome.State, outcome.Detail = "failed", fmt.Sprintf("version %s was installed but %s is running", marker.To, version)
	}
	_ = os.Remove(binary + ".new")
	clearMarker(stateDir)
	return State{Outcome: outcome}, nil
}

// RollBack restores the previous binary and returns ErrRestart (or the reason it could not).
func RollBack(stateDir, binary, reason string) error {
	marker, _ := loadMarker(stateDir)
	if marker == nil {
		return errors.New("no update in progress")
	}
	if err := rollback(binary); err != nil {
		clearMarker(stateDir)
		return fmt.Errorf("%s; rollback failed: %w", reason, err)
	}
	marker.RolledBack, marker.Reason = true, reason
	if err := saveMarker(stateDir, *marker); err != nil {
		return fmt.Errorf("%s; rolled back, but recording it failed: %w", reason, err)
	}
	return ErrRestart
}

// Confirm completes the update once the new version authenticated with the platform.
func Confirm(stateDir, binary string) *Outcome {
	marker, _ := loadMarker(stateDir)
	clearMarker(stateDir)
	_ = os.Remove(binary + ".prev")
	_ = os.Remove(binary + ".failed")
	if marker == nil {
		return nil
	}
	return &Outcome{Version: marker.To, State: "installed"}
}
