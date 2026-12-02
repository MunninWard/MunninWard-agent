// Command release-manifest writes and signs the manifest of an agent release (used by CI).
//
//	go run ./cmd/release-manifest -keygen
//	    Print a new release key: the seed (CI secret AGENT_RELEASE_SIGNING_KEY) and the public
//	    key (repository variable AGENT_RELEASE_PUBLIC_KEY, built into agents).
//	AGENT_RELEASE_SIGNING_KEY=<seed> go run ./cmd/release-manifest -dir dist -version 0.3.0
//	    Hash every muninnward-agent-<os>-<arch>[.exe] in dist and write dist/manifest.json and
//	    dist/manifest.sig.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/internal/logging"
	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/internal/release"
)

func main() {
	defer logging.RecoverExit("release-manifest", 1)
	keygen := flag.Bool("keygen", false, "print a new release key pair")
	dir := flag.String("dir", "dist", "directory with the built binaries")
	version := flag.String("version", "", "release version (MAJOR.MINOR.PATCH)")
	flag.Parse()
	if err := run(*keygen, *dir, *version); err != nil {
		logging.LogError(err)
		os.Exit(1)
	}
}

func run(keygen bool, dir, version string) error {
	if keygen {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return fmt.Errorf("generate release key: %w", err)
		}
		fmt.Println("AGENT_RELEASE_SIGNING_KEY (secret) =", base64.StdEncoding.EncodeToString(private.Seed()))
		fmt.Println("AGENT_RELEASE_PUBLIC_KEY (public)  =", base64.RawURLEncoding.EncodeToString(public))
		return nil
	}
	if _, err := release.ParseVersion(version); err != nil {
		return fmt.Errorf("-version: %w", err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("AGENT_RELEASE_SIGNING_KEY")))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("AGENT_RELEASE_SIGNING_KEY must be the base64 32-byte seed")
	}
	manifest, err := Build(dir, version, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("build manifest: %w", err)
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	signature, err := release.Sign(seed, encoded)
	if err != nil {
		return fmt.Errorf("sign manifest: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), encoded, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.sig"), []byte(signature), 0o644); err != nil {
		return err
	}
	fmt.Printf("manifest for %s with %d binaries written\n", version, len(manifest.Files))
	return nil
}

// Build hashes the release binaries in dir (named muninnward-agent-<os>-<arch>[.exe]).
func Build(dir, version string, now time.Time) (release.Manifest, error) {
	manifest := release.Manifest{Version: version, ReleasedAt: now.Format(time.RFC3339), Files: map[string]release.File{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return manifest, err
	}
	for _, entry := range entries {
		name := entry.Name()
		platform, ok := strings.CutPrefix(strings.TrimSuffix(name, ".exe"), "muninnward-agent-")
		if !ok || entry.IsDir() {
			continue
		}
		goos, goarch, found := strings.Cut(platform, "-")
		if !found {
			continue
		}
		content, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return manifest, err
		}
		manifest.Files[goos+"/"+goarch] = release.File{Name: name, Size: int64(len(content)), SHA256: release.SHA256Hex(content)}
	}
	if len(manifest.Files) == 0 {
		return manifest, fmt.Errorf("no binaries named muninnward-agent-<os>-<arch> in %s", dir)
	}
	return manifest, nil
}
