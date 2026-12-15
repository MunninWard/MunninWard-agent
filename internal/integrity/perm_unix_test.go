//go:build !windows

package integrity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func keys(problems []Problem) string {
	parts := make([]string, 0, len(problems))
	for _, problem := range problems {
		parts = append(parts, problem.Key)
	}
	return strings.Join(parts, ",")
}

func TestCleanInstallHasNoProblems(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{state, bin} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range secretFiles {
		if err := os.WriteFile(filepath.Join(state, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(bin, "agent")
	if err := os.WriteFile(binary, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	problems, err := unixProblems(binary, state, os.Geteuid())
	if err != nil || len(problems) != 0 {
		t.Fatalf("a clean install: %v %v", problems, err)
	}
}

func TestOpenKeyAndDirectoriesAreProblems(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{state, bin} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(state, "agent.key")
	if err := os.WriteFile(key, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(bin, "agent")
	if err := os.WriteFile(binary, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	// chmod is not changed by the umask, unlike the creation modes above.
	for path, mode := range map[string]os.FileMode{key: 0o644, state: 0o750, binary: 0o775, bin: 0o777} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	problems, err := unixProblems(binary, state, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	got := keys(problems)
	for _, want := range []string{"file:agent.key:mode", "state:mode", "binary:mode", "binary-dir:mode"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	for _, problem := range problems {
		if strings.Contains(problem.Message, dir) {
			t.Errorf("the message names a path: %q", problem.Message)
		}
	}
}

func TestKeyThatIsALinkIsAProblem(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(state, "agent.key")); err != nil {
		t.Skip("links are not available here")
	}
	problems, _ := unixProblems("", state, os.Geteuid())
	if keys(problems) != "file:agent.key:link" {
		t.Fatalf("a link in place of the key: %v", problems)
	}
}

func TestOwnerRules(t *testing.T) {
	for _, tc := range []struct {
		owner, euid int
		trusted     bool
	}{{0, 0, true}, {0, 1000, true}, {1000, 1000, true}, {1001, 1000, false}, {1000, 0, false}} {
		if got := trustedOwner(tc.owner, tc.euid); got != tc.trusted {
			t.Errorf("trustedOwner(%d,%d) = %v", tc.owner, tc.euid, got)
		}
	}
}

func TestMissingFilesAreNotProblems(t *testing.T) {
	problems, err := unixProblems("/nonexistent/agent", "/nonexistent/state", os.Geteuid())
	if err != nil || len(problems) != 0 {
		t.Fatalf("nothing there: %v %v", problems, err)
	}
}
