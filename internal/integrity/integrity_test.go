package integrity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type memFiles map[string][]byte

func (m memFiles) ReadFile(name string) ([]byte, error) {
	if data, ok := m[name]; ok {
		return data, nil
	}
	return nil, os.ErrNotExist
}

func (m memFiles) WriteFile(name string, data []byte) error {
	m[name] = append([]byte(nil), data...)
	return nil
}

type fakeProbe struct {
	prints   []Fingerprint
	printErr error
	problems []Problem
	probErr  error
}

func (f *fakeProbe) Fingerprints(string) ([]Fingerprint, error) { return f.prints, f.printErr }
func (f *fakeProbe) Problems(string) ([]Problem, error)         { return f.problems, f.probErr }

func unit(hash string) Fingerprint {
	return Fingerprint{Label: "unit", Kind: KindService, Hash: hash, What: "The systemd unit"}
}

func newChecker(t *testing.T, files memFiles, probe Probe, version string) *Checker {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, "agent")
	if err := os.WriteFile(binary, []byte("binary one"), 0o755); err != nil {
		t.Fatal(err)
	}
	// No state directory files: the platform-neutral checks see nothing to complain about.
	return &Checker{Files: files, Binary: binary, Version: version, StateDir: filepath.Join(dir, "state"), Probe: probe}
}

func actions(alerts []Alert) []string {
	out := make([]string, 0, len(alerts))
	for _, alert := range alerts {
		out = append(out, alert.Action)
	}
	return out
}

func TestFirstStartAndNewVersionStartFromWhatIsThere(t *testing.T) {
	files := memFiles{}
	probe := &fakeProbe{prints: []Fingerprint{unit("a")}}
	checker := newChecker(t, files, probe, "0.5.4")
	alerts, err := checker.Check(true)
	if err != nil || len(alerts) != 0 {
		t.Fatalf("first start: %v %v", alerts, err)
	}
	// A new version rewrites the unit and the binary: that is an update, not a change.
	probe.prints = []Fingerprint{unit("b")}
	if err := os.WriteFile(checker.Binary, []byte("binary two"), 0o755); err != nil {
		t.Fatal(err)
	}
	checker.Version = "0.5.5"
	alerts, err = checker.Check(true)
	if err != nil || len(alerts) != 0 {
		t.Fatalf("new version: %v %v", alerts, err)
	}
}

func TestChangeIsReportedOnceAndRestoredWhenPutBack(t *testing.T) {
	files := memFiles{}
	probe := &fakeProbe{prints: []Fingerprint{unit("a")}}
	checker := newChecker(t, files, probe, "0.5.4")
	if _, err := checker.Check(true); err != nil {
		t.Fatal(err)
	}

	probe.prints = []Fingerprint{unit("evil")}
	alerts, _ := checker.Check(false)
	if got := actions(alerts); len(got) != 1 || got[0] != ActionServiceChanged || alerts[0].Severity != "error" {
		t.Fatalf("changed unit: %v", alerts)
	}
	if again, _ := checker.Check(false); len(again) != 0 {
		t.Fatalf("the same change must not be reported twice: %v", again)
	}
	// Changed again: a new hash is a new report.
	probe.prints = []Fingerprint{unit("evil2")}
	if more, _ := checker.Check(false); len(more) != 1 {
		t.Fatalf("a different change is reported: %v", more)
	}
	probe.prints = []Fingerprint{unit("a")}
	restored, _ := checker.Check(false)
	if got := actions(restored); len(got) != 1 || got[0] != ActionRestored {
		t.Fatalf("restored: %v", restored)
	}
	if again, _ := checker.Check(false); len(again) != 0 {
		t.Fatalf("nothing more after restored: %v", again)
	}
}

func TestChangeBeforeARestartIsReportedAtStartAndThenAccepted(t *testing.T) {
	files := memFiles{}
	probe := &fakeProbe{prints: []Fingerprint{unit("a")}}
	checker := newChecker(t, files, probe, "0.5.4")
	if _, err := checker.Check(true); err != nil {
		t.Fatal(err)
	}
	probe.prints = []Fingerprint{unit("b")}
	alerts, _ := checker.Check(true)
	if len(alerts) != 1 || alerts[0].Fields["atStart"] != true {
		t.Fatalf("a change seen at start is reported: %v", alerts)
	}
	if again, _ := checker.Check(true); len(again) != 0 {
		t.Fatalf("accepted after the report: %v", again)
	}
}

func TestBinaryReplacedWhileRunningIsAnError(t *testing.T) {
	files := memFiles{}
	checker := newChecker(t, files, nil, "0.5.4")
	if _, err := checker.Check(true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checker.Binary, []byte("a different program"), 0o755); err != nil {
		t.Fatal(err)
	}
	alerts, _ := checker.Check(false)
	if len(alerts) != 1 || alerts[0].Action != ActionBinaryChanged || alerts[0].Severity != "error" {
		t.Fatalf("binary replaced: %v", alerts)
	}
	if strings.Contains(alerts[0].Message, "different program") {
		t.Fatal("the message must not contain file contents")
	}
}

func TestDevelopmentBuildsDoNotFollowTheBinary(t *testing.T) {
	files := memFiles{}
	checker := newChecker(t, files, nil, "0.3.0-dev")
	if _, err := checker.Check(true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checker.Binary, []byte("rebuilt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if alerts, _ := checker.Check(false); len(alerts) != 0 {
		t.Fatalf("a dev build is rebuilt all the time: %v", alerts)
	}
}

func TestMissingDropInIsReportedButUnreadableIsNot(t *testing.T) {
	files := memFiles{}
	dropin := Fingerprint{Label: "dropin/override.conf", Kind: KindService, Hash: "x", What: "A drop-in"}
	probe := &fakeProbe{prints: []Fingerprint{unit("a"), dropin}}
	checker := newChecker(t, files, probe, "0.5.4")
	if _, err := checker.Check(true); err != nil {
		t.Fatal(err)
	}
	// The drop-in disappears while the probe works: a change.
	probe.prints = []Fingerprint{unit("a")}
	alerts, _ := checker.Check(false)
	if len(alerts) != 1 || !strings.Contains(alerts[0].Message, "gone") {
		t.Fatalf("a removed part: %v", alerts)
	}
	// The probe cannot read anything: nothing is said about what is missing.
	files2 := memFiles{}
	probe2 := &fakeProbe{prints: []Fingerprint{unit("a"), dropin}}
	checker2 := newChecker(t, files2, probe2, "0.5.4")
	if _, err := checker2.Check(true); err != nil {
		t.Fatal(err)
	}
	probe2.prints, probe2.printErr = nil, errors.New("permission denied")
	alerts, err := checker2.Check(false)
	if len(alerts) != 0 || err == nil {
		t.Fatalf("an unreadable service definition is an error, not a change: %v %v", alerts, err)
	}
}

func TestFailedReadAtStartKeepsTheBaseline(t *testing.T) {
	files := memFiles{}
	probe := &fakeProbe{prints: []Fingerprint{unit("a")}}
	checker := newChecker(t, files, probe, "0.5.4")
	if _, err := checker.Check(true); err != nil {
		t.Fatal(err)
	}
	probe.prints, probe.printErr = nil, errors.New("systemd is not reachable")
	if _, err := checker.Check(true); err == nil {
		t.Fatal("expected the read error")
	}
	// Back to normal with the unit changed: the old baseline was kept, so it is seen.
	probe.prints, probe.printErr = []Fingerprint{unit("changed")}, nil
	alerts, _ := checker.Check(true)
	if len(alerts) != 1 {
		t.Fatalf("the baseline survived a failed read: %v", alerts)
	}
}

func TestProblemsAreReportedWhenTheyAppearAndWhenTheyAreGone(t *testing.T) {
	files := memFiles{}
	probe := &fakeProbe{}
	checker := newChecker(t, files, probe, "0.5.4")
	if alerts, _ := checker.Check(true); len(alerts) != 0 {
		t.Fatalf("clean start: %v", alerts)
	}
	probe.problems = []Problem{{Key: "state:acl", Message: "Everyone can read the state directory"}}
	alerts, _ := checker.Check(false)
	if len(alerts) != 1 || alerts[0].Action != ActionPermissions || alerts[0].Severity != "error" {
		t.Fatalf("new problem: %v", alerts)
	}
	if again, _ := checker.Check(false); len(again) != 0 {
		t.Fatalf("reported once: %v", again)
	}
	// A restart does not report the same problem again.
	if again, _ := checker.Check(true); len(again) != 0 {
		t.Fatalf("a restart keeps what was reported: %v", again)
	}
	probe.problems = nil
	alerts, _ = checker.Check(false)
	if len(alerts) != 1 || alerts[0].Action != ActionRestored {
		t.Fatalf("fixed: %v", alerts)
	}
}

func TestAProblemThatCannotBeCheckedIsNotReportedAsFixed(t *testing.T) {
	files := memFiles{}
	probe := &fakeProbe{problems: []Problem{{Key: "k", Message: "m"}}}
	checker := newChecker(t, files, probe, "0.5.4")
	if _, err := checker.Check(true); err != nil {
		t.Fatal(err)
	}
	probe.problems, probe.probErr = nil, errors.New("access denied")
	if alerts, _ := checker.Check(false); len(alerts) != 0 {
		t.Fatalf("unknown is not fixed: %v", alerts)
	}
	probe.probErr = nil
	alerts, _ := checker.Check(false)
	if len(alerts) != 1 || alerts[0].Action != ActionRestored {
		t.Fatalf("fixed once it can be read: %v", alerts)
	}
}

func TestDamagedBaselineStartsOver(t *testing.T) {
	files := memFiles{BaselineFile: []byte("{not json")}
	checker := newChecker(t, files, &fakeProbe{prints: []Fingerprint{unit("a")}}, "0.5.4")
	if alerts, err := checker.Check(true); err != nil || len(alerts) != 0 {
		t.Fatalf("damaged baseline: %v %v", alerts, err)
	}
}

func TestBaselineHoldsOnlyHashesAndKeys(t *testing.T) {
	files := memFiles{}
	checker := newChecker(t, files, &fakeProbe{prints: []Fingerprint{unit("abc")}}, "0.5.4")
	if _, err := checker.Check(true); err != nil {
		t.Fatal(err)
	}
	stored := string(files[BaselineFile])
	if strings.Contains(stored, checker.Binary) {
		t.Fatalf("the baseline must not hold paths: %s", stored)
	}
}

func TestForgetRemovesTheBaseline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, BaselineFile)
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	Forget(dir)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("baseline still there: %v", err)
	}
}

func TestIsRelease(t *testing.T) {
	for version, want := range map[string]bool{"0.5.4": true, "v1.2.3": true, "0.3.0-dev": false, "": false, "dev": false} {
		if got := IsRelease(version); got != want {
			t.Errorf("IsRelease(%q) = %v", version, got)
		}
	}
}
