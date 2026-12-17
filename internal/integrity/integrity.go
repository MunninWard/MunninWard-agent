// Package integrity lets the agent notice that it, or what keeps it running, was changed.
//
// It remembers a fingerprint (a SHA-256) of the agent's program file and of its service definition
// (the systemd unit and its drop-ins, the launchd plist, the Windows service configuration). A
// check compares them with what was seen when the agent last started: a difference is reported
// once as an event, and a "restored" event follows when it is put back. The permissions of the key
// and of the state directory are checked the same way: a problem is reported when it appears and
// again as restored when it is gone.
//
// A new version, a reinstall and a restart all start from what is on disk then (after reporting
// what differed at a restart of the same version), so an update the agent installed itself does
// not alarm. Nothing but fingerprints and short messages is stored or sent, never file contents.
//
// The limit: someone who is root (or SYSTEM) on the machine can change the agent, this check and
// the baseline together. It finds careless, half-finished and offline changes, not a skilled
// attacker who already controls the machine.
package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/MunninWard/MunninWard-agent/internal/release"
)

// BaselineFile is the baseline in the state directory.
const BaselineFile = "integrity.json"

// Event actions.
const (
	ActionBinaryChanged  = "agent.integrity.binary_changed"
	ActionServiceChanged = "agent.integrity.service_changed"
	ActionPermissions    = "agent.integrity.permissions_changed"
	ActionRestored       = "agent.integrity.restored"
)

// Kind says what a fingerprint covers.
const (
	KindBinary  = "binary"
	KindService = "service"
)

// BinaryLabel is the label of the program file's fingerprint.
const BinaryLabel = "binary"

// Fingerprint is the hash of something that must not change unnoticed.
type Fingerprint struct {
	// Label names it in the baseline ("binary", "unit", "dropin/override.conf", ...).
	Label string
	Kind  string
	Hash  string
	// What is shown to the person reading the alert, e.g. "The systemd unit".
	What string
}

// Problem is something wrong right now, such as a key file others can read.
type Problem struct {
	// Key identifies it (stable between checks).
	Key     string
	Message string
}

// Probe is what a platform adds: its service definition and its own permission rules. Each may
// return what it found together with an error for the part it could not read.
type Probe interface {
	Fingerprints(binary string) ([]Fingerprint, error)
	Problems(binary string) ([]Problem, error)
}

// Files is the state directory (identity.Store satisfies it).
type Files interface {
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte) error
}

// Alert is an event to record.
type Alert struct {
	Action   string
	Severity string
	Message  string
	Fields   map[string]any
}

type baseline struct {
	Version string `json:"version"`
	// Hashes are the fingerprints seen at the last start.
	Hashes map[string]string `json:"hashes"`
	// Reported: the hash already reported as a change, per label ("" = reported as missing).
	Reported map[string]string `json:"reported,omitempty"`
	// Problems already reported.
	Problems []string `json:"problems,omitempty"`
}

// Checker runs the checks. It is used from one goroutine.
type Checker struct {
	Files   Files
	Binary  string
	Version string
	// StateDir is where the key and the identity are.
	StateDir string
	// Probe is the platform's part; nil checks the program file and the key permissions only.
	Probe Probe
}

// HashFile returns the SHA-256 of a file, read as a stream.
func HashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// HashBytes is the SHA-256 of content in hex.
func HashBytes(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// IsRelease reports whether version is a published release (MAJOR.MINOR.PATCH). A development
// build changes with every compile, so its program file is not followed.
func IsRelease(version string) bool {
	_, err := release.ParseVersion(version)
	return err == nil
}

// Check runs one check. atStart is true for the first check of a run: what differs from the last
// run is reported and then accepted as the new baseline. Later checks keep the baseline, so a
// change is reported once, and a "restored" event follows when it is put back.
func (c *Checker) Check(atStart bool) ([]Alert, error) {
	current, probeErr := c.fingerprints()
	problems, problemErr := c.problems()
	stored := c.load()

	now := make(map[string]Fingerprint, len(current))
	hashes := make(map[string]string, len(current))
	for _, fp := range current {
		now[fp.Label] = fp
		hashes[fp.Label] = fp.Hash
	}

	next := baseline{Version: stored.Version, Hashes: stored.Hashes, Reported: stored.Reported}
	var alerts []Alert
	switch {
	case stored.Version != c.Version || stored.Hashes == nil:
		// The first start of this version (installed, updated or reinstalled): what is on disk now
		// is the starting point.
		next = baseline{Version: c.Version, Hashes: hashes}
	case atStart:
		alerts = diff(now, stored.Hashes, nil, probeErr == nil, true).alerts
		// What could not be read keeps its old hash, so a failed read does not erase the baseline.
		next = baseline{Version: c.Version, Hashes: keepUnread(hashes, stored.Hashes)}
	default:
		result := diff(now, stored.Hashes, stored.Reported, probeErr == nil, false)
		alerts, next.Reported = result.alerts, result.reported
	}

	problemAlerts, reported := compareProblems(problems, stored.Problems, problemErr == nil)
	alerts = append(alerts, problemAlerts...)
	next.Problems = reported

	if err := c.save(next); err != nil {
		return alerts, fmt.Errorf("save the integrity baseline: %w", err)
	}
	return alerts, errors.Join(probeErr, problemErr)
}

type diffResult struct {
	alerts   []Alert
	reported map[string]string
}

// diff compares what is there now with the baseline. complete says that every fingerprint could be
// read, so a label that is not there is really gone. At the start every difference is reported; later
// a difference is reported once per hash.
func diff(now map[string]Fingerprint, base, reported map[string]string, complete, atStart bool) diffResult {
	result := diffResult{reported: map[string]string{}}
	labels := map[string]bool{}
	for label := range now {
		labels[label] = true
	}
	for label := range base {
		labels[label] = true
	}
	order := make([]string, 0, len(labels))
	for label := range labels {
		order = append(order, label)
	}
	sort.Strings(order)

	for _, label := range order {
		fp, present := now[label]
		old, had := base[label]
		switch {
		case !present && !complete:
			// Could not be read: neither a change nor a repair.
			if value, ok := reported[label]; ok {
				result.reported[label] = value
			}
		case present && had && fp.Hash == old:
			if _, wasReported := reported[label]; wasReported {
				result.alerts = append(result.alerts, Alert{
					Action: ActionRestored, Severity: "info",
					Message: what(label, fp) + " is as it was again",
					Fields:  map[string]any{"label": label},
				})
			}
		default:
			hash := ""
			if present {
				hash = fp.Hash
			}
			if value, ok := reported[label]; ok && value == hash && !atStart {
				result.reported[label] = value
				continue
			}
			result.reported[label] = hash
			result.alerts = append(result.alerts, changeAlert(label, fp, present, had, atStart))
		}
	}
	return result
}

func changeAlert(label string, fp Fingerprint, present, had, atStart bool) Alert {
	kind := KindService
	if label == BinaryLabel {
		kind = KindBinary
	}
	if present {
		kind = fp.Kind
	}
	message := what(label, fp) + " changed since the agent last started"
	switch {
	case !present:
		message = what(label, fp) + " is gone"
	case !had:
		message = what(label, fp) + " is new since the agent last started"
	}
	action := ActionServiceChanged
	if kind == KindBinary {
		action = ActionBinaryChanged
	}
	return Alert{
		Action: action, Severity: "error", Message: message,
		Fields: map[string]any{"label": label, "atStart": atStart},
	}
}

func what(label string, fp Fingerprint) string {
	if fp.What != "" {
		return fp.What
	}
	if label == BinaryLabel {
		return "The agent's program file"
	}
	return "A part of the agent's service definition (" + label + ")"
}

func keepUnread(now, old map[string]string) map[string]string {
	merged := make(map[string]string, len(old)+len(now))
	for label, hash := range old {
		merged[label] = hash
	}
	for label, hash := range now {
		merged[label] = hash
	}
	return merged
}

// compareProblems reports the problems that are new and "restored" for those that are gone, and
// returns the keys to remember. complete is false when some check could not run.
func compareProblems(now []Problem, known []string, complete bool) ([]Alert, []string) {
	was := make(map[string]bool, len(known))
	for _, key := range known {
		was[key] = true
	}
	var alerts []Alert
	present := make(map[string]bool, len(now))
	keep := make([]string, 0, len(now))
	for _, problem := range now {
		present[problem.Key] = true
		keep = append(keep, problem.Key)
		if !was[problem.Key] {
			alerts = append(alerts, Alert{
				Action: ActionPermissions, Severity: "error",
				Message: "The agent's files are not protected as they should be: " + problem.Message,
				Fields:  map[string]any{"problem": problem.Key},
			})
		}
	}
	for _, key := range known {
		if present[key] {
			continue
		}
		if !complete {
			keep = append(keep, key)
			continue
		}
		alerts = append(alerts, Alert{
			Action: ActionRestored, Severity: "info",
			Message: "The agent's file protection is as it should be again",
			Fields:  map[string]any{"problem": key},
		})
	}
	sort.Strings(keep)
	return alerts, keep
}

// fingerprints collects the program file's and the platform's.
func (c *Checker) fingerprints() ([]Fingerprint, error) {
	var found []Fingerprint
	var errs []error
	if c.Binary != "" && IsRelease(c.Version) {
		hash, err := HashFile(c.Binary)
		if err != nil {
			errs = append(errs, fmt.Errorf("hash the program file: %w", err))
		} else {
			found = append(found, Fingerprint{Label: BinaryLabel, Kind: KindBinary, Hash: hash, What: "The agent's program file"})
		}
	}
	if c.Probe != nil {
		more, err := c.Probe.Fingerprints(c.Binary)
		if err != nil {
			errs = append(errs, err)
		}
		found = append(found, more...)
	}
	return found, errors.Join(errs...)
}

func (c *Checker) problems() ([]Problem, error) {
	found, err := commonProblems(c.Binary, c.StateDir)
	errs := []error{err}
	if c.Probe != nil {
		more, probeErr := c.Probe.Problems(c.Binary)
		errs = append(errs, probeErr)
		found = append(found, more...)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Key < found[j].Key })
	return found, errors.Join(errs...)
}

func (c *Checker) load() baseline {
	raw, err := c.Files.ReadFile(BaselineFile)
	if err != nil {
		return baseline{}
	}
	var stored baseline
	if json.Unmarshal(raw, &stored) != nil {
		return baseline{}
	}
	return stored
}

func (c *Checker) save(b baseline) error {
	encoded, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return c.Files.WriteFile(BaselineFile, encoded)
}

// RecordedVersion is the agent version the baseline was written by ("" when there is none). It tells
// an installer which generation of the agent is on the machine, before the new program file is put in place.
func RecordedVersion(files Files) string {
	raw, err := files.ReadFile(BaselineFile)
	if err != nil {
		return ""
	}
	var stored baseline
	if json.Unmarshal(raw, &stored) != nil {
		return ""
	}
	return stored.Version
}

// Forget removes the baseline (an install or pairing starts over).
func Forget(stateDir string) {
	_ = os.Remove(filepath.Join(stateDir, BaselineFile))
}
