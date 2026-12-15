// Package exposure lists what a machine offers to the network and what is installed on it: the
// ports something listens on (with the program that owns each) and the installed packages with their
// versions. The platform compares each list with the one before, and matches the packages against
// public vulnerability data on the server, so nothing about the machine leaves it from here.
//
// Nothing here reads the content of a file, and no command line is kept: a program is its name and
// the path of its executable. Nothing here logs a port, a program, a path or a package.
package exposure

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// What an entry is.
const (
	KindPort    = "port"    // something listens on the network
	KindPackage = "package" // an installed package or program
)

// Where a port listens.
const (
	ScopeAll   = "all"   // on every address or on one that others can reach
	ScopeLocal = "local" // only on loopback
)

const (
	// MaxEntries bounds a snapshot: more than this is a sign that something is wrong with the list.
	MaxEntries = 8000
	maxText    = 200
	// Well below the gateway's message limit (1 MiB), also once quoted inside the message.
	maxBytes = 640 << 10
	// EphemeralFrom is the first port number that is treated as one a program was given at random.
	EphemeralFrom = 32768
)

// Entry is one open port or one installed package. Two snapshots differ in an entry when its
// Version, Detail or Path differ.
type Entry struct {
	Kind string `json:"kind"`
	// Key says what it is: "tcp:all:22" for a port, "dpkg:openssl:amd64" for a package.
	Key string `json:"key"`
	// Version is the installed version of a package.
	Version string `json:"version,omitempty"`
	// Source is the package this one was built from ("openssl", or "openssl (3.0.11-1)" when its version
	// differs). Vulnerability data is kept per source package, so the platform needs it to match.
	Source string `json:"source,omitempty"`
	// Detail is the name of the program that owns a port.
	Detail string `json:"detail,omitempty"`
	// Path is the executable of the program that owns a port.
	Path string `json:"path,omitempty"`
	Note string `json:"note,omitempty"`
}

// System says what the machine runs, which decides what its packages can be matched against.
type System struct {
	// ID is the lower case id of the system: "debian", "ubuntu", "alpine", "windows", "macos".
	ID string `json:"id"`
	// Version is its release ("12", "22.04", "3.19").
	Version string `json:"version,omitempty"`
}

// Snapshot is everything that was listed at one moment.
type Snapshot struct {
	Entries []Entry `json:"entries"`
	System  *System `json:"system,omitempty"`
	// Complete is false when something could not be listed: the platform then never takes a missing
	// entry for a removed one.
	Complete bool `json:"complete"`
	// Problems names what could not be read, never a path or a name.
	Problems []string `json:"problems,omitempty"`
}

// New starts a snapshot that is complete until something says otherwise.
func New() Snapshot { return Snapshot{Complete: true} }

// Add puts an entry in the snapshot.
func (s *Snapshot) Add(entry Entry) { s.Entries = append(s.Entries, entry) }

// Incomplete marks the snapshot as partial and says why.
func (s *Snapshot) Incomplete(problem string) {
	s.Complete = false
	s.Note(problem)
}

// Note names something that could not be read without making the whole snapshot incomplete.
func (s *Snapshot) Note(problem string) {
	if !slices.Contains(s.Problems, problem) {
		s.Problems = append(s.Problems, problem)
	}
}

// Encode puts the snapshot in its one canonical form (sorted, deduplicated and bounded) and returns
// it as JSON with its SHA-256, so two listings of the same machine give the same hash.
func Encode(snapshot Snapshot) (data []byte, hash string, err error) {
	normalized := normalize(snapshot)
	for {
		data, err = json.Marshal(normalized)
		if err != nil {
			return nil, "", fmt.Errorf("encode the snapshot: %w", err)
		}
		if len(data) <= maxBytes || len(normalized.Entries) == 0 {
			break
		}
		normalized.Entries = normalized.Entries[:len(normalized.Entries)*3/4]
		normalized.Incomplete("too_large")
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

func normalize(snapshot Snapshot) Snapshot {
	out := Snapshot{Complete: snapshot.Complete, Problems: slices.Clone(snapshot.Problems)}
	if snapshot.System != nil {
		system := System{ID: strings.ToLower(clipTo(snapshot.System.ID, 30)), Version: clipTo(snapshot.System.Version, 30)}
		if system.ID != "" {
			out.System = &system
		}
	}
	seen := map[string]bool{}
	for _, entry := range snapshot.Entries {
		entry.Kind = clipTo(entry.Kind, 20)
		entry.Key = clipTo(entry.Key, maxText)
		entry.Version = clipTo(entry.Version, 80)
		entry.Source = clipTo(entry.Source, 120)
		entry.Detail = clipTo(entry.Detail, 80)
		entry.Path = clipTo(entry.Path, maxText)
		entry.Note = clipTo(entry.Note, 40)
		if entry.Key == "" || entry.Kind == "" {
			continue
		}
		id := entry.Kind + "\x00" + entry.Key
		if seen[id] {
			continue
		}
		seen[id] = true
		out.Entries = append(out.Entries, entry)
	}
	slices.SortFunc(out.Entries, func(a, b Entry) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	if len(out.Entries) > MaxEntries {
		out.Entries = out.Entries[:MaxEntries]
		out.Incomplete("too_many_entries")
	}
	slices.Sort(out.Problems)
	return out
}

// clipTo cuts text to at most limit characters and drops control characters.
func clipTo(text string, limit int) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	text = strings.TrimSpace(text)
	runes := []rune(text)
	if len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return text
}
