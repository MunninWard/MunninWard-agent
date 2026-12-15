// Package watch lists what keeps a machine under someone's control after a restart and what decides
// how it behaves: services, scheduled jobs, autostart entries and a short list of configuration
// files. The platform compares each list with the one before and raises an alarm for a difference.
//
// Nothing here reads the content of a file into the snapshot: a file is a SHA-256 and a few
// attributes. The command of an autostart entry is kept (so that a person can judge it) but with
// credentials masked and bounded in length. Nothing here logs a path, a command or an account.
package watch

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// What an entry is.
const (
	KindFile      = "file"      // a configuration file the machine's behaviour depends on
	KindService   = "service"   // a service or driver that starts with the system
	KindScheduled = "scheduled" // a cron job, timer or scheduled task
	KindAutostart = "autostart" // something that starts when someone signs in
)

const (
	// MaxEntries bounds a snapshot: more than this is a sign that something is wrong with the list.
	MaxEntries = 2000
	// MaxFileBytes is the largest file that is hashed.
	MaxFileBytes = 10 << 20
	maxText      = 256
	// Well below the gateway's message limit (1 MiB), also once quoted inside the message.
	maxBytes = 640 << 10
	// MaxExtraPaths is how many paths the administrator may add.
	MaxExtraPaths = 50
	maxPathLen    = 300
	// perDir bounds how many files of one directory are listed.
	perDir = 500
)

// Notes an entry can carry instead of a hash.
const (
	NoteTooLarge   = "too_large"
	NoteUnreadable = "unreadable"
)

// Entry is one thing that persists. Two snapshots differ in an entry when its Hash, Detail, Owner or
// Mode differ; Size is for display.
type Entry struct {
	Kind string `json:"kind"`
	// Key says what it is: a path, or a name with its kind in front ("service:sshd").
	Key string `json:"key"`
	// Hash is the SHA-256 (hex) of the file, or of the definition of a service or a task.
	Hash string `json:"hash,omitempty"`
	// Detail is what it runs, masked and bounded ("/usr/sbin/sshd -D; user root").
	Detail string `json:"detail,omitempty"`
	// Owner is "uid:gid" on Unix and empty on Windows.
	Owner string `json:"owner,omitempty"`
	// Mode is the permission bits in octal ("0644"), empty on Windows.
	Mode string `json:"mode,omitempty"`
	Size int64  `json:"size,omitempty"`
	Note string `json:"note,omitempty"`
}

// Snapshot is everything that was listed at one moment.
type Snapshot struct {
	Entries []Entry `json:"entries"`
	// Complete is false when something could not be listed: the platform then never takes a missing
	// entry for a removed one.
	Complete bool `json:"complete"`
	// Problems names what could not be read, never a path or a name.
	Problems []string `json:"problems,omitempty"`
}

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

// Add puts an entry in the snapshot.
func (s *Snapshot) Add(entry Entry) { s.Entries = append(s.Entries, entry) }

// New starts a snapshot that is complete until something says otherwise.
func New() Snapshot { return Snapshot{Complete: true} }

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
	seen := map[string]bool{}
	for _, entry := range snapshot.Entries {
		entry.Kind = clipTo(entry.Kind, 20)
		entry.Key = clip(entry.Key)
		// Collectors mask what they read; doing it again here makes sure no collector can forget.
		entry.Detail = MaskCommand(entry.Detail)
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

func clip(text string) string { return clipTo(text, maxText) }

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

// HashBytes is the SHA-256 of content, in hex.
func HashBytes(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// HashFile hashes a file. A file above limit is not read: its Note says so.
func HashFile(path string, limit int64) (hash string, size int64, note string, err error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", 0, "", err
	}
	if !info.Mode().IsRegular() {
		return "", 0, "", errors.New("not a regular file")
	}
	if info.Size() > limit {
		return "", info.Size(), NoteTooLarge, nil
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, limit+1))
	if err != nil {
		return "", 0, "", err
	}
	if n > limit {
		return "", n, NoteTooLarge, nil
	}
	return hex.EncodeToString(h.Sum(nil)), n, "", nil
}

var (
	urlLogin = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+(:[^/\s@]*)?@`)
	// password=abc, --token abc, -password:abc, SECRET_KEY=abc, api-key=abc
	secretWord = regexp.MustCompile(`(?i)((?:^|[\s;&|"'(,-])(?:[a-z0-9_.-]*(?:password|passwd|pwd|secret|token|apikey|api-key|api_key|auth|credential|private[-_]?key)[a-z0-9_.-]*))(\s*[=:]\s*|\s+)("[^"]*"|'[^']*'|[^\s;&|]+)`)
	// Authorization: Bearer abc (the scheme is followed by the secret)
	authHeader = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*)(?:(?:basic|bearer|token|digest)\s+)?[^\s"';&|]+`)
	// sshpass -p abc, mysql -pabc, curl -u user:abc
	secretFlag = regexp.MustCompile(`(?i)(sshpass\s+-p\s*|mysql\w*\s+(?:\S+\s+)*-p|curl\s+(?:\S+\s+)*-u\s+)("[^"]*"|'[^']*'|[^\s;&|]+)`)
)

// MaskCommand hides credentials in a command line (a password in an address, after a word such as
// password or token, after -p of a few well known programs) and bounds its length. It is
// deliberately generous: an alarm that shows "***" is better than one that shows a secret.
func MaskCommand(command string) string {
	command = urlLogin.ReplaceAllString(command, "${1}***@")
	command = authHeader.ReplaceAllString(command, "${1}***")
	command = secretWord.ReplaceAllString(command, "${1}${2}***")
	command = secretFlag.ReplaceAllString(command, "${1}***")
	return clip(command)
}

// ValidPath reports whether the administrator's path can be watched: absolute, clean, no wildcards.
func ValidPath(path string) bool {
	if path == "" || len(path) > maxPathLen || strings.ContainsAny(path, "\x00*?[]") {
		return false
	}
	if !filepath.IsAbs(path) && !(len(path) > 2 && path[1] == ':' && (path[2] == '\\' || path[2] == '/')) {
		return false
	}
	for _, part := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return false
		}
	}
	return true
}

// AddPaths adds the files the administrator asked to watch. A path that is not valid, or beyond
// the limit, is noted as a problem without its name.
func AddPaths(s *Snapshot, paths []string) {
	added := 0
	for _, path := range paths {
		if !ValidPath(path) {
			s.Note("invalid_watch_path")
			continue
		}
		if added >= MaxExtraPaths {
			s.Note("too_many_watch_paths")
			break
		}
		added++
		AddFile(s, KindFile, path, path)
	}
}

// AddFile lists a file if it exists. A file that cannot be read is listed with a note, so that a
// change from readable to unreadable (or back) is seen.
func AddFile(s *Snapshot, kind, key, path string) {
	info, err := os.Stat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.Note(NoteUnreadable)
		}
		return
	}
	if !info.Mode().IsRegular() {
		return
	}
	entry := Entry{Kind: kind, Key: key, Owner: ownerOf(info), Mode: modeOf(info)}
	hash, size, note, err := HashFile(path, MaxFileBytes)
	switch {
	case err != nil:
		entry.Note = NoteUnreadable
		s.Note(NoteUnreadable)
	default:
		entry.Hash, entry.Size, entry.Note = hash, size, note
	}
	s.Add(entry)
}

// AddDir lists the regular files directly in a directory (not below it).
func AddDir(s *Snapshot, kind, keyPrefix, dir string) {
	names, ok := listDir(s, dir)
	if !ok {
		return
	}
	for _, name := range names {
		AddFile(s, kind, keyPrefix+name, filepath.Join(dir, name))
	}
}

// listDir returns the sorted names in a directory, at most perDir. A directory that does not exist
// is not a problem; one that cannot be read is.
func listDir(s *Snapshot, dir string) ([]string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.Note(NoteUnreadable)
		}
		return nil, false
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	if len(names) > perDir {
		names = names[:perDir]
		s.Note("directory_truncated")
	}
	return names, true
}

// ListDir is listDir for the platforms' collectors.
func ListDir(s *Snapshot, dir string) ([]string, bool) { return listDir(s, dir) }
