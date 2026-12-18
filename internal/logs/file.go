package logs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/logging"

	"fmt"
)

const (
	// MaxLineBytes: a longer line is sent in pieces of this size.
	MaxLineBytes = 16 * 1024
	// headBytes identify a file across restarts (a new file after rotation has another head).
	headBytes   = 128
	readChunk   = 256 * 1024
	maxFiles    = 64
	defaultPoll = time.Second
)

// fileMark is how far a file was read, and the hash of its first bytes when it was first seen.
type fileMark struct {
	Offset  int64  `json:"offset"`
	HeadLen int    `json:"headLen"`
	Head    string `json:"head"`
}

// FileSource follows log files matching a path or glob pattern (like tail -F). A file seen for
// the first time is read from its end (no history flood). Truncation and rotation are noticed
// by the size and by the hash of the file's first bytes, and the file is then read from the
// start. Lines still being written (no newline yet) wait for the next poll.
type FileSource struct {
	Pattern  string
	Origin   string // e.g. file:/var/log/app.log or syslog
	State    *StateStore
	Poll     time.Duration
	Severity func(line string) string

	refusedMu sync.Mutex
	refused   map[string]bool
}

func (f *FileSource) Name() string { return f.Origin }

// refuse notes once that a file is never followed (see Forbidden).
func (f *FileSource) refuse(path string) {
	f.refusedMu.Lock()
	defer f.refusedMu.Unlock()
	if f.refused == nil {
		f.refused = map[string]bool{}
	}
	if f.refused[path] {
		return
	}
	f.refused[path] = true
	logging.Logger().Warn("a log source may not follow this file; it is left out", "file", path)
}

func (f *FileSource) key(path string) string { return "file:" + path }

func headHash(file *os.File, size int64) (string, int, error) {
	n := int(min(size, headBytes))
	buf := make([]byte, n)
	if _, err := file.ReadAt(buf, 0); err != nil && !errors.Is(err, io.EOF) {
		return "", 0, err
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:8]), n, nil
}

func (f *FileSource) Run(ctx context.Context, emit func(Event)) error {
	poll := f.Poll
	if poll <= 0 {
		poll = defaultPoll
	}
	severity := f.Severity
	if severity == nil {
		severity = GuessSeverity
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		matches, err := filepath.Glob(f.Pattern)
		if err != nil {
			return fmt.Errorf("file pattern %q: %w", f.Pattern, err)
		}
		sort.Strings(matches)
		if len(matches) > maxFiles {
			matches = matches[:maxFiles]
		}
		for _, path := range matches {
			if Forbidden(path) {
				f.refuse(path)
				continue
			}
			if err := f.follow(path, emit, severity); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("follow %s: %w", path, err)
			}
		}
		if err := f.State.Save(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// follow reads the new complete lines of one file.
func (f *FileSource) follow(path string, emit func(Event), severity func(string) string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return err
	}
	size := info.Size()

	var mark fileMark
	known := f.State.Get(f.key(path), &mark)
	if !known {
		head, n, err := headHash(file, size)
		if err != nil {
			return err
		}
		f.State.Set(f.key(path), fileMark{Offset: size, HeadLen: n, Head: head})
		return nil
	}
	// Rotated (another file under the name) or truncated: read the new content from the start.
	rotated := size < int64(mark.HeadLen)
	if !rotated && mark.HeadLen > 0 {
		head, _, err := headHash(file, int64(mark.HeadLen))
		if err != nil {
			return err
		}
		rotated = head != mark.Head
	}
	if rotated || size < mark.Offset {
		head, n, err := headHash(file, size)
		if err != nil {
			return err
		}
		mark = fileMark{Offset: 0, HeadLen: n, Head: head}
	}
	if mark.HeadLen < headBytes && size > int64(mark.HeadLen) {
		// The file was shorter than the identifying head when first seen: extend it.
		if head, n, err := headHash(file, size); err == nil {
			mark.Head, mark.HeadLen = head, n
		}
	}

	for mark.Offset < size {
		buf := make([]byte, min(readChunk, size-mark.Offset))
		n, err := file.ReadAt(buf, mark.Offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		buf = buf[:n]
		chunkStart := mark.Offset
		progressed := false
		for pos := 0; pos < len(buf); {
			rest := buf[pos:]
			end := bytes.IndexByte(rest, '\n')
			next := end + 1
			if end < 0 {
				if len(rest) < MaxLineBytes {
					break // incomplete line: wait for its newline
				}
				end, next = MaxLineBytes, MaxLineBytes
			} else if end > MaxLineBytes {
				end = MaxLineBytes
			}
			line := bytes.TrimRight(rest[:end], "\r")
			if len(bytes.TrimSpace(line)) > 0 {
				text := string(line)
				committed := false
				emit(Event{
					Time:     time.Now(),
					Severity: severity(text),
					Category: "system",
					Message:  text,
					Origin:   f.Origin,
					Fields:   map[string]any{"file": path},
					Commit:   func() { committed = true },
				})
				if !committed {
					// Not stored (buffer error): keep the position and try again next poll.
					f.State.Set(f.key(path), mark)
					return nil
				}
			}
			pos += next
			mark.Offset = chunkStart + int64(pos)
			progressed = true
		}
		f.State.Set(f.key(path), mark)
		if !progressed {
			break
		}
	}
	f.State.Set(f.key(path), mark)
	return nil
}
