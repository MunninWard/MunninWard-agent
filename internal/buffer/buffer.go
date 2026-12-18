// Package buffer is a small disk-backed FIFO for events the agent could not deliver yet
// (gateway unreachable, or the gateway does not accept them yet). It survives restarts, keeps
// at most MaxBytes (dropping the oldest records first and counting them), and records are
// removed only after the gateway acknowledged them.
package buffer

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const segmentSuffix = ".log"

// Record is one buffered item with its sequence number.
type Record struct {
	Seq  uint64          `json:"seq"`
	Data json.RawMessage `json:"data"`
}

// Buffer stores records in segment files named after their first sequence number.
type Buffer struct {
	dir             string
	maxBytes        int64
	maxSegmentBytes int64

	mu       sync.Mutex
	nextSeq  uint64
	acked    uint64
	segments []segment // oldest first
	dropped  uint64
}

type segment struct {
	first uint64
	last  uint64
	size  int64
}

// Open loads (or creates) a buffer in dir.
func Open(dir string, maxBytes int64) (*Buffer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create buffer directory: %w", err)
	}
	b := &Buffer{dir: dir, maxBytes: maxBytes, maxSegmentBytes: max(maxBytes/16, 64*1024), nextSeq: 1}
	if raw, err := os.ReadFile(filepath.Join(dir, "acked")); err == nil {
		b.acked, _ = strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list buffer: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, segmentSuffix) {
			continue
		}
		first, err := strconv.ParseUint(strings.TrimSuffix(name, segmentSuffix), 10, 64)
		if err != nil {
			continue
		}
		seg, err := b.scan(first)
		if err != nil {
			return nil, fmt.Errorf("scan buffer segment: %w", err)
		}
		b.segments = append(b.segments, seg)
	}
	sort.Slice(b.segments, func(i, j int) bool { return b.segments[i].first < b.segments[j].first })
	if n := len(b.segments); n > 0 {
		b.nextSeq = b.segments[n-1].last + 1
	}
	if b.nextSeq <= b.acked {
		b.nextSeq = b.acked + 1
	}
	if err := b.compact(); err != nil {
		return nil, fmt.Errorf("compact buffer: %w", err)
	}
	return b, nil
}

func (b *Buffer) path(first uint64) string {
	return filepath.Join(b.dir, fmt.Sprintf("%020d%s", first, segmentSuffix))
}

// scan reads a segment, ignoring a torn last line (crash during write).
func (b *Buffer) scan(first uint64) (segment, error) {
	file, err := os.Open(b.path(first))
	if err != nil {
		return segment{}, err
	}
	defer file.Close()
	seg := segment{first: first, last: first - 1}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	for scanner.Scan() {
		var rec Record
		if json.Unmarshal(scanner.Bytes(), &rec) != nil {
			break
		}
		seg.last = rec.Seq
		seg.size += int64(len(scanner.Bytes()) + 1)
	}
	return seg, nil
}

// Push appends one item and returns its sequence number.
func (b *Buffer) Push(data json.RawMessage) (uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rec := Record{Seq: b.nextSeq, Data: data}
	line, err := json.Marshal(rec)
	if err != nil {
		return 0, fmt.Errorf("encode buffer record: %w", err)
	}
	line = append(line, '\n')
	n := len(b.segments)
	if n == 0 || b.segments[n-1].size+int64(len(line)) > b.maxSegmentBytes {
		b.segments = append(b.segments, segment{first: rec.Seq, last: rec.Seq - 1})
		n++
	}
	current := &b.segments[n-1]
	file, err := os.OpenFile(b.path(current.first), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, fmt.Errorf("open buffer segment: %w", err)
	}
	if _, err := file.Write(line); err != nil {
		_ = file.Close()
		return 0, fmt.Errorf("append to buffer: %w", err)
	}
	if err := file.Close(); err != nil {
		return 0, fmt.Errorf("append to buffer: %w", err)
	}
	current.last = rec.Seq
	current.size += int64(len(line))
	b.nextSeq++
	return rec.Seq, b.compact()
}

// Peek returns up to limit unacknowledged records, oldest first.
func (b *Buffer) Peek(limit int) ([]Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Record
	for _, seg := range b.segments {
		if seg.last <= b.acked {
			continue
		}
		file, err := os.Open(b.path(seg.first))
		if err != nil {
			return nil, fmt.Errorf("open buffer segment: %w", err)
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 64*1024), 4<<20)
		for scanner.Scan() && len(out) < limit {
			var rec Record
			if json.Unmarshal(scanner.Bytes(), &rec) != nil {
				break
			}
			if rec.Seq > b.acked {
				out = append(out, rec)
			}
		}
		_ = file.Close()
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// Ack marks every record up to seq as delivered and deletes fully delivered segments.
func (b *Buffer) Ack(seq uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if seq <= b.acked {
		return nil
	}
	b.acked = seq
	if err := writeAcked(b.dir, seq); err != nil {
		return fmt.Errorf("save delivered position: %w", err)
	}
	if err := b.compact(); err != nil {
		return fmt.Errorf("compact buffer: %w", err)
	}
	return nil
}

// writeAcked stores the delivered position in one step: a crash in the middle never leaves an empty file, which
// would make the agent send everything again.
func writeAcked(dir string, seq uint64) error {
	temp := filepath.Join(dir, "acked.tmp")
	if err := os.WriteFile(temp, []byte(strconv.FormatUint(seq, 10)), 0o600); err != nil {
		return err
	}
	if err := os.Rename(temp, filepath.Join(dir, "acked")); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return nil
}

// Pending is the number of unacknowledged records.
func (b *Buffer) Pending() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.nextSeq-1 <= b.acked {
		return 0
	}
	return int(b.nextSeq - 1 - b.acked)
}

// Dropped counts records discarded because the buffer was full (since start).
func (b *Buffer) Dropped() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dropped
}

// compact removes delivered segments and, over the size cap, the oldest undelivered ones.
// Called with the lock held.
func (b *Buffer) compact() error {
	var total int64
	for _, seg := range b.segments {
		total += seg.size
	}
	var errs []error
	for len(b.segments) > 1 || (len(b.segments) == 1 && b.segments[0].last <= b.acked) {
		oldest := b.segments[0]
		delivered := oldest.last <= b.acked
		if !delivered && total <= b.maxBytes {
			break
		}
		if !delivered {
			b.dropped += oldest.last - max(oldest.first, b.acked+1) + 1
			b.acked = oldest.last
		}
		if err := os.Remove(b.path(oldest.first)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
		total -= oldest.size
		b.segments = b.segments[1:]
	}
	return errors.Join(errs...)
}
