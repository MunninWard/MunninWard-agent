package inventory

import (
	"io/fs"
	"testing"
	"time"
)

type memoryFiles map[string][]byte

func (m memoryFiles) ReadFile(name string) ([]byte, error) {
	if data, ok := m[name]; ok {
		return data, nil
	}
	return nil, fs.ErrNotExist
}

func (m memoryFiles) WriteFile(name string, data []byte) error {
	m[name] = data
	return nil
}

func add(t *testing.T, queue *Queue, hash string, now time.Time) bool {
	t.Helper()
	queued, _, err := queue.Add([]byte(`{}`), hash, now)
	if err != nil {
		t.Fatal(err)
	}
	return queued
}

func TestQueueKeepsEveryChangeAcrossRestartsAndSendsNothingTwice(t *testing.T) {
	files := memoryFiles{}
	queue, err := OpenQueue(files, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !add(t, queue, "a", start) || add(t, queue, "a", start.Add(time.Minute)) {
		t.Fatal("an unchanged snapshot was queued again")
	}
	// An account is created and removed again while offline.
	add(t, queue, "b", start.Add(2*time.Minute))
	add(t, queue, "a", start.Add(3*time.Minute))

	reopened, err := OpenQueue(files, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	var hashes []string
	var last uint64
	previous := ""
	for {
		item, ok := reopened.Next()
		if !ok {
			break
		}
		if item.Seq <= last || item.PreviousHash != previous {
			t.Fatalf("out of order: %+v after %d %q", item, last, previous)
		}
		last, previous = item.Seq, item.Hash
		hashes = append(hashes, item.Hash)
		if err := reopened.Remove(item.Seq); err != nil {
			t.Fatal(err)
		}
	}
	if len(hashes) != 3 {
		t.Fatalf("delivered %v", hashes)
	}
	if add(t, reopened, "a", start.Add(time.Hour)) {
		t.Fatal("an unchanged snapshot was queued after an hour")
	}
	if !add(t, reopened, "a", start.Add(25*time.Hour)) {
		t.Fatal("the daily snapshot was not queued")
	}
}

func TestQueueStartsOverForANewAgentAndDropsTheOldest(t *testing.T) {
	files := memoryFiles{}
	queue, _ := OpenQueue(files, "agent-1")
	now := time.Now()
	add(t, queue, "a", now)
	other, _ := OpenQueue(files, "agent-2")
	if _, ok := other.Next(); ok {
		t.Fatal("a new agent sent the old agent's snapshot")
	}
	if !add(t, other, "a", now) {
		t.Fatal("a new agent did not send its first snapshot")
	}
	dropped := 0
	for i := range maxPending + 5 {
		_, n, err := other.Add([]byte(`{}`), string(rune('A'+i)), now.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		dropped += n
	}
	if dropped != 6 || len(other.state.Pending) != maxPending {
		t.Fatalf("dropped %d, kept %d", dropped, len(other.state.Pending))
	}
}
