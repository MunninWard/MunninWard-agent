package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"time"
)

const (
	queueFile = "inventory.json"
	// Changed snapshots kept while the platform cannot be reached; the oldest are dropped first.
	maxPending      = 50
	maxPendingBytes = 4 << 20
	// An unchanged snapshot is sent again after this long, so the platform knows it is current.
	ResendAfter = 24 * time.Hour
)

// Item is one snapshot waiting to be delivered.
type Item struct {
	Seq     uint64 `json:"seq"`
	TakenAt int64  `json:"takenAt"` // Unix milliseconds
	// PreviousHash is the hash of the snapshot queued before this one: a gap shows as a mismatch.
	PreviousHash string `json:"previousHash"`
	Hash         string `json:"hash"`
	Data         string `json:"data"`
}

type queueState struct {
	// AgentID: after a new enrolment the old history does not apply.
	AgentID      string `json:"agentId"`
	LastSeq      uint64 `json:"lastSeq"`
	LastHash     string `json:"lastHash"`
	LastQueuedAt int64  `json:"lastQueuedAt"`
	Pending      []Item `json:"pending,omitempty"`
}

// Files is where the queue is kept (the agent's state directory).
type Files interface {
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte) error
}

// Queue keeps undelivered snapshots on disk, so a change made during an outage is not lost even
// when it was undone before the connection came back.
type Queue struct {
	mu    sync.Mutex
	files Files
	// name is the file in the state directory.
	name  string
	state queueState
}

// OpenQueue reads the queue of an agent. A missing or damaged file starts an empty one; the
// damage is returned so it can be logged.
func OpenQueue(files Files, agentID string) (*Queue, error) {
	return OpenQueueFile(files, agentID, queueFile)
}

// OpenQueueFile is OpenQueue for a queue kept in another file (the watch over services and files
// has its own).
func OpenQueueFile(files Files, agentID, name string) (*Queue, error) {
	queue := &Queue{files: files, name: name, state: queueState{AgentID: agentID}}
	raw, err := files.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return queue, nil
	}
	if err != nil {
		return queue, fmt.Errorf("read the account snapshot queue: %w", err)
	}
	var stored queueState
	if err := json.Unmarshal(raw, &stored); err != nil {
		return queue, fmt.Errorf("decode the account snapshot queue: %w", err)
	}
	if stored.AgentID == agentID {
		queue.state = stored
	}
	return queue, nil
}

func (q *Queue) save() error {
	encoded, err := json.Marshal(q.state)
	if err != nil {
		return fmt.Errorf("encode the account snapshot queue: %w", err)
	}
	return q.files.WriteFile(q.name, encoded)
}

// Add queues a collected snapshot when it differs from the last one, or when nothing was sent for
// ResendAfter. It reports whether it was queued and how many old ones were dropped to make room.
func (q *Queue) Add(data []byte, hash string, now time.Time) (queued bool, dropped int, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	unchanged := hash == q.state.LastHash
	resend := len(q.state.Pending) == 0 && now.Sub(time.UnixMilli(q.state.LastQueuedAt)) >= ResendAfter
	if unchanged && !resend {
		return false, 0, nil
	}
	// The sequence grows even if this file was lost: it starts from the clock.
	seq := max(q.state.LastSeq+1, uint64(now.UnixMilli()))
	q.state.Pending = append(q.state.Pending, Item{
		Seq: seq, TakenAt: now.UnixMilli(), PreviousHash: q.state.LastHash, Hash: hash, Data: string(data),
	})
	q.state.LastSeq, q.state.LastHash, q.state.LastQueuedAt = seq, hash, now.UnixMilli()
	size := 0
	for _, item := range q.state.Pending {
		size += len(item.Data)
	}
	for len(q.state.Pending) > 1 && (len(q.state.Pending) > maxPending || size > maxPendingBytes) {
		size -= len(q.state.Pending[0].Data)
		q.state.Pending = q.state.Pending[1:]
		dropped++
	}
	return true, dropped, q.save()
}

// Next is the oldest undelivered snapshot.
func (q *Queue) Next() (Item, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.state.Pending) == 0 {
		return Item{}, false
	}
	return q.state.Pending[0], true
}

// Remove drops a delivered (or refused) snapshot.
func (q *Queue) Remove(seq uint64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, item := range q.state.Pending {
		if item.Seq == seq {
			q.state.Pending = append(q.state.Pending[:i:i], q.state.Pending[i+1:]...)
			return q.save()
		}
	}
	return nil
}
