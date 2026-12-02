package logs

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"fmt"

	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/internal/logging"
)

// StateStore keeps how far each source has read (journald cursor, file offsets) in one small
// JSON file. Sources update it in memory when an event is committed; Save writes it atomically.
type StateStore struct {
	path  string
	mu    sync.Mutex
	data  map[string]json.RawMessage
	dirty bool
}

func OpenStateStore(path string) (*StateStore, error) {
	store := &StateStore{path: path, data: map[string]json.RawMessage{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read log positions: %w", err)
	}
	if err := json.Unmarshal(raw, &store.data); err != nil {
		// Damaged: start over (sources begin at the end), but say so.
		logging.LogError(fmt.Errorf("ignoring damaged log positions %s: %w", path, err))
		store.data = map[string]json.RawMessage{}
	}
	return store, nil
}

// Get decodes the value stored under key into out; false when there is none.
func (s *StateStore) Get(key string, out any) bool {
	s.mu.Lock()
	raw, ok := s.data[key]
	s.mu.Unlock()
	return ok && json.Unmarshal(raw, out) == nil
}

func (s *StateStore) Set(key string, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		logging.LogError(fmt.Errorf("encode log position %s: %w", key, err))
		return
	}
	s.mu.Lock()
	s.data[key] = raw
	s.dirty = true
	s.mu.Unlock()
}

// Save writes the state if it changed.
func (s *StateStore) Save() error {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	raw, err := json.Marshal(s.data)
	s.dirty = false
	s.mu.Unlock()
	if err != nil {
		return fmt.Errorf("encode log positions: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create log positions directory: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write log positions: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("replace log positions: %w", err)
	}
	return nil
}
