package response

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	stateFile = "actions-state.json"
	logFile   = "actions.log"
	// maxLogBytes: the local action log is rotated once to actions.log.1 when it grows past this.
	maxLogBytes = 256 << 10
	// A handled order is remembered this long after it expires, so a repeat is recognised.
	rememberAfterExpiry = time.Hour
	maxRemembered       = 1000
	// At most maxPerWindow orders are carried out in a window; more are refused.
	maxPerWindow = 10
	window       = 10 * time.Minute
)

type handledOrder struct {
	Expires int64  `json:"expires"` // Unix milliseconds
	State   string `json:"state"`
	Code    string `json:"code"`
}

// lockedAccount is an account this agent locked. Previous is what the operating system needs to
// put the account back the way it was (opaque to this package).
type lockedAccount struct {
	Previous string `json:"previous"`
	At       int64  `json:"at"`
}

// State is what the agent remembers between orders and restarts. It lives in the state directory
// that only the service account can read.
type State struct {
	Handled map[string]handledOrder  `json:"handled"`
	Recent  []int64                  `json:"recent"`
	Locked  map[string]lockedAccount `json:"locked"`
	// Blocked is the networks this agent blocks, with when each block ends (0: until lifted).
	Blocked map[string]int64 `json:"blocked"`
}

func newState() *State {
	return &State{
		Handled: map[string]handledOrder{},
		Locked:  map[string]lockedAccount{},
		Blocked: map[string]int64{},
	}
}

// loadState reads the state; a missing file is a fresh state, a damaged one is too (the error is
// returned so that it is logged).
func loadState(dir string) (*State, error) {
	state := newState()
	raw, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, fmt.Errorf("read the action state: %w", err)
	}
	if err := json.Unmarshal(raw, state); err != nil {
		return newState(), fmt.Errorf("the action state is damaged and starts over: %w", err)
	}
	if state.Handled == nil {
		state.Handled = map[string]handledOrder{}
	}
	if state.Locked == nil {
		state.Locked = map[string]lockedAccount{}
	}
	if state.Blocked == nil {
		state.Blocked = map[string]int64{}
	}
	return state, nil
}

func (s *State) save(dir string) error {
	data, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("encode the action state: %w", err)
	}
	return writeAtomic(filepath.Join(dir, stateFile), data)
}

// prune forgets orders that are long expired and old rate-limit marks.
func (s *State) prune(now time.Time) {
	cutoff := now.Add(-rememberAfterExpiry).UnixMilli()
	for id, order := range s.Handled {
		if order.Expires < cutoff {
			delete(s.Handled, id)
		}
	}
	// A flood of orders must not make the agent forget the ones that matter: the oldest go first.
	for len(s.Handled) > maxRemembered {
		var oldestID string
		var oldest int64 = 1<<63 - 1
		for id, order := range s.Handled {
			if order.Expires < oldest {
				oldestID, oldest = id, order.Expires
			}
		}
		delete(s.Handled, oldestID)
	}
	recent := s.Recent[:0]
	for _, at := range s.Recent {
		if at > now.Add(-window).UnixMilli() {
			recent = append(recent, at)
		}
	}
	s.Recent = recent
}

// logEntry is one line of the local action log. It says what was ordered and what became of it,
// never the account, session or address.
type logEntry struct {
	Time   string `json:"time"`
	ID     string `json:"id"`
	Action string `json:"action"`
	State  string `json:"state"`
	Code   string `json:"code"`
}

// appendLog adds a line to the local action log, which the machine's owner can read (and the
// platform cannot change).
func appendLog(dir string, entry logEntry) error {
	path := filepath.Join(dir, logFile)
	if info, err := os.Stat(path); err == nil && info.Size() > maxLogBytes {
		_ = os.Rename(path, path+".1")
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode the action log line: %w", err)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open the action log: %w", err)
	}
	_, writeErr := file.Write(append(line, '\n'))
	if closeErr := file.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		return fmt.Errorf("write the action log: %w", writeErr)
	}
	return nil
}
