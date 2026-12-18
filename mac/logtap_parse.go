package mac

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// The log helper (agent 0.5.10): /usr/bin/log refuses to run inside any sandbox, and the core of the split agent runs in
// one that keeps it off the network. A small daemon outside the sandbox therefore runs `log` for the core, and nothing
// else: it takes a request that says "stream" or "show", a severity, a predicate and a start time, checks every part and
// builds the arguments itself.

const (
	// logTapMaxPredicate bounds the predicate (the longest real ones are a few hundred bytes).
	logTapMaxPredicate = 2000
	// logTapMaxAge bounds how far back `show` may read.
	logTapMaxAge = 48 * time.Hour
)

// logTapRequest is what the core asks of the helper, one JSON line.
type logTapRequest struct {
	Op          string `json:"op"` // stream or show
	Predicate   string `json:"predicate,omitempty"`
	MinSeverity string `json:"minSeverity,omitempty"`
	Start       string `json:"start,omitempty"` // RFC 3339, for show
}

var logTapSeverities = map[string]bool{"": true, "critical": true, "error": true, "warning": true, "notice": true, "info": true, "debug": true}

// args checks the request and returns the arguments for /usr/bin/log.
func (r logTapRequest) args(now time.Time) ([]string, error) {
	if !logTapSeverities[r.MinSeverity] {
		return nil, fmt.Errorf("unknown severity %q", r.MinSeverity)
	}
	if len(r.Predicate) > logTapMaxPredicate || !utf8.ValidString(r.Predicate) || strings.ContainsFunc(r.Predicate, func(c rune) bool { return c < 0x20 && c != '\t' }) {
		return nil, errors.New("the predicate is not acceptable")
	}
	switch r.Op {
	case "stream":
		if r.Start != "" {
			return nil, errors.New("a stream has no start")
		}
		return streamArgs(r.Predicate, r.MinSeverity), nil
	case "show":
		start, err := time.Parse(time.RFC3339Nano, r.Start)
		if err != nil {
			return nil, fmt.Errorf("the start time: %w", err)
		}
		if start.After(now) || start.Before(now.Add(-logTapMaxAge)) {
			return nil, errors.New("the start time is out of range")
		}
		return showArgs(r.Predicate, r.MinSeverity, start), nil
	default:
		return nil, fmt.Errorf("unknown request %q", r.Op)
	}
}
