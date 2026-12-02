package mac

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"
)

// unifiedEntry is one line of `log stream|show --style ndjson`.
type unifiedEntry struct {
	Time        time.Time
	MessageType string // Default, Info, Debug, Error, Fault
	Message     string
	Subsystem   string
	Category    string
	Process     string
	PID         int64
	Key         string // identifies the entry among those with the same timestamp
}

type unifiedJSON struct {
	EventType        string `json:"eventType"`
	EventMessage     string `json:"eventMessage"`
	MessageType      string `json:"messageType"`
	Subsystem        string `json:"subsystem"`
	Category         string `json:"category"`
	ProcessImagePath string `json:"processImagePath"`
	ProcessID        int64  `json:"processID"`
	ThreadID         int64  `json:"threadID"`
	MachTimestamp    uint64 `json:"machTimestamp"`
	Timestamp        string `json:"timestamp"`
}

// unifiedTimeLayout is the ndjson timestamp, e.g. 2026-12-02 10:15:30.123456+0100.
const unifiedTimeLayout = "2006-01-02 15:04:05.999999-0700"

// parseUnifiedLine decodes a log entry; other lines (the "Filtering the log data" banner,
// activity and signpost events) are skipped.
func parseUnifiedLine(line []byte) (unifiedEntry, bool) {
	var raw unifiedJSON
	if json.Unmarshal(line, &raw) != nil || raw.EventType != "logEvent" {
		return unifiedEntry{}, false
	}
	at, err := time.Parse(unifiedTimeLayout, raw.Timestamp)
	if err != nil {
		return unifiedEntry{}, false
	}
	return unifiedEntry{
		Time:        at.UTC(),
		MessageType: raw.MessageType,
		Message:     raw.EventMessage,
		Subsystem:   raw.Subsystem,
		Category:    raw.Category,
		Process:     path.Base(raw.ProcessImagePath),
		PID:         raw.ProcessID,
		Key:         fmt.Sprintf("%d:%d:%d", raw.MachTimestamp, raw.ProcessID, raw.ThreadID),
	}, true
}

// unifiedSeverity maps message types to platform severities.
func unifiedSeverity(messageType string) string {
	switch strings.ToLower(messageType) {
	case "fault":
		return "critical"
	case "error":
		return "error"
	case "info":
		return "info"
	case "debug":
		return "debug"
	default:
		return "notice"
	}
}

// unifiedFilter returns the --level to read and a predicate on message types for a minimum
// severity, so lines below it are never produced (unified logging is very chatty).
func unifiedFilter(minSeverity string) (level, typePredicate string) {
	switch minSeverity {
	case "critical":
		return "default", "messageType == fault"
	case "error", "warning":
		return "default", "(messageType == error OR messageType == fault)"
	case "notice":
		return "default", ""
	case "info":
		return "info", ""
	default:
		return "debug", ""
	}
}

func combinePredicates(userPredicate, typePredicate string) string {
	userPredicate = strings.TrimSpace(userPredicate)
	switch {
	case userPredicate == "":
		return typePredicate
	case typePredicate == "":
		return userPredicate
	default:
		return "(" + userPredicate + ") AND " + typePredicate
	}
}

// streamArgs follows new entries.
func streamArgs(userPredicate, minSeverity string) []string {
	level, typePredicate := unifiedFilter(minSeverity)
	args := []string{"stream", "--style", "ndjson", "--level", level}
	if predicate := combinePredicates(userPredicate, typePredicate); predicate != "" {
		args = append(args, "--predicate", predicate)
	}
	return args
}

// showArgs reads what was logged since start (the gap while the agent was not running).
func showArgs(userPredicate, minSeverity string, start time.Time) []string {
	level, typePredicate := unifiedFilter(minSeverity)
	args := []string{"show", "--style", "ndjson", "--start", start.Local().Format("2006-01-02 15:04:05-0700")}
	switch level {
	case "info":
		args = append(args, "--info")
	case "debug":
		args = append(args, "--info", "--debug")
	}
	if predicate := combinePredicates(userPredicate, typePredicate); predicate != "" {
		args = append(args, "--predicate", predicate)
	}
	return args
}

// unifiedPosition is the saved read position: the newest stored timestamp and the entries
// stored at exactly that time (log show starts at whole seconds, so entries are seen twice).
type unifiedPosition struct {
	Time time.Time `json:"time"`
	Keys []string  `json:"keys,omitempty"`
}

// seen reports whether an entry was already stored.
func (p unifiedPosition) seen(entry unifiedEntry) bool {
	if p.Time.IsZero() {
		return false
	}
	if entry.Time.Before(p.Time) {
		return true
	}
	if entry.Time.Equal(p.Time) {
		for _, key := range p.Keys {
			if key == entry.Key {
				return true
			}
		}
	}
	return false
}

// advance records a stored entry.
func (p unifiedPosition) advance(entry unifiedEntry) unifiedPosition {
	switch {
	case entry.Time.After(p.Time):
		return unifiedPosition{Time: entry.Time, Keys: []string{entry.Key}}
	case entry.Time.Equal(p.Time) && len(p.Keys) < 256:
		return unifiedPosition{Time: p.Time, Keys: append(append([]string(nil), p.Keys...), entry.Key)}
	default:
		return p
	}
}
