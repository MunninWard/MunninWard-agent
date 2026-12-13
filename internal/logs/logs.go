// Package logs collects log lines on the machine and turns them into platform events.
//
// Each source (journald, a file, ...) runs on its own and emits Events; the agent filters them
// by the configured minimum severity, limits their rate per source and stores them in the disk
// buffer, from which they are delivered to the gateway. Sources remember how far they read
// (cursor or offset) only after an event is in the durable buffer, so a crash re-sends at most a
// few lines instead of losing them (the platform stores every batch once).
package logs

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// Severity names follow the platform (siem.event_severity).
var severityRank = map[string]int{
	"debug": 0, "info": 1, "notice": 2, "warning": 3, "error": 4, "critical": 5,
}

// Rank orders severities; unknown names count as info.
func Rank(severity string) int {
	if rank, ok := severityRank[severity]; ok {
		return rank
	}
	return 1
}

// AtLeast reports whether severity is at or above minimum.
func AtLeast(severity, minimum string) bool {
	return Rank(severity) >= Rank(minimum)
}

// Event is one log line or agent event, before it is encoded for the platform.
type Event struct {
	Time     time.Time
	Severity string
	// Category groups events in the platform: "system" (logs), "agent" (the agent itself) or
	// "performance" (threshold events).
	Category string
	Message  string
	// Action is the platform's event.action, e.g. host.cpu.high or agent.connection.restored.
	Action string
	// Origin names where a log line came from, e.g. journald:sshd.service or file:/var/log/app.log.
	Origin string
	// Fields end up in metadata (never secrets: they come from logs the user chose to send).
	Fields map[string]any
	// Routine marks a line the platform has no use for (a service's own logon). It is left out,
	// and counted, unless everything is collected.
	Routine bool
	// Commit is called once the event is in the durable buffer (sources advance their position).
	Commit func()
}

// MaxMessageBytes caps one message (the platform accepts 10 000 characters).
const MaxMessageBytes = 8 * 1024

// Encode renders the event in the platform's event format (docs/log-format.md). Fields the
// platform decides (source, fingerprint) are left out on purpose.
func (e Event) Encode(hostname string) (json.RawMessage, error) {
	message := strings.TrimSpace(e.Message)
	if len(message) > MaxMessageBytes {
		message = truncateUTF8(message, MaxMessageBytes) + "…"
	}
	if message == "" {
		message = "(empty)"
	}
	metadata := map[string]any{}
	for key, value := range e.Fields {
		metadata[key] = value
	}
	if e.Origin != "" {
		metadata["log"] = map[string]any{"origin": e.Origin}
	}
	payload := map[string]any{
		"timestamp": e.Time.UTC().Format(time.RFC3339Nano),
		"severity":  e.Severity,
		"category":  e.Category,
		"message":   message,
		"host":      map[string]any{"name": hostname},
		"metadata":  metadata,
	}
	if e.Action != "" {
		payload["event"] = map[string]any{"action": e.Action, "category": []string{"host"}}
	}
	return json.Marshal(payload)
}

func truncateUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && (s[cut]&0xC0) == 0x80 { // do not split a multi-byte character
		cut--
	}
	return s[:cut]
}

// Source produces events until its context ends. Run returns an error only for failures the
// agent should report and retry (it restarts the source with backoff).
type Source interface {
	Name() string
	Run(ctx context.Context, emit func(Event)) error
}

// GuessSeverity reads a level from a free-text log line (for files without structure).
func GuessSeverity(line string) string {
	lower := strings.ToLower(line)
	switch {
	case containsWord(lower, "emerg", "emergency", "alert", "crit", "critical", "fatal", "panic"):
		return "critical"
	case containsWord(lower, "err", "error", "failed", "failure", "exception"):
		return "error"
	case containsWord(lower, "warn", "warning"):
		return "warning"
	case containsWord(lower, "notice"):
		return "notice"
	case containsWord(lower, "debug", "trace"):
		return "debug"
	default:
		return "info"
	}
}

// containsWord matches whole words, so "terror" is not an error and "[ERROR]" is.
func containsWord(text string, words ...string) bool {
	fields := strings.FieldsFunc(text, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_')
	})
	for _, field := range fields {
		for _, word := range words {
			if field == word {
				return true
			}
		}
	}
	return false
}
