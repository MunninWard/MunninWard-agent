package linux

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// journalEntry is one line of `journalctl --output=json`.
type journalEntry struct {
	Cursor     string
	Time       time.Time
	Priority   int
	Message    string
	Unit       string
	Identifier string
	PID        string
}

// parseJournalLine decodes a journalctl JSON line. MESSAGE may be a string or, for non-UTF-8
// payloads, an array of byte values.
func parseJournalLine(line []byte) (journalEntry, bool) {
	var raw map[string]json.RawMessage
	if json.Unmarshal(line, &raw) != nil {
		return journalEntry{}, false
	}
	str := func(key string) string {
		var value string
		if json.Unmarshal(raw[key], &value) == nil {
			return value
		}
		return ""
	}
	entry := journalEntry{
		Cursor:     str("__CURSOR"),
		Unit:       str("_SYSTEMD_UNIT"),
		Identifier: str("SYSLOG_IDENTIFIER"),
		PID:        str("_PID"),
		Priority:   6,
	}
	if entry.Cursor == "" {
		return journalEntry{}, false
	}
	if p, err := strconv.Atoi(str("PRIORITY")); err == nil && p >= 0 && p <= 7 {
		entry.Priority = p
	}
	if micros, err := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64); err == nil {
		entry.Time = time.UnixMicro(micros).UTC()
	} else {
		entry.Time = time.Now().UTC()
	}
	if message := str("MESSAGE"); message != "" {
		entry.Message = message
	} else {
		var bytesValue []int
		if json.Unmarshal(raw["MESSAGE"], &bytesValue) == nil {
			buf := make([]byte, 0, len(bytesValue))
			for _, b := range bytesValue {
				buf = append(buf, byte(b))
			}
			entry.Message = strings.ToValidUTF8(string(buf), "�")
		}
	}
	return entry, true
}

// journalSeverity maps syslog priorities (0 emerg .. 7 debug) to platform severities.
func journalSeverity(priority int) string {
	switch {
	case priority <= 2:
		return "critical"
	case priority == 3:
		return "error"
	case priority == 4:
		return "warning"
	case priority == 5:
		return "notice"
	case priority == 6:
		return "info"
	default:
		return "debug"
	}
}

// maxPriority is the journalctl --priority bound for a minimum severity, so filtered-out lines
// are not even read.
func maxPriority(minSeverity string) int {
	switch minSeverity {
	case "critical":
		return 2
	case "error":
		return 3
	case "warning":
		return 4
	case "notice":
		return 5
	case "info":
		return 6
	default:
		return 7
	}
}

// journalctlArgs builds the follow command. Without a saved cursor it starts at the end.
func journalctlArgs(cursor, unit, minSeverity, directory string) []string {
	args := []string{"--output=json", "--follow", "--no-pager", "--priority=0.." + strconv.Itoa(maxPriority(minSeverity))}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor)
	} else {
		args = append(args, "--lines=0")
	}
	if unit != "" {
		args = append(args, "--unit="+unit)
	}
	if directory != "" {
		args = append(args, "--directory="+directory)
	}
	return args
}
