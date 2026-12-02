package mac

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

const faultLine = `{"traceID":1,"eventMessage":"Disk full on /","eventType":"logEvent","formatString":"%s","subsystem":"com.apple.diskmanagement","category":"disk","threadID":77,"processImagePath":"/usr/libexec/diskmanagementd","timestamp":"2026-12-02 11:15:30.123456+0100","machTimestamp":987654321,"messageType":"Fault","processID":312}`

func TestParseUnifiedLine(t *testing.T) {
	entry, ok := parseUnifiedLine([]byte(faultLine))
	if !ok {
		t.Fatal("line not parsed")
	}
	if entry.Process != "diskmanagementd" || entry.Subsystem != "com.apple.diskmanagement" || entry.PID != 312 {
		t.Fatalf("entry %+v", entry)
	}
	if entry.Time.Format(time.RFC3339Nano) != "2026-12-02T10:15:30.123456Z" || unifiedSeverity(entry.MessageType) != "critical" {
		t.Fatalf("time/severity %v %s", entry.Time, entry.MessageType)
	}
	for _, line := range []string{`Filtering the log data using "messageType == fault"`, `{"eventType":"activityCreateEvent","timestamp":"2026-12-02 11:15:30.123456+0100"}`} {
		if _, ok := parseUnifiedLine([]byte(line)); ok {
			t.Fatalf("parsed %q", line)
		}
	}
}

func TestUnifiedArgs(t *testing.T) {
	args := strings.Join(streamArgs(`subsystem == "com.apple.sshd"`, "warning"), " ")
	if args != `stream --style ndjson --level default --predicate (subsystem == "com.apple.sshd") AND (messageType == error OR messageType == fault)` {
		t.Fatalf("stream args %s", args)
	}
	if args := strings.Join(streamArgs("", "notice"), " "); args != "stream --style ndjson --level default" {
		t.Fatalf("notice args %s", args)
	}
	show := strings.Join(showArgs("", "debug", time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)), " ")
	if !strings.HasPrefix(show, "show --style ndjson --start 2026-12-02 ") || !strings.HasSuffix(show, "--info --debug") {
		t.Fatalf("show args %s", show)
	}
}

func TestUnifiedPositionSkipsStoredEntries(t *testing.T) {
	at := time.Date(2026, 12, 2, 10, 0, 0, 500, time.UTC)
	first := unifiedEntry{Time: at, Key: "a"}
	second := unifiedEntry{Time: at, Key: "b"}
	position := unifiedPosition{}.advance(first)
	if !position.seen(first) || position.seen(second) {
		t.Fatal("same-time entries must be told apart")
	}
	position = position.advance(second)
	if !position.seen(unifiedEntry{Time: at.Add(-time.Second), Key: "z"}) || position.seen(unifiedEntry{Time: at.Add(time.Nanosecond), Key: "a"}) {
		t.Fatal("older entries are stored, newer ones are not")
	}
	if later := position.advance(unifiedEntry{Time: at.Add(time.Second), Key: "c"}); len(later.Keys) != 1 {
		t.Fatalf("keys %v", later.Keys)
	}
}

func TestLaunchdPlist(t *testing.T) {
	plist := LaunchdPlist("/usr/local/bin/muninnward-agent", "/Library/Application Support/MuninnWard/agent & co")
	if err := xml.Unmarshal([]byte(plist), new(struct{})); err != nil {
		t.Fatalf("invalid XML: %v", err)
	}
	for _, want := range []string{"<string>se.muninnward.agent</string>", "<string>run</string>", "agent &amp; co", "<key>KeepAlive</key><true/>"} {
		if !strings.Contains(plist, want) {
			t.Fatalf("plist lacks %q:\n%s", want, plist)
		}
	}
}
