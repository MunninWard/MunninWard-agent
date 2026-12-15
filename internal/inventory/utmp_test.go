package inventory

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

// utmpRecord builds one 384-byte record the way glibc lays it out.
func utmpRecord(kind int16, pid int32, line, user, host string, seconds int32) []byte {
	record := make([]byte, utmpSize)
	binary.LittleEndian.PutUint16(record[utmpType:], uint16(kind))
	binary.LittleEndian.PutUint32(record[utmpPID:], uint32(pid))
	copy(record[utmpLine:utmpLine+utmpLineLen], line)
	copy(record[utmpUser:utmpUser+utmpUserLen], user)
	copy(record[utmpHost:utmpHost+utmpHostLen], host)
	binary.LittleEndian.PutUint32(record[utmpTimeSecs:], uint32(seconds))
	return record
}

func utmpxRecord(kind int16, line, user, host string, seconds int64) []byte {
	record := make([]byte, utmpxSize)
	copy(record[utmpxUser:utmpxUser+utmpxUserLen], user)
	copy(record[utmpxLine:utmpxLine+utmpxLineLen], line)
	binary.LittleEndian.PutUint16(record[utmpxType:], uint16(kind))
	binary.LittleEndian.PutUint64(record[utmpxTimeSecs:], uint64(seconds))
	copy(record[utmpxHost:utmpxHost+utmpxHostLen], host)
	return record
}

func TestUtmpSessions(t *testing.T) {
	data := slices.Concat(
		utmpRecord(2, 1, "~", "reboot", "6.1.0", 100),                   // BOOT_TIME
		utmpRecord(1, 2, "tty1", "LOGIN", "", 100),                      // LOGIN_PROCESS
		utmpRecord(7, 10, "tty1", "alice", "", 1_700_000_000),           // console
		utmpRecord(7, 11, "pts/0", "bob", "203.0.113.7", 1_700_000_100), // ssh
		utmpRecord(7, 12, "pts/1", "carol", ":0", 1_700_000_200),        // a terminal in a window
		utmpRecord(7, 13, "pts/2", "dave", "::ffff:198.51.100.4", 1_700_000_300),
		utmpRecord(7, 14, "pts/3", "erin", "tmux(12).%3 \x01", 1_700_000_400),
		utmpRecord(8, 15, "pts/4", "frank", "", 1_700_000_500), // DEAD_PROCESS
		utmpRecord(7, 99, "pts/5", "gone", "203.0.113.8", 1_700_000_600),
	)
	alive := func(pid int) bool { return pid != 99 }
	sessions, err := ParseUtmp(data, alive)
	if err != nil {
		t.Fatal(err)
	}
	want := []Session{
		{User: "alice", ID: "tty1", Kind: SessionConsole, Since: 1_700_000_000_000, State: SessionActive},
		{User: "bob", ID: "pts/0", Kind: SessionSSH, From: "203.0.113.7", Since: 1_700_000_100_000, State: SessionActive},
		{User: "carol", ID: "pts/1", Kind: SessionLocal, Since: 1_700_000_200_000, State: SessionActive},
		{User: "dave", ID: "pts/2", Kind: SessionSSH, From: "198.51.100.4", Since: 1_700_000_300_000, State: SessionActive},
		{User: "erin", ID: "pts/3", Kind: SessionSSH, Since: 1_700_000_400_000, State: SessionActive},
	}
	if !slices.Equal(sessions, want) {
		t.Fatalf("sessions\n got %+v\nwant %+v", sessions, want)
	}
	// Without a process check (a host read through a container) the stale record stays.
	all, _ := ParseUtmp(data, nil)
	if len(all) != 6 {
		t.Fatalf("without the process check: %d sessions", len(all))
	}
}

func TestUtmpOfAnotherSizeIsRefused(t *testing.T) {
	if _, err := ParseUtmp(make([]byte, utmpSize+1), nil); err == nil {
		t.Fatal("a file that is not whole records was read")
	}
	if sessions, err := ParseUtmp(nil, nil); err != nil || sessions == nil || len(sessions) != 0 {
		t.Fatalf("an empty file is nobody logged in: %v %v", sessions, err)
	}
}

func TestUtmpxSessions(t *testing.T) {
	data := slices.Concat(
		utmpxRecord(10, "", "utmpx-1.00", "", 0), // the header record
		utmpxRecord(7, "console", "alice", "", 1_700_000_000),
		utmpxRecord(7, "ttys001", "bob", "203.0.113.7", 1_700_000_100),
		utmpxRecord(7, "ttys002", "carol", "", 1_700_000_200),
		utmpxRecord(8, "ttys003", "dave", "", 1_700_000_300),
	)
	sessions, err := ParseUtmpx(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []Session{
		{User: "alice", ID: "console", Kind: SessionConsole, Since: 1_700_000_000_000, State: SessionActive},
		{User: "bob", ID: "ttys001", Kind: SessionSSH, From: "203.0.113.7", Since: 1_700_000_100_000, State: SessionActive},
		{User: "carol", ID: "ttys002", Kind: SessionLocal, Since: 1_700_000_200_000, State: SessionActive},
	}
	if !slices.Equal(sessions, want) {
		t.Fatalf("sessions\n got %+v\nwant %+v", sessions, want)
	}
	if _, err := ParseUtmpx(make([]byte, 628)); err == nil {
		t.Fatal("a file of another record size was read")
	}
}

func TestSessionsAreSortedBoundedAndKeepNull(t *testing.T) {
	a := Snapshot{Complete: true, Sessions: []Session{
		{User: "bob", ID: "pts/1", Kind: SessionSSH, Since: 2}, {User: "alice", ID: "tty1", Kind: SessionConsole, Since: 1},
		{User: "", ID: "pts/9"},
	}}
	b := Snapshot{Complete: true, Sessions: []Session{
		{User: "alice", ID: "tty1", Kind: SessionConsole, Since: 1}, {User: "bob", ID: "pts/1", Kind: SessionSSH, Since: 2},
	}}
	dataA, hashA, err := Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, hashB, _ := Encode(b); hashA != hashB {
		t.Fatal("the same sessions in another order gave another hash")
	}
	unreadable, _, _ := Encode(Snapshot{Complete: true})
	empty, _, _ := Encode(Snapshot{Complete: true, Sessions: []Session{}})
	if string(unreadable) == string(empty) || !contains(string(unreadable), `"sessions":null`) || !contains(string(empty), `"sessions":[]`) {
		t.Fatalf("unreadable %s, none %s", unreadable, empty)
	}
	if contains(string(dataA), "command") {
		t.Fatal("a session must not carry a command")
	}
	many := Snapshot{Complete: true}
	for i := range MaxSessions + 5 {
		many.Sessions = append(many.Sessions, Session{User: "u", ID: string(rune('a' + i%26)), Since: int64(i)})
	}
	data, _, _ := Encode(many)
	if !contains(string(data), "too_many_sessions") {
		t.Fatalf("no note for too many sessions: %s", data[len(data)-120:])
	}
}

func TestCleanAddress(t *testing.T) {
	for host, want := range map[string]string{
		"203.0.113.7": "203.0.113.7", "::ffff:203.0.113.7": "203.0.113.7", "[2001:db8::1]": "2001:db8::1",
		"build-01.example.com": "build-01.example.com", ":0": "", "tmux(1).%2": "", "": "", "a b": "",
	} {
		if got := CleanAddress(host); got != want {
			t.Errorf("CleanAddress(%q) = %q, want %q", host, got, want)
		}
	}
}

func contains(text, part string) bool {
	return strings.Contains(text, part)
}
