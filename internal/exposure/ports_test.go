package exposure

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func TestParseLocal(t *testing.T) {
	addr, port, ok := parseLocal("0100007F:0016", false)
	if !ok || addr.String() != "127.0.0.1" || port != 22 {
		t.Fatalf("loopback: %v %d %v", addr, port, ok)
	}
	addr, port, ok = parseLocal("00000000:01BB", false)
	if !ok || addr.String() != "0.0.0.0" || port != 443 {
		t.Fatalf("any: %v %d %v", addr, port, ok)
	}
	addr, _, ok = parseLocal("00000000000000000000000001000000:0050", true)
	if !ok || addr.String() != "::1" {
		t.Fatalf("v6 loopback: %v %v", addr, ok)
	}
	addr, _, ok = parseLocal("0000000000000000FFFF00000100007F:0050", true)
	if !ok || !addr.Unmap().IsLoopback() {
		t.Fatalf("mapped loopback: %v %v", addr, ok)
	}
	for _, bad := range []string{"", "nonsense", "0100007F", "ZZ00007F:0016", "0100007F:XYZ", "0100007:0016"} {
		if _, _, ok := parseLocal(bad, false); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestCollectPortsProcFindsListenersAndTheirPrograms(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "proc/net/tcp"), tcpHeader+
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0 100 0 0 10 0\n"+
		"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0 100 0 0 10 0\n"+
		"   2: 0100007F:9C40 0100007F:0016 01 00000000:00000000 00:00000000 00000000     0        0 1003 1 0 100 0 0 10 0\n")
	write(t, filepath.Join(root, "proc/net/udp"), tcpHeader+
		"   0: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1004 2 0 0\n"+
		"   1: 0100007F:0035 0100007F:9999 01 00000000:00000000 00:00000000 00000000     0        0 1005 2 0 0\n")
	// Process 42 holds the SSH socket; process 7 holds the web one.
	write(t, filepath.Join(root, "proc/42/comm"), "sshd\n")
	write(t, filepath.Join(root, "proc/7/comm"), "web\n")
	for pid, inode := range map[string]string{"42": "1001", "7": "1002"} {
		if err := os.MkdirAll(filepath.Join(root, "proc", pid, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("socket:["+inode+"]", filepath.Join(root, "proc", pid, "fd", "3")); err != nil {
			t.Skipf("no symlinks here: %v", err)
		}
	}
	if err := os.Symlink("/usr/sbin/sshd", filepath.Join(root, "proc/42/exe")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}

	listeners, problems := CollectPortsProc(root)
	if len(problems) != 0 {
		t.Fatalf("problems: %v", problems)
	}
	entries := PortEntries(listeners)
	got := map[string]Entry{}
	for _, e := range entries {
		got[e.Key] = e
	}
	if len(got) != 3 {
		t.Fatalf("want 3 listeners (ssh, local web, udp dhcp), got %d: %+v", len(got), got)
	}
	if e := got["tcp:all:22"]; e.Detail != "sshd" || e.Path != "/usr/sbin/sshd" {
		t.Errorf("ssh: %+v", e)
	}
	if e := got["tcp:local:8080"]; e.Detail != "web" {
		t.Errorf("local web: %+v", e)
	}
	if _, ok := got["udp:all:68"]; !ok {
		t.Errorf("udp listener missing: %+v", got)
	}
}

func TestEphemeralPortsAreOneEntryPerProgram(t *testing.T) {
	entries := PortEntries([]Listener{
		{Proto: "tcp", Port: 40001, Program: "agent"},
		{Proto: "tcp", Port: 40002, Program: "agent"},
		{Proto: "tcp", Port: 45000, Program: "other"},
		{Proto: "tcp", Port: 80, Program: "nginx"},
	})
	data, _, err := Encode(Snapshot{Entries: entries, Complete: true})
	if err != nil || len(data) == 0 {
		t.Fatalf("encode: %v", err)
	}
	keys := map[string]bool{}
	for _, e := range normalize(Snapshot{Entries: entries, Complete: true}).Entries {
		keys[e.Key] = true
	}
	for _, want := range []string{"tcp:all:ephemeral:agent", "tcp:all:ephemeral:other", "tcp:all:80"} {
		if !keys[want] {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
	if len(keys) != 3 {
		t.Errorf("two ephemeral ports of one program must be one entry: %v", keys)
	}
}

func TestEncodeIsStableAndBounded(t *testing.T) {
	a := Snapshot{Complete: true, Entries: []Entry{{Kind: KindPort, Key: "tcp:all:22"}, {Kind: KindPackage, Key: "dpkg:b", Version: "1"}, {Kind: KindPackage, Key: "dpkg:a", Version: "1"}}}
	b := Snapshot{Complete: true, Entries: []Entry{{Kind: KindPackage, Key: "dpkg:a", Version: "1"}, {Kind: KindPackage, Key: "dpkg:b", Version: "1"}, {Kind: KindPort, Key: "tcp:all:22"}, {Kind: KindPort, Key: "tcp:all:22"}}}
	_, ha, _ := Encode(a)
	_, hb, _ := Encode(b)
	if ha != hb {
		t.Fatal("the same machine must give the same hash whatever the order")
	}
	var many Snapshot
	many.Complete = true
	for i := 0; i < MaxEntries+50; i++ {
		many.Add(Entry{Kind: KindPackage, Key: "dpkg:p" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26)), Version: "1"})
	}
	out := normalize(many)
	if len(out.Entries) > MaxEntries {
		t.Fatalf("not bounded: %d", len(out.Entries))
	}
}
