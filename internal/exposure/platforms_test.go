package exposure

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MunninWard/MunninWard-agent/internal/watch"
)

func u32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }

// netPort puts a port in the low 16 bits of a 32-bit value in network byte order, as Windows does.
func netPort(p int) []byte { return []byte{byte(p >> 8), byte(p), 0, 0} }

func cat(parts ...[]byte) []byte {
	return append([]byte(nil), []byte(strings.Join(func() []string {
		var s []string
		for _, p := range parts {
			s = append(s, string(p))
		}
		return s
	}(), ""))...)
}

func TestParseWindowsTables(t *testing.T) {
	listen := cat(u32(2), []byte{0, 0, 0, 0}, netPort(445), u32(0), netPort(0), u32(4)) // 0.0.0.0:445, pid 4
	established := cat(u32(5), []byte{127, 0, 0, 1}, netPort(50000), []byte{127, 0, 0, 1}, netPort(443), u32(99))
	local := cat(u32(2), []byte{127, 0, 0, 1}, netPort(8080), u32(0), netPort(0), u32(1234))
	table := cat(u32(3), listen, established, local)
	got := ParseTCPTable(table, false)
	if len(got) != 2 || got[0].Port != 445 || got[0].PID != 4 || got[1].Addr != netip.MustParseAddr("127.0.0.1") || got[1].Port != 8080 {
		t.Fatalf("tcp: %+v", got)
	}
	udp := ParseUDPTable(cat(u32(1), []byte{0, 0, 0, 0}, netPort(5353), u32(777)), false)
	if len(udp) != 1 || udp[0].Port != 5353 || udp[0].PID != 777 || udp[0].Proto != "udp" {
		t.Fatalf("udp: %+v", udp)
	}
	// A table that claims more rows than it holds ends the list instead of reading past it.
	if got := ParseTCPTable(cat(u32(50), listen[:20]), false); len(got) != 0 {
		t.Fatalf("truncated: %+v", got)
	}
	if got := ParseTCPTable(nil, true); got != nil {
		t.Fatalf("empty: %+v", got)
	}
	v6 := make([]byte, 56)
	copy(v6[20:24], netPort(3389))
	copy(v6[48:52], u32(2))
	copy(v6[52:56], u32(88))
	v6[15] = 1 // ::1
	got6 := ParseTCPTable(cat(u32(1), v6), true)
	if len(got6) != 1 || got6[0].Port != 3389 || got6[0].PID != 88 || got6[0].Addr != netip.MustParseAddr("::1") {
		t.Fatalf("tcp6: %+v", got6)
	}
}

func TestWinListenersNamesEachProcessOnce(t *testing.T) {
	calls := 0
	out := WinListeners([]WinSocket{
		{Proto: "tcp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 80, PID: 10},
		{Proto: "tcp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 443, PID: 10},
	}, func(pid uint32) (string, string) { calls++; return "nginx.exe", `C:\nginx\nginx.exe` })
	if calls != 1 || len(out) != 2 || out[1].Program != "nginx.exe" {
		t.Fatalf("calls %d out %+v", calls, out)
	}
}

type fakeRegistry map[string][]watch.RegValue

func (f fakeRegistry) SubKeys(_, path string) ([]string, error) {
	var names []string
	prefix := path + `\`
	for key := range f {
		if rest, ok := strings.CutPrefix(key, prefix); ok && !strings.Contains(rest, `\`) {
			names = append(names, rest)
		}
	}
	return names, nil
}

func (f fakeRegistry) Values(_, path string) ([]watch.RegValue, error) { return f[path], nil }

func TestCollectWindowsPackages(t *testing.T) {
	reg := fakeRegistry{
		currentVersionKey:            {{Name: "CurrentBuildNumber", Str: "22631"}},
		uninstallKeys[0] + `\{A}`:    {{Name: "DisplayName", Str: "7-Zip 23.01"}, {Name: "DisplayVersion", Str: "23.01"}},
		uninstallKeys[0] + `\KB5000`: {{Name: "DisplayName", Str: "Security Update KB5000"}, {Name: "ParentKeyName", Str: "OperatingSystem"}},
		uninstallKeys[1] + `\{B}`:    {{Name: "DisplayName", Str: "Hidden"}, {Name: "SystemComponent", Num: 1, IsNum: true}},
		uninstallKeys[1] + `\{C}`:    {{Name: "DisplayName", Str: "Notepad++"}, {Name: "DisplayVersion", Str: "8.6"}},
		uninstallKeys[1] + `\{D}`:    {{Name: "DisplayVersion", Str: "1.0"}},
	}
	s := New()
	CollectWindowsPackages(reg, &s)
	got := map[string]string{}
	for _, e := range s.Entries {
		got[e.Key] = e.Version
	}
	if len(got) != 2 || got["win:7-Zip 23.01"] != "23.01" || got["win:Notepad++"] != "8.6" {
		t.Fatalf("got %v", got)
	}
	if s.System == nil || s.System.ID != "windows" || s.System.Version != "22631" {
		t.Fatalf("system %+v", s.System)
	}
}

func TestParseLsof(t *testing.T) {
	out := "p123\ncsshd\nn*:22\nn[::1]:631\np456\ncPostgres\nn127.0.0.1:5432\nn10.0.0.2:5000->10.0.0.9:443\nnbad\n"
	got := ParseLsof(out, "tcp")
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Program != "sshd" || got[0].Port != 22 || got[0].Scope() != ScopeAll {
		t.Fatalf("ssh: %+v", got[0])
	}
	if got[1].Scope() != ScopeLocal || got[2].Program != "Postgres" || got[2].Scope() != ScopeLocal {
		t.Fatalf("local: %+v %+v", got[1], got[2])
	}
}

func TestCollectDarwin(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "System/Library/CoreServices/SystemVersion.plist"),
		`<?xml version="1.0"?><plist version="1.0"><dict><key>ProductVersion</key><string>14.4</string></dict></plist>`)
	write(t, filepath.Join(root, "Applications/Foo.app/Contents/Info.plist"),
		`<plist><dict><key>CFBundleIdentifier</key><string>com.example.foo</string><key>CFBundleShortVersionString</key><string>2.1</string></dict></plist>`)
	write(t, filepath.Join(root, "Applications/Bin.app/Contents/Info.plist"), "bplist00....")
	if err := os.MkdirAll(filepath.Join(root, "opt/homebrew/Cellar/jq/1.7.1"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "/usr/sbin/lsof" && args[2] == "0" && strings.Contains(strings.Join(args, " "), "TCP"):
			return []byte("p1\ncsshd\nn*:22\n"), nil
		case name == "/usr/sbin/lsof":
			return nil, errors.New("exit status 1")
		case name == "/usr/bin/plutil":
			return []byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.example.bin</string><key>CFBundleShortVersionString</key><string>9</string></dict></plist>`), nil
		}
		return nil, errors.New("unexpected")
	}
	s := CollectDarwin(root, run)
	got := map[string]string{}
	for _, e := range s.Entries {
		got[e.Key] = e.Version
	}
	for key, version := range map[string]string{"macapp:com.example.foo": "2.1", "macapp:com.example.bin": "9", "brew:jq": "1.7.1", "tcp:all:22": ""} {
		if v, ok := got[key]; !ok || v != version {
			t.Errorf("%s: %q %v (all: %v)", key, v, ok, got)
		}
	}
	if !s.Complete || s.System == nil || s.System.Version != "14.4" {
		t.Fatalf("complete %v system %+v problems %v", s.Complete, s.System, s.Problems)
	}
}
