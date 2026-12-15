package linux

import (
	"net/netip"
	"testing"
	"time"
)

func TestNames(t *testing.T) {
	for name, want := range map[string]bool{
		"alice": true, "svc_backup": true, "a.b-c": true, "user$": true, "_x": true,
		"": false, "-x": false, "1abc": false, "a b": false, "a;b": false, "a/b": false, "alice\n": false,
	} {
		if got := validAccountName(name); got != want {
			t.Errorf("account %q = %v", name, got)
		}
	}
	for session, want := range map[string]bool{
		"pts/0": true, "pts/123": true, "tty1": true, "ttyS0": true,
		"": false, "pts/": false, "pts/../x": false, "/dev/pts/0": false, "pts/0 x": false,
	} {
		if got := validSession(session); got != want {
			t.Errorf("session %q = %v", session, got)
		}
	}
}

func TestPreviousStateRoundTrips(t *testing.T) {
	for _, state := range []shadowState{{}, {Expire: "20000"}, {PasswordLocked: true}, {PasswordLocked: true, Expire: "1"}} {
		back, ok := parsePrevious(state.previousText())
		if !ok || back != state {
			t.Errorf("%+v -> %q -> %+v %v", state, state.previousText(), back, ok)
		}
	}
	for _, bad := range []string{"", "locked=2;expire=", "locked=0", "locked=0;expire=abc", "expire=1", "locked=0;expire=-5"} {
		if _, ok := parsePrevious(bad); ok {
			t.Errorf("%q must not be accepted", bad)
		}
	}
}

func TestSshdSessionProcessMatching(t *testing.T) {
	for cmdline, want := range map[string]bool{
		"sshd: bob@pts/0\x00":                true,
		"sshd: bob@pts/0,pts/1\x00":          true,
		"sshd-session: bob@pts/0\x00":        true,
		"sshd-session: bob@pts/1\x00":        false,
		"sshd: bob [priv]\x00":               false,
		"sshd: bob@pts/00\x00":               false,
		"sshd: bobby@pts/0\x00":              false,
		"sshd: alice@pts/0\x00":              false,
		"sshd: bob@notty\x00":                false,
		"/bin/bash\x00-c\x00sshd: bob@pts/0": false,
	} {
		if got := sshdSessionMatches(cmdline, "bob", "pts/0"); got != want {
			t.Errorf("%q = %v", cmdline, got)
		}
	}
}

func TestTerminalNumbers(t *testing.T) {
	// /dev/pts/0 is device 136,0 and /dev/pts/300 is 136,300: the number in /proc/PID/stat is
	// major<<8 | minor, with the high bits of the minor shifted up.
	rdev := func(major, minor uint64) uint64 {
		return (major&0xfff)<<8 | (minor & 0xff) | (minor&^0xff)<<12
	}
	if got := encodeTTY(rdev(136, 0)); got != 136<<8 {
		t.Fatalf("pts/0 = %d", got)
	}
	if got := encodeTTY(rdev(136, 3)); got != 136<<8|3 {
		t.Fatalf("pts/3 = %d", got)
	}
	stat := "1234 (a ) b) c) S 1 1234 1234 34819 1234 4194560 0"
	tty, ok := ttyOfStat(stat)
	if !ok || tty != 34819 {
		t.Fatalf("tty = %d %v", tty, ok)
	}
	if _, ok := ttyOfStat("nonsense"); ok {
		t.Fatal("garbage must not parse")
	}
}

func TestNftText(t *testing.T) {
	v4 := netip.MustParsePrefix("203.0.113.0/24")
	if got := nftAddElement(v4, 90*time.Second); got != "add element inet muninnward blocked4 { 203.0.113.0/24 timeout 90s }\n" {
		t.Fatal(got)
	}
	if got := nftDeleteElement(netip.MustParsePrefix("2001:db8::1/128")); got != "delete element inet muninnward blocked6 { 2001:db8::1 }\n" {
		t.Fatal(got)
	}
}

func TestWhatTheMachineDependsOn(t *testing.T) {
	route := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0102A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"eth0\t0002A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
	if got := defaultGateways4(route); len(got) != 1 || got[0] != netip.MustParseAddr("192.168.2.1") {
		t.Fatalf("v4 = %v", got)
	}
	route6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n" +
		"fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n"
	if got := defaultGateways6(route6); len(got) != 1 || got[0] != netip.MustParseAddr("fe80::1") {
		t.Fatalf("v6 = %v", got)
	}
	got := nameservers("# comment\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nsearch example.com\n")
	if len(got) != 2 || got[0] != netip.MustParseAddr("192.0.2.53") || got[1] != netip.MustParseAddr("fe80::1") {
		t.Fatalf("nameservers = %v", got)
	}
}
