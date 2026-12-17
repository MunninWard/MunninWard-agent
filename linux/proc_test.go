package linux

import (
	"math"
	"strings"
	"testing"
)

func TestParseProcStatAndCPUPercent(t *testing.T) {
	first, cpus, ok := parseProcStat("cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 50 0 50 350 50 0 0 0\ncpu1 50 0 50 350 50 0 0 0\nintr 1\n")
	if !ok || cpus != 2 || first.total != 1000 || first.idle != 800 {
		t.Fatalf("parse: %+v %d %v", first, cpus, ok)
	}
	second, _, _ := parseProcStat("cpu  400 0 100 1000 100 0 0 0 0 0\n")
	percent, ok := cpuPercent(first, second)
	if !ok || math.Abs(percent-50) > 0.001 { // 600 jiffies, 300 of them idle
		t.Fatalf("cpu percent %v", percent)
	}
}

func TestParseMeminfo(t *testing.T) {
	total, available, ok := parseMeminfo("MemTotal:       16000000 kB\nMemFree:  1000 kB\nMemAvailable:    4000000 kB\n")
	if !ok || total != 16000000*1024 || available != 4000000*1024 {
		t.Fatalf("got %d %d %v", total, available, ok)
	}
	_, available, _ = parseMeminfo("MemTotal: 100 kB\nMemFree: 10 kB\nBuffers: 5 kB\nCached: 20 kB\n")
	if available != 35*1024 {
		t.Fatalf("fallback available %d", available)
	}
}

func TestParseMountsKeepsRealFileSystems(t *testing.T) {
	mounts := parseMounts(strings.Join([]string{
		"/dev/sda1 / ext4 rw 0 0",
		"proc /proc proc rw 0 0",
		"tmpfs /run tmpfs rw 0 0",
		`/dev/sdb1 /mnt/my\040data xfs rw 0 0`,
		"/dev/sda1 / ext4 rw 0 0",
	}, "\n"))
	if len(mounts) != 2 || mounts[0].path != "/" || mounts[1].path != "/mnt/my data" {
		t.Fatalf("mounts %+v", mounts)
	}
}

func TestParseCounters(t *testing.T) {
	disk := parseDiskstats("   8       0 sda 10 0 100 0 20 0 200 0 0 0 0\n   8       1 sda1 10 0 100 0 20 0 200 0 0 0 0\n   7  0 loop0 1 0 999 0 1 0 999 0 0 0 0\n", map[string]bool{"sda": true})
	if disk.a != 100*512 || disk.b != 200*512 {
		t.Fatalf("diskstats %+v", disk)
	}
	net := parseNetDev("Inter-|   Receive\n face |bytes packets\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n")
	if net.a != 1000 || net.b != 2000 {
		t.Fatalf("netdev %+v", net)
	}
}

func TestParseLoadavgAndOSRelease(t *testing.T) {
	l1, l5, l15, ok := parseLoadavg("0.50 1.25 2.00 1/123 4567\n")
	if !ok || l1 != 0.5 || l5 != 1.25 || l15 != 2 {
		t.Fatalf("loadavg %v %v %v", l1, l5, l15)
	}
	if got := parseOSRelease("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n"); got != "Ubuntu 24.04 LTS" {
		t.Fatalf("os-release %q", got)
	}
}

func TestSystemdUnit(t *testing.T) {
	unit := SystemdUnit("/usr/local/bin/muninnward-agent", "/var/lib/muninnward-agent")
	for _, want := range []string{
		"ExecStart=/usr/local/bin/muninnward-agent run",
		"Restart=always",
		"WantedBy=multi-user.target",
		"ReadWritePaths=/var/lib/muninnward-agent /usr/local/bin /etc/systemd/system",
		"After=network-online.target",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit misses %q:\n%s", want, unit)
		}
	}
}

func TestParseJournalLine(t *testing.T) {
	entry, ok := parseJournalLine([]byte(`{"__CURSOR":"s=abc;i=1","__REALTIME_TIMESTAMP":"1764590400000000","PRIORITY":"3","MESSAGE":"Failed password for root","_SYSTEMD_UNIT":"ssh.service","SYSLOG_IDENTIFIER":"sshd","_PID":"42","_COMM":"sshd","_UID":"0","_EXE":"/usr/sbin/sshd"}`))
	if !ok || entry.Cursor != "s=abc;i=1" || entry.Message != "Failed password for root" || entry.Unit != "ssh.service" {
		t.Fatalf("entry %+v", entry)
	}
	if journalSeverity(entry.Priority) != "error" || entry.Time.Unix() != 1764590400 {
		t.Fatalf("severity/time %+v", entry)
	}
	if sender := entry.sender(); sender["comm"] != "sshd" || sender["uid"] != "0" || sender["exe"] != "/usr/sbin/sshd" {
		t.Fatalf("sender %+v", sender)
	}
	binary, ok := parseJournalLine([]byte(`{"__CURSOR":"c","MESSAGE":[104,105]}`))
	if !ok || binary.Message != "hi" || journalSeverity(binary.Priority) != "info" {
		t.Fatalf("binary message %+v", binary)
	}
	if _, ok := parseJournalLine([]byte(`{"MESSAGE":"no cursor"}`)); ok {
		t.Fatal("entry without cursor accepted")
	}
}

func TestJournalctlArgs(t *testing.T) {
	fresh := strings.Join(journalctlArgs("", "nginx.service", "warning", ""), " ")
	if !strings.Contains(fresh, "--lines=0") || !strings.Contains(fresh, "--priority=0..4") || !strings.Contains(fresh, "--unit=nginx.service") {
		t.Fatalf("fresh args %s", fresh)
	}
	resumed := strings.Join(journalctlArgs("s=1", "", "debug", "/host/var/log/journal"), " ")
	if !strings.Contains(resumed, "--after-cursor=s=1") || strings.Contains(resumed, "--lines") ||
		!strings.Contains(resumed, "--priority=0..7") || !strings.Contains(resumed, "--directory=/host/var/log/journal") {
		t.Fatalf("resumed args %s", resumed)
	}
}
