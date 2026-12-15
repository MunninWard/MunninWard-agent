package exposure

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

const dpkgSample = `Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.11-1~deb12u2
Description: Secure Sockets Layer toolkit
 more text that must be skipped

Package: oldthing
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0

Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl (3.0.11-1~deb12u2)
Version: 3.0.11-1~deb12u2+b1

Package: libc6
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Version: 2.36-9+deb12u4

Package: libc6
Status: install ok installed
Architecture: i386
Version: 2.36-9+deb12u4
`

func TestParseDpkgStatusKeepsOnlyInstalledPackages(t *testing.T) {
	entries := parseDpkgStatus(strings.NewReader(dpkgSample))
	got := map[string]string{}
	for _, e := range entries {
		got[e.Key] = e.Version
	}
	if len(got) != 4 || got["dpkg:openssl:amd64"] != "3.0.11-1~deb12u2" || got["dpkg:libc6:i386"] == "" {
		t.Fatalf("got %v", got)
	}
	if _, removed := got["dpkg:oldthing:amd64"]; removed {
		t.Fatal("a package that is only configuration files is not installed")
	}
}

func TestParseApkAndRpm(t *testing.T) {
	apk := parseApkInstalled(strings.NewReader("C:Q1abc\nP:musl\nV:1.2.4-r2\nA:x86_64\no:musl\n\nP:libssl3\nV:3.1.4-r5\no:openssl\n\n"))
	if len(apk) != 2 || apk[0].Key != "apk:musl" || apk[0].Source != "" || apk[1].Source != "openssl" {
		t.Fatalf("apk: %+v", apk)
	}
	rpm := parseRpm("bash\t(none):5.1.8-6.el9\tx86_64\nopenssl\t1:3.0.7-24.el9\tx86_64\ngpg-pubkey\t(none):abc-def\t(none)\n\n")
	if len(rpm) != 2 || rpm[0].Version != "5.1.8-6.el9" || rpm[1].Version != "1:3.0.7-24.el9" || rpm[1].Key != "rpm:openssl:x86_64" {
		t.Fatalf("rpm: %+v", rpm)
	}
}

func TestParseOSRelease(t *testing.T) {
	system := parseOSRelease("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n")
	if system == nil || system.ID != "debian" || system.Version != "12" {
		t.Fatalf("%+v", system)
	}
	if parseOSRelease("NAME=x\n") != nil {
		t.Fatal("no ID, no system")
	}
}

func TestCollectLinuxListsPackagesAndSystem(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, dpkgStatus), dpkgSample)
	write(t, filepath.Join(root, osRelease), "ID=ubuntu\nVERSION_ID=\"22.04\"\n")
	snapshot := CollectLinux(root)
	if snapshot.System == nil || snapshot.System.ID != "ubuntu" || snapshot.System.Version != "22.04" {
		t.Fatalf("system: %+v", snapshot.System)
	}
	if !snapshot.Complete {
		t.Fatalf("incomplete: %v", snapshot.Problems)
	}
	packages := 0
	for _, e := range snapshot.Entries {
		if e.Kind == KindPackage {
			packages++
		}
	}
	if packages != 4 {
		t.Fatalf("packages: %d", packages)
	}
}

func TestMachineWithoutKnownPackageManagerIsIncomplete(t *testing.T) {
	old := runRpm
	runRpm = func(context.Context, string) ([]byte, error) { return nil, context.Canceled }
	defer func() { runRpm = old }()
	snapshot := CollectLinux(t.TempDir())
	if snapshot.Complete {
		t.Fatal("no package manager must not read as 'nothing installed'")
	}
	found := false
	for _, p := range snapshot.Problems {
		if p == "packages_unknown_manager" {
			found = true
		}
	}
	if !found {
		t.Fatalf("problems: %v", snapshot.Problems)
	}
}

func TestPackageSecretsAreNotInTheSnapshot(t *testing.T) {
	data, _, err := Encode(Snapshot{Complete: true, Entries: []Entry{{Kind: KindPackage, Key: "dpkg:a:amd64", Version: "1\x00\n2"}}})
	if err != nil || strings.ContainsAny(string(data), "\x00") {
		t.Fatalf("control characters must be dropped: %q %v", data, err)
	}
}

func TestSourcePackageIsKept(t *testing.T) {
	entries := parseDpkgStatus(strings.NewReader(dpkgSample))
	for _, e := range entries {
		if e.Key == "dpkg:libssl3:amd64" && e.Source != "openssl (3.0.11-1~deb12u2)" {
			t.Fatalf("source of libssl3: %q", e.Source)
		}
		if e.Key == "dpkg:openssl:amd64" && e.Source != "" {
			t.Fatalf("a package built from itself has no source: %q", e.Source)
		}
	}
}
