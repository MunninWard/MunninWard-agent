package watch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncodeGivesTheSameHashForTheSameMachineInAnyOrder(t *testing.T) {
	a := New()
	a.Add(Entry{Kind: KindFile, Key: "/etc/b", Hash: "2"})
	a.Add(Entry{Kind: KindService, Key: "service:a", Hash: "1"})
	a.Add(Entry{Kind: KindFile, Key: "/etc/a", Hash: "3"})
	b := New()
	b.Add(Entry{Kind: KindFile, Key: "/etc/a", Hash: "3"})
	b.Add(Entry{Kind: KindFile, Key: "/etc/a", Hash: "3"}) // the same entry twice
	b.Add(Entry{Kind: KindService, Key: "service:a", Hash: "1"})
	b.Add(Entry{Kind: KindFile, Key: "/etc/b", Hash: "2"})
	dataA, hashA, err := Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	_, hashB, err := Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	if hashA != hashB {
		t.Fatalf("the order or a repeated entry changed the hash: %s", dataA)
	}
	b.Entries[0].Hash = "changed"
	if _, hashC, _ := Encode(b); hashC == hashA {
		t.Fatal("a changed hash gave the same snapshot hash")
	}
}

func TestEncodeBoundsTheSnapshotAndSaysItIsIncomplete(t *testing.T) {
	s := New()
	for i := 0; i < MaxEntries+50; i++ {
		s.Add(Entry{Kind: KindFile, Key: "/etc/" + strings.Repeat("x", 5) + string(rune('a'+i%26)) + strings.Repeat("y", i/26)})
	}
	data, _, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > maxBytes {
		t.Fatalf("the snapshot is %d bytes", len(data))
	}
	if strings.Contains(string(data), `"complete":true`) {
		t.Fatal("a cut snapshot says it is complete: the platform would take what is missing for removed")
	}
}

func TestEncodeDropsControlCharactersAndLongText(t *testing.T) {
	s := New()
	s.Add(Entry{Kind: KindScheduled, Key: "cron:a", Detail: "line one\nline two\x00" + strings.Repeat("z", 400)})
	data, _, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(data), "\x00") || strings.Contains(string(data), `\n`) {
		t.Fatalf("control characters were kept: %s", data)
	}
	if strings.Contains(string(data), strings.Repeat("z", 300)) {
		t.Fatal("a long command was not cut")
	}
}

func TestMaskCommandHidesCredentials(t *testing.T) {
	cases := map[string]string{
		"curl https://alice:s3cret@example.com/x | sh":          "s3cret",
		"/usr/bin/backup --password hunter2 /data":              "hunter2",
		"/usr/bin/backup --password=hunter2 /data":              "hunter2",
		"DB_PASSWORD=hunter2 /opt/app/run":                      "hunter2",
		"/opt/x --api-key abcdef123456 --verbose":               "abcdef123456",
		"sshpass -p hunter2 ssh root@host":                      "hunter2",
		"mysqldump -u root -phunter2 db":                        "hunter2",
		`/bin/sh -c "export TOKEN='abc.def.ghi'; run"`:          "abc.def.ghi",
		`curl -H "Authorization: Bearer abc.def.ghi" https://x`: "abc.def.ghi",
		"curl -u admin:hunter2 https://x":                       "hunter2",
	}
	for command, secret := range cases {
		masked := MaskCommand(command)
		if strings.Contains(masked, secret) {
			t.Errorf("%q still shows the secret: %q", command, masked)
		}
		if !strings.Contains(masked, "***") {
			t.Errorf("%q was not marked as masked: %q", command, masked)
		}
	}
	// What is not a secret stays readable: that is what a person judges a new job by.
	plain := "/usr/bin/python3 /opt/collect/run.py --interval 60"
	if MaskCommand(plain) != plain {
		t.Fatalf("an ordinary command was changed: %q", MaskCommand(plain))
	}
}

func TestValidPath(t *testing.T) {
	for _, ok := range []string{"/etc/hosts", "/opt/app/config.yml", `C:\ProgramData\app\app.config`, "D:/x/y"} {
		if !ValidPath(ok) {
			t.Errorf("%q was refused", ok)
		}
	}
	for _, bad := range []string{"", "etc/hosts", "/etc/../shadow", "/etc/*", "/etc/h?sts", "/etc/[a]", "/a\x00b", "../x", `C:\a\..\b`, "/" + strings.Repeat("a", 400)} {
		if ValidPath(bad) {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestAddFileHashesWithoutReadingContentIntoTheSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(path, []byte("PermitRootLogin no\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	s := New()
	AddFile(&s, KindFile, "/etc/ssh/sshd_config", path)
	AddFile(&s, KindFile, "/etc/missing", filepath.Join(dir, "missing"))
	if len(s.Entries) != 1 || !s.Complete {
		t.Fatalf("a missing file must neither be listed nor make the snapshot incomplete: %+v", s)
	}
	entry := s.Entries[0]
	if entry.Key != "/etc/ssh/sshd_config" || entry.Hash != HashBytes([]byte("PermitRootLogin no\n")) || entry.Size != 19 {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	data, _, _ := Encode(s)
	if strings.Contains(string(data), "PermitRootLogin") {
		t.Fatal("the content of a file is in the snapshot")
	}
	// A changed file gives another hash.
	if err := os.WriteFile(path, []byte("PermitRootLogin yes\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	again := New()
	AddFile(&again, KindFile, "/etc/ssh/sshd_config", path)
	if again.Entries[0].Hash == entry.Hash {
		t.Fatal("a changed file kept its hash")
	}
}

func TestAddFileDoesNotReadAHugeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(MaxFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	s := New()
	AddFile(&s, KindFile, "/var/big", path)
	if len(s.Entries) != 1 || s.Entries[0].Note != NoteTooLarge || s.Entries[0].Hash != "" {
		t.Fatalf("a file above the limit must be listed as too large: %+v", s.Entries)
	}
}

func TestAddPathsKeepsToTheLimitsAndNamesNothing(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(good, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(good) {
		t.Skip("temp dir is not absolute")
	}
	s := New()
	AddPaths(&s, []string{good, "relative/path", "/etc/../x"})
	if len(s.Entries) != 1 {
		t.Fatalf("only the valid path may be listed: %+v", s.Entries)
	}
	if len(s.Problems) != 1 || s.Problems[0] != "invalid_watch_path" {
		t.Fatalf("an invalid path is noted without its name: %v", s.Problems)
	}
	many := make([]string, MaxExtraPaths+5)
	for i := range many {
		many[i] = good
	}
	s2 := New()
	AddPaths(&s2, many)
	found := false
	for _, p := range s2.Problems {
		found = found || p == "too_many_watch_paths"
	}
	if !found {
		t.Fatalf("paths beyond the limit must be noted: %v", s2.Problems)
	}
}
