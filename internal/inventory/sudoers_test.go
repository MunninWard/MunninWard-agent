package inventory

import (
	"errors"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// fakeFiles serves a map of files; a directory is what the paths below it make it.
func fakeFiles(files map[string]string, broken ...string) ConfigFiles {
	return ConfigFiles{
		Read: func(file string) ([]byte, error) {
			if slices.Contains(broken, file) {
				return nil, errors.New("permission denied")
			}
			content, ok := files[file]
			if !ok {
				return nil, fs.ErrNotExist
			}
			return []byte(content), nil
		},
		List: func(dir string) ([]string, error) {
			var names []string
			for file := range files {
				if name, ok := strings.CutPrefix(file, dir+"/"); ok && !strings.Contains(name, "/") {
					names = append(names, name)
				}
			}
			if names == nil {
				return nil, fs.ErrNotExist
			}
			return names, nil
		},
	}
}

const testSudoers = `# This file MUST be edited with visudo.
Defaults	env_reset
Defaults:carol !authenticate
User_Alias OPS = bob, carol : DBA = dave
Cmnd_Alias RESTART = /usr/bin/systemctl restart *, \
	/usr/sbin/service * restart
root	ALL=(ALL:ALL) ALL
%sudo	ALL=(ALL:ALL) ALL
%#4000 ALL=(postgres) /usr/bin/psql # the DBAs
OPS ALL = NOPASSWD: RESTART, PASSWD: /usr/bin/journalctl
#1005 web1 = (root) NOPASSWD: ALL
ALL,!eve ALL = /usr/bin/uptime
@includedir /etc/sudoers.d
`

func sudoers(t *testing.T) *Sudoers {
	t.Helper()
	loaded, err := LoadSudoers(fakeFiles(map[string]string{
		"/etc/sudoers":                 testSudoers,
		"/etc/sudoers.d/zz-backdoor":   "mallory ALL=(ALL) NOPASSWD:ALL\n",
		"/etc/sudoers.d/README.md":     "alice ALL=(ALL) ALL\n",
		"/etc/sudoers.d/90-cloud-init": "# comment only\n",
	}), "/etc/sudoers")
	if err != nil {
		t.Fatal(err)
	}
	return loaded
}

func TestSudoers(t *testing.T) {
	loaded := sudoers(t)
	for _, test := range []struct {
		user SudoUser
		full bool
		want []string
	}{
		{SudoUser{Name: "root", UID: "0"}, true, []string{"sudo: (ALL:ALL) ALL", "sudo: (root) /usr/bin/uptime"}},
		{SudoUser{Name: "alice", UID: "1000", Groups: []string{"alice", "sudo"}}, true,
			[]string{"sudo: (ALL:ALL) ALL [via %sudo]", "sudo: (root) /usr/bin/uptime"}},
		{SudoUser{Name: "bob", UID: "1001"}, false, []string{
			"sudo: (root) NOPASSWD: /usr/bin/systemctl restart *, /usr/sbin/service * restart",
			"sudo: (root) /usr/bin/journalctl", "sudo: (root) /usr/bin/uptime",
		}},
		{SudoUser{Name: "dave", UID: "1003", Groups: []string{"db"}, GroupIDs: map[string]string{"4000": "db"}}, false,
			[]string{"sudo: (postgres) /usr/bin/psql [via %db]", "sudo: (root) /usr/bin/uptime"}},
		{SudoUser{Name: "fred", UID: "1005"}, true, []string{"sudo on web1: (root) NOPASSWD: ALL", "sudo: (root) /usr/bin/uptime"}},
		{SudoUser{Name: "mallory", UID: "1006"}, true, []string{"sudo: (ALL) NOPASSWD: ALL", "sudo: (root) /usr/bin/uptime"}},
		{SudoUser{Name: "eve", UID: "1007"}, false, []string{}},
	} {
		privileges, full := loaded.For(test.user)
		slices.Sort(privileges)
		slices.Sort(test.want)
		if full != test.full || !reflect.DeepEqual(privileges, test.want) {
			t.Errorf("%s: full=%v %q", test.user.Name, full, privileges)
		}
	}
	carol, _ := loaded.For(SudoUser{Name: "carol", UID: "1002"})
	if !slices.Contains(carol, "sudo: no password required (Defaults)") {
		t.Errorf("carol: %q", carol)
	}
}

func TestSudoersThatCannotBeRead(t *testing.T) {
	missing, err := LoadSudoers(fakeFiles(nil), "/etc/sudoers")
	if err != nil {
		t.Fatalf("a machine without sudo: %v", err)
	}
	if privileges, full := missing.For(SudoUser{Name: "root"}); full || privileges == nil || len(privileges) != 0 {
		t.Fatalf("%q %v", privileges, full)
	}
	files := map[string]string{"/etc/sudoers": "@includedir /etc/sudoers.d\n", "/etc/sudoers.d/a": "x"}
	if _, err := LoadSudoers(fakeFiles(files, "/etc/sudoers.d/a"), "/etc/sudoers"); err == nil {
		t.Fatal("an unreadable include was ignored")
	}
	if _, err := LoadSudoers(fakeFiles(map[string]string{"/etc/sudoers": "@include /etc/sudoers\n"}), "/etc/sudoers"); err == nil {
		t.Fatal("a file that includes itself was accepted")
	}
}

func TestLongAndManyEntriesStillShowChanges(t *testing.T) {
	long := Via("sudo: (root) "+strings.Repeat("/usr/bin/true, ", 40)+"/bin/bash", "ops")
	other := Via("sudo: (root) "+strings.Repeat("/usr/bin/true, ", 40)+"/bin/zsh", "ops")
	if got, want := shorten(long), shorten(other); got == want || len(got) > maxTextLen || !strings.HasSuffix(got, " [via %ops]") {
		t.Fatalf("%q %q", got, want)
	}
	entries := make([]string, 0, 80)
	for i := range 80 {
		entries = append(entries, "key "+strings.Repeat("k", i+1))
	}
	first := listed(entries)
	entries[79] = "key planted"
	if len(first) != MaxListed || reflect.DeepEqual(first, listed(entries)) || listed(nil) != nil {
		t.Fatalf("%d entries", len(first))
	}
}
