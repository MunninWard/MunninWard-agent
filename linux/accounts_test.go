package linux

import (
	"strings"
	"testing"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

const (
	testPasswd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alice:x:1000:1000:Alice Example,,,:/home/alice:/bin/bash
locked:x:1001:1001::/home/locked:/bin/bash
expired:x:1002:1002::/home/expired:/bin/bash
open:x:1003:1003::/home/open:/bin/sh
svc:x:998:998::/nonexistent:/bin/false
+nis::::::
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`
	testShadow = `root:*:19000:0:99999:7:::
daemon:*:19000:0:99999:7:::
alice:$y$j9T$hashhashhash:19000:0:99999:7:::
locked:!$6$hashhashhash:19000:0:99999:7:::
expired:$6$hashhashhash:19000:0:99999:7::1:
open::19000:0:99999:7:::
svc:!:19000::::::
nobody:*:19000:0:99999:7:::
`
	testGroup = `root:x:0:
daemon:x:1:
sudo:x:27:alice
alice:x:1000:
locked:x:1001:
expired:x:1002:
open:x:1003:
svc:x:998:
docker:x:999:alice,open
nogroup:x:65534:
`
)

func accountsByName(snapshot inventory.Snapshot) map[string]inventory.Account {
	out := map[string]inventory.Account{}
	for _, account := range snapshot.Accounts {
		out[account.Name] = account
	}
	return out
}

func TestParseAccounts(t *testing.T) {
	snapshot := parseAccounts(accountFiles{
		passwd: testPasswd, shadow: testShadow, group: testGroup, loginDefs: "UID_MIN\t\t 1000\n",
		shadowReadable: true, groupReadable: true,
	}, 20000)
	if !snapshot.Complete || len(snapshot.Accounts) != 8 {
		t.Fatalf("complete=%v accounts=%d %v", snapshot.Complete, len(snapshot.Accounts), snapshot.Problems)
	}
	accounts := accountsByName(snapshot)
	for name, want := range map[string]struct {
		kind, password  string
		disabled, admin bool
	}{
		"root":    {inventory.TypeSystem, inventory.PasswordNone, false, true},
		"alice":   {inventory.TypePerson, inventory.PasswordSet, false, true},
		"locked":  {inventory.TypePerson, inventory.PasswordLocked, true, false},
		"expired": {inventory.TypePerson, inventory.PasswordSet, true, false},
		"open":    {inventory.TypePerson, inventory.PasswordEmpty, false, false},
		"svc":     {inventory.TypeSystem, inventory.PasswordNone, false, false},
		"nobody":  {inventory.TypeSystem, inventory.PasswordNone, false, false},
	} {
		got := accounts[name]
		if got.Type != want.kind || got.Password != want.password || got.Disabled != want.disabled || got.Admin != want.admin {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	if groups := strings.Join(accounts["alice"].Groups, ","); groups != "sudo,docker,alice" {
		t.Errorf("alice's groups: %s", groups)
	}

	data, _, err := inventory.Encode(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hashhash", "$6$", "$y$", "Alice Example"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("the snapshot holds %q", secret)
		}
	}
}

func TestAccountsAreIncompleteWithoutShadow(t *testing.T) {
	snapshot := parseAccounts(accountFiles{passwd: testPasswd, group: testGroup, groupReadable: true}, 20000)
	if snapshot.Complete {
		t.Fatal("a snapshot without /etc/shadow must not be complete")
	}
	if got := accountsByName(snapshot)["alice"].Password; got != inventory.PasswordUnknown {
		t.Fatalf("password state without shadow: %s", got)
	}
}
