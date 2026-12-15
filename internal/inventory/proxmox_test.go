package inventory

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

// A file built after the documented format of /etc/pve/user.cfg (not copied from a real machine).
// The names, addresses and the keys field are made up and must never reach the account list.
const sampleUserCfg = `user:root@pam:1:0:::root@example.test:::
user:alice@pve:1:0:Alice:Admin:alice@example.test:secret-comment:SECRETTFAKEY:
user:bob@pve:1:0:Bob:Ops:bob@example.test::::
user:carol@pve:0:0:::::::
user:dave@pve:1:1000:::::::
user:erin@pam:1:0::::::

group:admins:alice@pve:Administrators
group:ops:bob@pve,carol@pve:Operations

token:alice@pve!deploy:0:0:TOKENCOMMENT-A
token:bob@pve!backup:0:1:TOKENCOMMENT-B

role:Auditor:Sys.Audit:

acl:1:/:@admins:Administrator
acl:1:/vms:@ops:PVEVMAdmin
acl:0:/:erin@pam:Administrator
acl:1:/storage:bob@pve:PVEDatastoreUser,PVEAuditor
acl:1:/:alice@pve!deploy:Administrator
`

func proxmoxByName(t *testing.T) map[string]Account {
	t.Helper()
	byName := map[string]Account{}
	for _, account := range ParseProxmoxUsers(sampleUserCfg, 2000) {
		byName[account.Name] = account
	}
	return byName
}

func TestProxmoxUsersAreListedWithTheirGroupsAndRights(t *testing.T) {
	accounts := proxmoxByName(t)
	if len(accounts) != 6 {
		t.Fatalf("users: %d", len(accounts))
	}
	alice := accounts["alice@pve"]
	if alice.ID != "pve:alice@pve" || alice.Type != "person" || alice.Password != "unknown" || alice.Disabled {
		t.Errorf("alice: %+v", alice)
	}
	if !slices.Equal(alice.Groups, []string{"pve:admins"}) {
		t.Errorf("groups: %v", alice.Groups)
	}
	want := []string{
		"proxmox: API token deploy (the user's full rights)",
		"proxmox: Administrator on /",
	}
	for _, right := range want {
		if !slices.Contains(alice.Privileges, right) {
			t.Errorf("alice lacks %q: %v", right, alice.Privileges)
		}
	}
	// A token with privilege separation does not get the user's rights, and says so by omission.
	if !slices.Contains(accounts["bob@pve"].Privileges, "proxmox: API token backup") {
		t.Errorf("bob's token: %v", accounts["bob@pve"].Privileges)
	}
	if !slices.Equal(accounts["bob@pve"].Groups, []string{"pve:ops"}) {
		t.Errorf("bob's groups: %v", accounts["bob@pve"].Groups)
	}
}

func TestProxmoxAdministratorsAreFoundDirectlyAndThroughGroups(t *testing.T) {
	accounts := proxmoxByName(t)
	for name, admin := range map[string]bool{
		"root@pam":  true,  // Proxmox gives root everything
		"alice@pve": true,  // Administrator on / through the group admins
		"bob@pve":   false, // only on /vms and /storage
		"carol@pve": false,
		"erin@pam":  false, // Administrator on / without propagation is not all of it
	} {
		if accounts[name].Admin != admin {
			t.Errorf("%s: admin %v, want %v", name, accounts[name].Admin, admin)
		}
	}
	if !slices.Contains(accounts["root@pam"].Privileges, "proxmox: superuser (root@pam)") {
		t.Errorf("root: %v", accounts["root@pam"].Privileges)
	}
}

func TestProxmoxDisabledAndExpiredUsers(t *testing.T) {
	accounts := proxmoxByName(t)
	if !accounts["carol@pve"].Disabled {
		t.Error("enable=0 must be disabled")
	}
	if !accounts["dave@pve"].Disabled {
		t.Error("an expiry in the past must be disabled")
	}
	if accounts["bob@pve"].Disabled || accounts["root@pam"].Disabled {
		t.Error("enabled users must not be disabled")
	}
	// The expiry has not come yet at a time before it.
	for _, account := range ParseProxmoxUsers(sampleUserCfg, 500) {
		if account.Name == "dave@pve" && account.Disabled {
			t.Error("an expiry in the future must not be disabled")
		}
	}
}

func TestProxmoxPersonalDataAndKeysNeverReachTheAccountList(t *testing.T) {
	var all strings.Builder
	for _, account := range ParseProxmoxUsers(sampleUserCfg, 2000) {
		all.WriteString(strings.Join(append(append([]string{account.ID, account.Name, account.Shell, account.Home}, account.Groups...), account.Privileges...), "|"))
		all.WriteString("\n")
	}
	for _, secret := range []string{"SECRETTFAKEY", "secret-comment", "example.test", "Alice", "Operations", "TOKENCOMMENT"} {
		if strings.Contains(all.String(), secret) {
			t.Errorf("%q must not be in the account list:\n%s", secret, all.String())
		}
	}
}

func TestProxmoxUsersAreStableAndBounded(t *testing.T) {
	first := ParseProxmoxUsers(sampleUserCfg, 2000)
	second := ParseProxmoxUsers(sampleUserCfg, 2000)
	for i := range first {
		if first[i].Name != second[i].Name || !slices.Equal(first[i].Privileges, second[i].Privileges) {
			t.Fatalf("order or rights differ between runs: %+v vs %+v", first[i], second[i])
		}
	}
	// Broken lines are skipped instead of making the list wrong.
	broken := "user:\nuser:x\nacl:1\ngroup:a\ntoken:t\n# comment\nuser:ok@pve:1:0:::::::\n"
	if got := ParseProxmoxUsers(broken, 1); len(got) != 1 || got[0].Name != "ok@pve" {
		t.Errorf("broken file: %+v", got)
	}
	var many strings.Builder
	many.WriteString("user:big@pve:1:0:::::::\n")
	for i := 0; i < 100; i++ {
		many.WriteString("acl:1:/vms/" + strings.Repeat("a", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ":big@pve:PVEAdmin\n")
	}
	if got := ParseProxmoxUsers(many.String(), 1); len(got[0].Privileges) > maxProxmoxRights {
		t.Errorf("rights are not bounded: %d", len(got[0].Privileges))
	}
}

func TestProxmoxUsersJoinTheSnapshotOnlyOnAProxmoxHost(t *testing.T) {
	snapshot := Snapshot{Complete: true, Accounts: []Account{{ID: "0", Name: "root"}}}
	AddProxmoxUsers(&snapshot, func(string) ([]byte, error) { return nil, fs.ErrNotExist }, 1)
	if len(snapshot.Accounts) != 1 || !snapshot.Complete {
		t.Fatalf("a machine without Proxmox must be untouched: %+v", snapshot)
	}
	AddProxmoxUsers(&snapshot, func(path string) ([]byte, error) {
		if path != ProxmoxUserFile {
			t.Errorf("read %s", path)
		}
		return []byte(sampleUserCfg), nil
	}, 2000)
	if len(snapshot.Accounts) != 7 || !snapshot.Complete {
		t.Fatalf("proxmox users: %d, complete %v", len(snapshot.Accounts), snapshot.Complete)
	}
	// An unreadable file must not look like users that were removed.
	unreadable := Snapshot{Complete: true}
	AddProxmoxUsers(&unreadable, func(string) ([]byte, error) { return nil, errors.New("permission denied") }, 1)
	if unreadable.Complete || !slices.Contains(unreadable.Problems, "proxmox_unreadable") {
		t.Errorf("unreadable file: %+v", unreadable)
	}
}
