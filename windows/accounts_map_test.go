package windows

import (
	"errors"
	"slices"
	"testing"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

func TestBuildAccounts(t *testing.T) {
	const machine = "S-1-5-21-1-2-3-"
	snapshot := buildAccounts(
		[]localUser{
			{name: "Administratör", sid: machine + "500", flags: flagAccountDisabled},
			{name: "alice", sid: machine + "1001", home: `C:\Users\alice`},
			{name: "kiosk", sid: machine + "1002", flags: flagPasswordNotRequired},
		},
		[]localGroup{
			{name: "Administratörer", sid: administratorsSID, members: []groupMember{
				{sid: machine + "500", name: `PC\Administratör`},
				{sid: machine + "1001", name: `PC\alice`},
				{sid: "S-1-5-21-9-9-9-512", name: `CORP\Domain Admins`},
			}},
			{name: "Användare", sid: "S-1-5-32-545", members: []groupMember{{sid: machine + "1002", name: `PC\kiosk`}}},
		},
	)
	accounts := map[string]inventory.Account{}
	for _, account := range snapshot.Accounts {
		accounts[account.Name] = account
	}
	if len(accounts) != 4 || !snapshot.Complete {
		t.Fatalf("%+v", snapshot)
	}
	if got := accounts["Administratör"]; !got.Disabled || !got.Admin || got.Type != inventory.TypeSystem {
		t.Errorf("built-in administrator: %+v", got)
	}
	if got := accounts["alice"]; got.Disabled || !got.Admin || got.Type != inventory.TypePerson || got.Password != inventory.PasswordRequired {
		t.Errorf("alice: %+v", got)
	}
	if got := accounts["kiosk"]; got.Admin || got.Password != inventory.PasswordNotRequired || len(got.Groups) != 1 {
		t.Errorf("kiosk: %+v", got)
	}
	if got := accounts[`CORP\Domain Admins`]; !got.Admin || got.Type != inventory.TypeExternal {
		t.Errorf("domain member of the administrators group: %+v", got)
	}
}

func TestAddRights(t *testing.T) {
	const machine = "S-1-5-21-1-2-3-"
	groups := []localGroup{{name: "Administratörer", sid: administratorsSID, members: []groupMember{{sid: machine + "1001"}}}}
	snapshot := buildAccounts([]localUser{{name: "alice", sid: machine + "1001"}, {name: "bob", sid: machine + "1002"}}, groups)
	sources := rightsSources{
		rights: func(sid string) ([]string, error) {
			switch sid {
			case administratorsSID:
				return []string{"SeDebugPrivilege", "SeChangeNotifyPrivilege"}, nil
			case machine + "1002":
				return []string{"SeBackupPrivilege"}, nil
			}
			return []string{}, nil
		},
		keys:      func(string) ([]string, bool) { return []string{}, true },
		adminKeys: func() ([]string, bool) { return []string{"ssh-ed25519 SHA256:abc"}, true },
	}
	addRights(&snapshot, groups, true, sources)
	alice, bob := snapshot.Accounts[0], snapshot.Accounts[1]
	if !slices.Equal(alice.Privileges, []string{"SeDebugPrivilege [via %Administratörer]"}) ||
		!slices.Equal(alice.SSHKeys, []string{"ssh-ed25519 SHA256:abc [via %Administratörer]"}) {
		t.Errorf("alice: %+v", alice)
	}
	if !slices.Equal(bob.Privileges, []string{"SeBackupPrivilege"}) || bob.SSHKeys == nil || len(bob.SSHKeys) != 0 {
		t.Errorf("bob: %+v", bob)
	}
	sources.rights = func(string) ([]string, error) { return nil, errors.New("denied") }
	unknown := buildAccounts([]localUser{{name: "bob", sid: machine + "1002"}}, nil)
	addRights(&unknown, nil, true, sources)
	if unknown.Accounts[0].Privileges != nil || !unknown.Complete {
		t.Errorf("unreadable rights: %+v", unknown)
	}
}
