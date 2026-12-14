package windows

import (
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
