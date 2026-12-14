package windows

import (
	"slices"
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

const (
	// The built-in Administrators group; its name differs between languages.
	administratorsSID = "S-1-5-32-544"

	flagAccountDisabled     = 0x0002 // UF_ACCOUNTDISABLE
	flagPasswordNotRequired = 0x0020 // UF_PASSWD_NOTREQD
)

// builtInRIDs are Administrator, Guest, DefaultAccount and WDAGUtilityAccount.
var builtInRIDs = []string{"500", "501", "503", "504"}

// localUser is one local account as the system describes it.
type localUser struct {
	name, sid, home string
	flags           uint32
}

type groupMember struct {
	sid, name string
}

// localGroup is one local group and its direct members.
type localGroup struct {
	name, sid string
	members   []groupMember
}

// buildAccounts turns the local users and groups into a snapshot. Members of the administrators
// group that are not local users (domain accounts) are listed too: they can run anything here.
func buildAccounts(users []localUser, groups []localGroup) inventory.Snapshot {
	snapshot := inventory.Snapshot{Complete: true}
	memberOf := map[string][]string{}
	admins := map[string]groupMember{}
	adminGroup := ""
	for _, group := range groups {
		for _, member := range group.members {
			memberOf[member.sid] = append(memberOf[member.sid], group.name)
			if group.sid == administratorsSID {
				admins[member.sid], adminGroup = member, group.name
			}
		}
	}
	local := map[string]bool{}
	for _, user := range users {
		local[user.sid] = true
		account := inventory.Account{
			ID: user.sid, Name: user.name, Home: user.home, Groups: memberOf[user.sid],
			Type:     inventory.TypePerson,
			Disabled: user.flags&flagAccountDisabled != 0,
			Password: inventory.PasswordRequired,
		}
		if user.flags&flagPasswordNotRequired != 0 {
			account.Password = inventory.PasswordNotRequired
		}
		if slices.Contains(builtInRIDs, user.sid[strings.LastIndex(user.sid, "-")+1:]) {
			account.Type = inventory.TypeSystem
		}
		_, account.Admin = admins[user.sid]
		snapshot.Accounts = append(snapshot.Accounts, account)
	}
	for sid, member := range admins {
		if local[sid] {
			continue
		}
		snapshot.Accounts = append(snapshot.Accounts, inventory.Account{
			ID: sid, Name: member.name, Type: inventory.TypeExternal, Password: inventory.PasswordUnknown,
			Admin: true, Groups: []string{adminGroup},
		})
	}
	return snapshot
}
