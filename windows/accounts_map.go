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

// everyoneSIDs are groups every local account is in without being listed as a member:
// Everyone, Authenticated Users and Local account.
var everyoneSIDs = []string{"S-1-1-0", "S-1-5-11", "S-1-5-113"}

// notableRights are the privileges and logon rights that let an account take over the machine, or
// sign in to it from elsewhere. The many harmless ones are left out.
var notableRights = []string{
	"SeAssignPrimaryTokenPrivilege", "SeBackupPrivilege", "SeBatchLogonRight", "SeCreateTokenPrivilege",
	"SeDebugPrivilege", "SeEnableDelegationPrivilege", "SeImpersonatePrivilege", "SeLoadDriverPrivilege",
	"SeManageVolumePrivilege", "SeRemoteInteractiveLogonRight", "SeRestorePrivilege", "SeSecurityPrivilege",
	"SeServiceLogonRight", "SeTakeOwnershipPrivilege", "SeTcbPrivilege",
}

// rightsSources reads the rights of one SID and the SSH keys that let somebody in as an account.
type rightsSources struct {
	rights func(sid string) ([]string, error)
	// keys reads the account's own authorized_keys; adminKeys is the file all administrators share.
	keys      func(sid string) ([]string, bool)
	adminKeys func() ([]string, bool)
}

// addRights fills in each account's notable rights (its own and its groups') and SSH keys.
func addRights(snapshot *inventory.Snapshot, groups []localGroup, groupsKnown bool, sources rightsSources) {
	sidOf := map[string]string{}
	adminGroup := ""
	for _, group := range groups {
		sidOf[group.name] = group.sid
		if group.sid == administratorsSID {
			adminGroup = group.name
		}
	}
	adminKeys, adminKeysKnown := sources.adminKeys()
	for i := range snapshot.Accounts {
		account := &snapshot.Accounts[i]
		if groupsKnown {
			privileges, known := []string{}, true
			collect := func(sid, via string) {
				rights, err := sources.rights(sid)
				if err != nil {
					known = false
					return
				}
				for _, right := range rights {
					if slices.Contains(notableRights, right) {
						privileges = append(privileges, inventory.Via(right, via))
					}
				}
			}
			collect(account.ID, "")
			for _, group := range account.Groups {
				if sid := sidOf[group]; sid != "" {
					collect(sid, group)
				}
			}
			for _, sid := range everyoneSIDs {
				collect(sid, "")
			}
			if known {
				account.Privileges = privileges
			} else {
				snapshot.Note("privileges_unreadable")
			}
		}
		keys, known := sources.keys(account.ID)
		if account.Admin {
			known = known && adminKeysKnown
			for _, key := range adminKeys {
				keys = append(keys, inventory.Via(key, adminGroup))
			}
		}
		if known {
			account.SSHKeys = append([]string{}, keys...)
		} else {
			snapshot.Note("ssh_keys_unreadable")
		}
	}
}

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
