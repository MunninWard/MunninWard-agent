package inventory

import (
	"errors"
	"io/fs"
	"slices"
	"strconv"
	"strings"
)

// ProxmoxUserFile is the cluster-wide file where Proxmox VE keeps its own users, groups, API
// tokens and permissions. It lives in the cluster file system (pmxcfs) and only root reads it.
const ProxmoxUserFile = "/etc/pve/user.cfg"

// proxmoxPrefix marks everything that belongs to Proxmox, so its users and groups never collide
// with the machine's own accounts (a UID or a group of the same name).
const proxmoxPrefix = "pve:"

// maxProxmoxRights bounds what one user lists, well below what the platform accepts.
const maxProxmoxRights = 30

// ParseProxmoxUsers lists the users of Proxmox VE from user.cfg, as accounts next to the machine's
// own. Format (pve-access-control): lines "user:<userid>:<enable>:<expire>:<first>:<last>:<email>:
// <comment>:<keys>", "group:<name>:<members>:<comment>", "token:<userid>!<name>:<expire>:
// <privsep>:<comment>" and "acl:<propagate>:<path>:<users, @groups, tokens>:<roles>".
//
// Only what the account list needs is read: the user id, whether it is enabled or expired, group
// membership, roles and API token names. Names, e-mail addresses, comments and the keys field
// (two-factor keys) are never looked at, and Proxmox keeps passwords and token secrets elsewhere
// (/etc/pve/priv), which is not read at all.
//
// An account is an administrator when it is root@pam (Proxmox gives it everything) or has the
// role Administrator on "/" with propagation, directly or through a group. A deny ("NoAccess")
// is not weighed against that, so the list may call an account an administrator that a rule on a
// deeper path restricts; it errs towards reporting.
func ParseProxmoxUsers(content string, now int64) []Account {
	type user struct {
		id       string
		disabled bool
		groups   []string
		tokens   []string
	}
	var order []*user
	users := map[string]*user{}
	members := map[string][]string{} // group -> user ids
	tokenFull := map[string]bool{}   // "user!token" -> has the user's full rights (no privilege separation)
	type acl struct {
		path      string
		propagate bool
		who       []string
		roles     []string
	}
	var acls []acl

	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		switch fields[0] {
		case "user":
			// The id is "name@realm", so it holds no colon.
			if len(fields) < 4 || fields[1] == "" {
				continue
			}
			expire, _ := strconv.ParseInt(fields[3], 10, 64)
			u := &user{id: fields[1], disabled: fields[2] == "0" || (expire > 0 && expire < now)}
			if _, seen := users[u.id]; !seen {
				order = append(order, u)
			}
			users[u.id] = u
		case "group":
			if len(fields) >= 3 && fields[1] != "" {
				for _, member := range strings.Split(fields[2], ",") {
					if member = strings.TrimSpace(member); member != "" {
						members[fields[1]] = append(members[fields[1]], member)
					}
				}
			}
		case "token":
			// "token:user@realm!name:expire:privsep:comment"; privsep 0 means the token can do what its user can.
			if len(fields) >= 4 {
				tokenFull[fields[1]] = fields[3] == "0"
			}
		case "acl":
			if len(fields) >= 5 {
				acls = append(acls, acl{
					path:      fields[2],
					propagate: fields[1] == "1",
					who:       strings.Split(fields[3], ","),
					roles:     strings.Split(fields[4], ","),
				})
			}
		}
	}

	for group, ids := range members {
		for _, id := range ids {
			if u, ok := users[id]; ok {
				u.groups = append(u.groups, group)
			}
		}
	}
	for token := range tokenFull {
		if id, _, ok := strings.Cut(token, "!"); ok {
			if u, ok := users[id]; ok {
				u.tokens = append(u.tokens, token)
			}
		}
	}

	accounts := make([]Account, 0, len(order))
	for _, u := range order {
		admin := u.id == "root@pam"
		rights := map[string]bool{}
		for _, entry := range acls {
			applies := false
			for _, who := range entry.who {
				who = strings.TrimSpace(who)
				if who == u.id || (strings.HasPrefix(who, "@") && slices.Contains(u.groups, who[1:])) {
					applies = true
				}
			}
			if !applies {
				continue
			}
			for _, role := range entry.roles {
				role = strings.TrimSpace(role)
				if role == "" {
					continue
				}
				rights["proxmox: "+role+" on "+entry.path] = true
				if role == "Administrator" && entry.path == "/" && entry.propagate {
					admin = true
				}
			}
		}
		if u.id == "root@pam" {
			rights["proxmox: superuser (root@pam)"] = true
		}
		slices.Sort(u.tokens)
		for _, token := range u.tokens {
			_, name, _ := strings.Cut(token, "!")
			text := "proxmox: API token " + name
			if tokenFull[token] {
				text += " (the user's full rights)"
			}
			rights[text] = true
		}
		privileges := make([]string, 0, len(rights))
		for right := range rights {
			privileges = append(privileges, right)
		}
		slices.Sort(privileges)
		if len(privileges) > maxProxmoxRights {
			privileges = privileges[:maxProxmoxRights]
		}
		groups := make([]string, 0, len(u.groups))
		for _, group := range u.groups {
			groups = append(groups, proxmoxPrefix+group)
		}
		slices.Sort(groups)
		// A Proxmox account has no UID, shell or home on the machine: it only exists in Proxmox.
		// Its password lives in /etc/pve/priv, which is not read, so it is reported as unknown.
		accounts = append(accounts, Account{
			ID: proxmoxPrefix + u.id, Name: u.id, Type: "person", Disabled: u.disabled, Password: "unknown",
			Admin: admin, Groups: groups, Privileges: privileges, SSHKeys: []string{},
		})
	}
	return accounts
}

// AddProxmoxUsers adds Proxmox VE's own users to the snapshot when the machine is a Proxmox host.
// No such file is no such users; a file that cannot be read makes the snapshot incomplete, so
// users that were reported before are never taken for removed.
func AddProxmoxUsers(snapshot *Snapshot, read func(path string) ([]byte, error), now int64) {
	data, err := read(ProxmoxUserFile)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		snapshot.Incomplete("proxmox_unreadable")
		return
	}
	snapshot.Accounts = append(snapshot.Accounts, ParseProxmoxUsers(string(data), now)...)
}
