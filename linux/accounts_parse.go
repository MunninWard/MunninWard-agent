package linux

import (
	"slices"
	"strconv"
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

// adminGroups give their members root on the common distributions.
var adminGroups = []string{"root", "sudo", "wheel", "admin"}

const defaultUIDMin = 1000

// accountFiles are the contents of the files that describe a machine's local accounts.
type accountFiles struct {
	passwd, shadow, group, loginDefs string
	// shadowReadable and groupReadable are false when the file could not be read.
	shadowReadable, groupReadable bool
}

// colonLines splits an /etc file into its entries with at least min fields.
func colonLines(content string, min int) [][]string {
	var entries [][]string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		// "+" and "-" lines pull in network accounts, which are not this machine's.
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		if fields := strings.Split(line, ":"); len(fields) >= min {
			entries = append(entries, fields)
		}
	}
	return entries
}

func uidMin(loginDefs string) int {
	for _, line := range strings.Split(loginDefs, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "UID_MIN" {
			if value, err := strconv.Atoi(fields[1]); err == nil && value > 0 {
				return value
			}
		}
	}
	return defaultUIDMin
}

// passwordState reads the password field of shadow (or passwd) without keeping the hash.
func passwordState(field string) string {
	switch {
	case field == "":
		return inventory.PasswordEmpty
	case !strings.HasPrefix(field, "!") && !strings.HasPrefix(field, "*"):
		return inventory.PasswordSet
	case strings.TrimLeft(field, "!*") == "":
		return inventory.PasswordNone
	default:
		return inventory.PasswordLocked
	}
}

// groupIDs maps the names in /etc/group to their IDs.
func groupIDs(group string) map[string]string {
	ids := map[string]string{}
	for _, fields := range colonLines(group, 4) {
		ids[fields[0]] = fields[2]
	}
	return ids
}

// parseAccounts builds the snapshot; today is the number of days since 1970-01-01.
func parseAccounts(files accountFiles, today int64) inventory.Snapshot {
	snapshot := inventory.Snapshot{Complete: true}
	if !files.shadowReadable {
		snapshot.Incomplete("shadow_unreadable")
	}
	if !files.groupReadable {
		snapshot.Incomplete("group_unreadable")
	}

	type shadowEntry struct{ password, expires string }
	shadow := map[string]shadowEntry{}
	for _, fields := range colonLines(files.shadow, 2) {
		entry := shadowEntry{password: passwordState(fields[1])}
		if len(fields) > 7 {
			entry.expires = fields[7]
		}
		shadow[fields[0]] = entry
	}

	groupByGID := map[string]string{}
	memberOf := map[string][]string{}
	for _, fields := range colonLines(files.group, 4) {
		name, gid := fields[0], fields[2]
		if _, known := groupByGID[gid]; !known {
			groupByGID[gid] = name
		}
		for _, member := range strings.Split(fields[3], ",") {
			if member = strings.TrimSpace(member); member != "" {
				memberOf[member] = append(memberOf[member], name)
			}
		}
	}

	minimum := uidMin(files.loginDefs)
	for _, fields := range colonLines(files.passwd, 7) {
		name, password, uidText, gid, home, shell := fields[0], fields[1], fields[2], fields[3], fields[5], fields[6]
		uid, err := strconv.ParseInt(uidText, 10, 64)
		if err != nil || name == "" {
			snapshot.Incomplete("passwd_damaged_line")
			continue
		}
		account := inventory.Account{
			ID: uidText, Name: name, Home: home, Shell: shell,
			Type: inventory.TypeSystem, Password: inventory.PasswordUnknown,
		}
		// 65534 is nobody.
		if uid >= int64(minimum) && uid != 65534 {
			account.Type = inventory.TypePerson
		}
		if entry, ok := shadow[name]; ok {
			account.Password = entry.password
			if days, err := strconv.ParseInt(entry.expires, 10, 64); err == nil && days <= today {
				account.Disabled = true
			}
		} else if password != "x" {
			account.Password = passwordState(password)
		}
		if account.Password == inventory.PasswordLocked {
			account.Disabled = true
		}
		account.Groups = append(account.Groups, memberOf[name]...)
		if primary, ok := groupByGID[gid]; ok {
			account.Groups = append(account.Groups, primary)
		}
		account.Admin = uid == 0 || slices.ContainsFunc(account.Groups, func(group string) bool {
			return slices.Contains(adminGroups, group)
		})
		snapshot.Accounts = append(snapshot.Accounts, account)
	}
	return snapshot
}
