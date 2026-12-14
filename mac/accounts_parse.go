package mac

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

const attributePrefix = "dsAttrTypeStandard:"

// Accounts below this UID, and names starting with "_", belong to macOS and its services.
const firstPersonUID = 500

// record is one directory record: attribute name (without its prefix) to values.
type record map[string][]string

func (r record) first(name string) string {
	if values := r[name]; len(values) > 0 {
		return values[0]
	}
	return ""
}

// parseRecords reads the property list `dscl -plist . -readall` prints: an array of dictionaries
// whose values are arrays of strings.
func parseRecords(data []byte) ([]record, error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var records []record
	var current record
	var key string
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read the directory listing: %w", err)
		}
		switch element := token.(type) {
		case xml.StartElement:
			switch element.Name.Local {
			case "dict":
				current = record{}
			case "key", "string":
				var text string
				if err := decoder.DecodeElement(&text, &element); err != nil {
					return nil, fmt.Errorf("read the directory listing: %w", err)
				}
				if current == nil {
					continue
				}
				if element.Name.Local == "key" {
					key = strings.TrimPrefix(text, attributePrefix)
				} else {
					current[key] = append(current[key], text)
				}
			}
		case xml.EndElement:
			if element.Name.Local == "dict" && current != nil {
				records = append(records, current)
				current = nil
			}
		}
	}
	return records, nil
}

// groupIDs maps group names to their IDs.
func groupIDs(groups []record) map[string]string {
	ids := map[string]string{}
	for _, group := range groups {
		ids[group.first("RecordName")] = group.first("PrimaryGroupID")
	}
	return ids
}

// buildAccounts turns the user and group records into a snapshot.
func buildAccounts(users, groups []record) inventory.Snapshot {
	snapshot := inventory.Snapshot{Complete: true}
	groupByGID := map[string]string{}
	memberOf := map[string][]string{}
	for _, group := range groups {
		name := group.first("RecordName")
		if gid := group.first("PrimaryGroupID"); gid != "" && groupByGID[gid] == "" {
			groupByGID[gid] = name
		}
		for _, member := range group["GroupMembership"] {
			memberOf[member] = append(memberOf[member], name)
		}
	}
	for _, user := range users {
		name, uidText := user.first("RecordName"), user.first("UniqueID")
		uid, err := strconv.ParseInt(uidText, 10, 64)
		if name == "" || err != nil {
			snapshot.Incomplete("user_record_damaged")
			continue
		}
		account := inventory.Account{
			ID: uidText, Name: name, Shell: user.first("UserShell"), Home: user.first("NFSHomeDirectory"),
			Type: inventory.TypePerson, Password: inventory.PasswordNone,
			Groups: slices.Clone(memberOf[name]),
		}
		if uid < firstPersonUID || strings.HasPrefix(name, "_") {
			account.Type = inventory.TypeSystem
		}
		for _, authority := range user["AuthenticationAuthority"] {
			if strings.Contains(authority, ";DisabledUser;") {
				account.Disabled = true
			}
			if strings.Contains(authority, ";ShadowHash;") {
				account.Password = inventory.PasswordSet
			}
		}
		if primary := groupByGID[user.first("PrimaryGroupID")]; primary != "" {
			account.Groups = append(account.Groups, primary)
		}
		account.Admin = uid == 0 || slices.Contains(account.Groups, "admin") || slices.Contains(account.Groups, "wheel")
		snapshot.Accounts = append(snapshot.Accounts, account)
	}
	return snapshot
}
