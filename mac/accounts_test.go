package mac

import (
	"testing"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

const testUsers = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
	<dict>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>alice</string><string>alice@example.com</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>501</string></array>
		<key>dsAttrTypeStandard:PrimaryGroupID</key>
		<array><string>20</string></array>
		<key>dsAttrTypeStandard:UserShell</key>
		<array><string>/bin/zsh</string></array>
		<key>dsAttrTypeStandard:AuthenticationAuthority</key>
		<array><string>;ShadowHash;HASHLIST:&lt;SALTED-SHA512-PBKDF2&gt;</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>_spotlight</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>89</string></array>
		<key>dsAttrTypeStandard:PrimaryGroupID</key>
		<array><string>89</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:RecordName</key>
		<array><string>old</string></array>
		<key>dsAttrTypeStandard:UniqueID</key>
		<array><string>502</string></array>
		<key>dsAttrTypeStandard:AuthenticationAuthority</key>
		<array><string>;ShadowHash;</string><string>;DisabledUser;;ShadowHash;</string></array>
	</dict>
</array>
</plist>`

const testGroups = `<plist version="1.0"><array>
	<dict>
		<key>dsAttrTypeStandard:RecordName</key><array><string>admin</string></array>
		<key>dsAttrTypeStandard:PrimaryGroupID</key><array><string>80</string></array>
		<key>dsAttrTypeStandard:GroupMembership</key><array><string>root</string><string>alice</string></array>
	</dict>
	<dict>
		<key>dsAttrTypeStandard:RecordName</key><array><string>staff</string></array>
		<key>dsAttrTypeStandard:PrimaryGroupID</key><array><string>20</string></array>
	</dict>
</array></plist>`

func TestAccountsFromDirectoryListing(t *testing.T) {
	users, err := parseRecords([]byte(testUsers))
	if err != nil {
		t.Fatal(err)
	}
	groups, err := parseRecords([]byte(testGroups))
	if err != nil {
		t.Fatal(err)
	}
	accounts := map[string]inventory.Account{}
	for _, account := range buildAccounts(users, groups).Accounts {
		accounts[account.Name] = account
	}
	if len(accounts) != 3 {
		t.Fatalf("%+v", accounts)
	}
	if got := accounts["alice"]; !got.Admin || got.Type != inventory.TypePerson || got.Password != inventory.PasswordSet || len(got.Groups) != 2 {
		t.Errorf("alice: %+v", got)
	}
	if got := accounts["_spotlight"]; got.Admin || got.Type != inventory.TypeSystem || got.Password != inventory.PasswordNone {
		t.Errorf("_spotlight: %+v", got)
	}
	if got := accounts["old"]; !got.Disabled {
		t.Errorf("old: %+v", got)
	}
}
