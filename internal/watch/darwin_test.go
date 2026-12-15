package watch

import (
	"strings"
	"testing"
)

const plistHeader = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
`

const updaterPlist = plistHeader + `<plist version="1.0">
<dict>
	<key>Label</key><string>com.example.updater</string>
	<key>ProgramArguments</key>
	<array><string>/usr/local/bin/updater</string><string>--token</string><string>abc123</string></array>
	<key>RunAtLoad</key><true/>
	<key>StartInterval</key><integer>300</integer>
	<key>KeepAlive</key><false/>
</dict>
</plist>`

func TestPlistCommandShowsWhatLaunchdRuns(t *testing.T) {
	got := plistCommand([]byte(updaterPlist))
	for _, want := range []string{"com.example.updater", "/usr/local/bin/updater", "at load"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing %q", got, want)
		}
	}
	if strings.Contains(got, "kept alive") {
		t.Errorf("a false value was shown as true: %q", got)
	}
	program := plistHeader + `<plist version="1.0"><dict><key>Label</key><string>x</string><key>Program</key><string>/bin/x</string><key>Disabled</key><true/></dict></plist>`
	if got := plistCommand([]byte(program)); !strings.Contains(got, "/bin/x") || !strings.Contains(got, "disabled") {
		t.Errorf("a Program is shown: %q", got)
	}
	if plistCommand([]byte("bplist00....")) != "(binary property list)" {
		t.Error("a binary list is said to be one")
	}
	if plistCommand([]byte("garbage")) != "" || plistCommand(nil) != "" {
		t.Error("something that is no property list gives no command")
	}
}

func TestDarwinListsLaunchItemsLoginItemsAndFiles(t *testing.T) {
	m := newMachine(t)
	m.write("/Library/LaunchDaemons/com.example.updater.plist", updaterPlist)
	m.write("/Library/LaunchAgents/com.example.agent.plist", strings.Replace(updaterPlist, "updater", "agent", -1))
	m.write("/Users/bob/Library/LaunchAgents/com.bob.sync.plist", updaterPlist)
	m.write("/Users/bob/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm", "items")
	m.write("/Users/bob/.zshrc", "export PATH=$PATH:/opt/x\n")
	m.write("/Users/Shared/.zshrc", "not a person\n")
	m.write("/etc/hosts", "127.0.0.1 localhost\n")
	m.write("/etc/ssh/sshd_config", "PermitRootLogin no\n")
	m.write("/etc/pam.d/sudo", "auth sufficient pam_tid.so\n")
	m.write("/usr/lib/cron/tabs/bob", "* * * * * /Users/bob/x.sh\n")
	m.write("/etc/periodic/daily/500.daily", "#!/bin/sh\n")
	s := CollectDarwin(m.root)
	if !s.Complete {
		t.Fatalf("incomplete: %v", s.Problems)
	}
	daemon := find(t, s, KindService, "launchd:/Library/LaunchDaemons/com.example.updater.plist")
	if !strings.Contains(daemon.Detail, "/usr/local/bin/updater") || strings.Contains(daemon.Detail, "abc123") {
		t.Errorf("a daemon shows what it runs, with the token masked: %q", daemon.Detail)
	}
	find(t, s, KindAutostart, "launchd:/Library/LaunchAgents/com.example.agent.plist")
	find(t, s, KindAutostart, "launchd:/Users/bob/Library/LaunchAgents/com.bob.sync.plist")
	find(t, s, KindAutostart, "/Users/bob/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm")
	find(t, s, KindFile, "/Users/bob/.zshrc")
	find(t, s, KindFile, "/etc/hosts")
	find(t, s, KindFile, "/etc/pam.d/sudo")
	find(t, s, KindScheduled, "cron:/usr/lib/cron/tabs/bob")
	find(t, s, KindScheduled, "/etc/periodic/daily/500.daily")
	if has(s, KindFile, "/Users/Shared/.zshrc") {
		t.Error("the Shared folder is no person's home")
	}
	data, _, _ := Encode(s)
	if strings.Contains(string(data), "abc123") {
		t.Fatal("a token is in the snapshot")
	}
}
