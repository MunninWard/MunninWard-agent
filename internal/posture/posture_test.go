package posture

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tree writes files under a temporary root and returns the root.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for path, content := range files {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func resultOf(s Snapshot, id string) (string, string) {
	for _, check := range s.Checks {
		if check.ID == id {
			return check.Result, check.Value
		}
	}
	return "missing", ""
}

func expect(t *testing.T, s Snapshot, id, result, value string) {
	t.Helper()
	gotResult, gotValue := resultOf(s, id)
	if gotResult != result || gotValue != value {
		t.Errorf("%s = %s/%s, want %s/%s", id, gotResult, gotValue, result, value)
	}
}

func TestEncodeIsCanonicalAndKeepsOnlyShortWords(t *testing.T) {
	a := New()
	a.Add(FirewallEnabled, Pass, "NFTables")
	a.Add(SSHRootLogin, Fail, "yes")
	a.Add(SSHRootLogin, Pass, "no") // a second answer for the same check is dropped
	a.Add("Weird.Check", "maybe", "/etc/shadow contents!")
	b := New()
	b.Add("weird.check", Unknown, "etcshadowcontents")
	b.Add(SSHRootLogin, Fail, "yes")
	b.Add(FirewallEnabled, Pass, "nftables")
	dataA, hashA, err := Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	_, hashB, err := Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	if hashA != hashB {
		t.Fatalf("the same findings gave two hashes:\n%s", dataA)
	}
	if strings.Contains(string(dataA), "/") || strings.Contains(string(dataA), "!") {
		t.Fatalf("a value that is not a short word was kept: %s", dataA)
	}
	if strings.Index(string(dataA), "firewall.enabled") > strings.Index(string(dataA), "ssh.root_login") {
		t.Fatalf("the checks are not sorted: %s", dataA)
	}
}

func TestEncodeBoundsTheNumberOfChecks(t *testing.T) {
	s := New()
	for i := 0; i < MaxChecks+10; i++ {
		s.Add("check."+strings.Repeat("a", i%20)+string(rune('a'+i/20))+string(rune('a'+i%26)), Pass, "")
	}
	data, _, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"complete":false`) || !strings.Contains(string(data), "too_many_checks") {
		t.Fatalf("an over-long list must say it is incomplete: %.200s", data)
	}
}

const sshdOutput = "port 22\npermitrootlogin yes\npermitemptypasswords no\npasswordauthentication yes\nx11forwarding no\n"

func fakeRun(answers map[string]string) func(context.Context, string, ...string) (string, error) {
	return func(_ context.Context, program string, args ...string) (string, error) {
		key := filepath.Base(program) + " " + strings.Join(args, " ")
		if out, ok := answers[key]; ok {
			return out, nil
		}
		return "", errors.New("not answered")
	}
}

func findOnly(names ...string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		for _, n := range names {
			if n == name {
				return "/usr/sbin/" + name, true
			}
		}
		return "", false
	}
}

func TestSSHChecksFromSshdT(t *testing.T) {
	s := New()
	Env{Run: fakeRun(map[string]string{"sshd -T": sshdOutput}), Find: findOnly("sshd")}.sshChecks(context.Background(), &s)
	expect(t, s, SSHRootLogin, Fail, "yes")
	expect(t, s, SSHEmptyPasswords, Pass, "no")
	expect(t, s, SSHPasswordAuth, Fail, "yes")
}

func TestSSHChecksFallBackToTheFilesWhenSshdTFails(t *testing.T) {
	root := tree(t, map[string]string{
		"etc/ssh/sshd_config":                 "# comment\nInclude /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication yes\nMatch User backup\n  PermitRootLogin yes\n",
		"etc/ssh/sshd_config.d/10-first.conf": "PermitRootLogin prohibit-password\nPermitEmptyPasswords yes\n",
	})
	s := New()
	Env{Root: root, Run: fakeRun(nil), Find: findOnly("sshd")}.sshChecks(context.Background(), &s)
	// The first value wins, and the one included before it is read first.
	expect(t, s, SSHRootLogin, Pass, "prohibit-password")
	expect(t, s, SSHEmptyPasswords, Fail, "yes")
	expect(t, s, SSHPasswordAuth, Fail, "yes")
	if len(s.Problems) != 1 || s.Problems[0] != "ssh_match_blocks" {
		t.Fatalf("a Match block must be noted: %v", s.Problems)
	}
}

func TestSSHDefaultsAreUsedForWhatIsNotSet(t *testing.T) {
	root := tree(t, map[string]string{"etc/ssh/sshd_config": "Port 22\n"})
	s := New()
	Env{Root: root, Find: findOnly()}.sshChecks(context.Background(), &s)
	expect(t, s, SSHRootLogin, Pass, "prohibit-password")
	expect(t, s, SSHEmptyPasswords, Pass, "no")
	expect(t, s, SSHPasswordAuth, Fail, "yes")
}

func TestNoSSHServerMeansNotApplicable(t *testing.T) {
	s := New()
	Env{Root: t.TempDir(), Find: findOnly()}.sshChecks(context.Background(), &s)
	expect(t, s, SSHRootLogin, NA, "")
	expect(t, s, SSHPasswordAuth, NA, "")
}

func TestAnUnreadableConfigurationIsUnknownNeverPass(t *testing.T) {
	s := New()
	// sshd exists but gives no answer and there is no file to read.
	Env{Root: t.TempDir(), Run: fakeRun(nil), Find: findOnly("sshd")}.sshChecks(context.Background(), &s)
	expect(t, s, SSHRootLogin, Unknown, "")
	if s.Complete == false {
		t.Fatal("one unreadable check must not make the whole snapshot incomplete")
	}
}

const nftActive = `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		tcp dport 22 accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
`

const nftOnlyOurs = `table inet muninnward {
	set blocked {
		type ipv4_addr
		flags interval,timeout
		elements = { 192.0.2.1 timeout 1h }
	}
	chain input {
		type filter hook input priority -10; policy accept;
		ip saddr @blocked drop
	}
}
table inet muninnward_isolation {
	chain input {
		type filter hook input priority -100; policy drop;
	}
}
`

const nftDockerOnly = `table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy accept;
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		counter packets 0 bytes 0 jump DOCKER-USER
	}
}
table ip nat {
	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
		fib daddr type local counter jump DOCKER
	}
}
`

func TestTheNftablesParserSeesAFirewallAndIgnoresTheAgentsOwnTables(t *testing.T) {
	if !nftInputActive(nftActive) {
		t.Error("an input chain with policy drop and rules is a firewall")
	}
	if nftInputActive(nftOnlyOurs) {
		t.Error("the agent's own tables must never make a machine look protected")
	}
	if nftInputActive(nftDockerOnly) {
		t.Error("docker's forward rules are not a host firewall")
	}
	if nftInputActive("") {
		t.Error("an empty rule set is no firewall")
	}
	// A table that holds a set, then a chain in the same table, is still read as that table.
	mixed := strings.Replace(nftOnlyOurs, "table inet muninnward_isolation", "table inet other", 1)
	if !nftInputActive(mixed) {
		t.Error("an input chain with policy drop in another table is a firewall")
	}
}

func TestTheIptablesParser(t *testing.T) {
	if !iptablesInputActive("-P INPUT DROP\n-P FORWARD DROP\n") {
		t.Error("a default drop is a firewall")
	}
	if !iptablesInputActive("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n") {
		t.Error("a rule on INPUT is a firewall")
	}
	if iptablesInputActive("-P INPUT ACCEPT\n-P FORWARD DROP\n-A FORWARD -j DOCKER-USER\n") {
		t.Error("only INPUT counts")
	}
	if iptablesInputActive("-P INPUT ACCEPT\n-A INPUT -m comment --comment muninnward -j DROP\n") {
		t.Error("the agent's own rule must not count")
	}
}

func TestTheFirewallCheck(t *testing.T) {
	run := func(answers map[string]string, tools ...string) Snapshot {
		s := New()
		Env{Root: t.TempDir(), Run: fakeRun(answers), Find: findOnly(tools...)}.firewallCheck(context.Background(), &s)
		return s
	}
	expect(t, run(map[string]string{"nft list ruleset": nftActive}, "nft"), FirewallEnabled, Pass, "nftables")
	expect(t, run(map[string]string{"nft list ruleset": ""}, "nft"), FirewallEnabled, Fail, "none")
	expect(t, run(map[string]string{"nft list ruleset": "", "iptables -S": "-P INPUT DROP\n"}, "nft", "iptables"), FirewallEnabled, Pass, "iptables")
	expect(t, run(nil), FirewallEnabled, Unknown, "no_tool")
	// A tool that cannot be run (no permission) is unknown, never "no firewall".
	expect(t, run(map[string]string{}, "nft"), FirewallEnabled, Unknown, "unreadable")
	root := tree(t, map[string]string{"etc/ufw/ufw.conf": "# x\nENABLED=yes\nLOGLEVEL=low\n"})
	s := New()
	Env{Root: root, Find: findOnly()}.firewallCheck(context.Background(), &s)
	expect(t, s, FirewallEnabled, Pass, "ufw")
}

// blockTree builds the parts of /sys and /proc that the disk check reads.
func blockTree(t *testing.T, mountinfo string, devices map[string][]string, uuids map[string]string, numbers map[string]string) string {
	t.Helper()
	root := t.TempDir()
	write := func(path, content string) {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("proc/self/mountinfo", mountinfo)
	for name, slaves := range devices {
		if err := os.MkdirAll(filepath.Join(root, "sys/class/block", name, "slaves"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, slave := range slaves {
			write("sys/class/block/"+name+"/slaves/"+slave, "")
		}
		if uuid, ok := uuids[name]; ok {
			write("sys/class/block/"+name+"/dm/uuid", uuid+"\n")
		}
	}
	for number, name := range numbers {
		if err := os.MkdirAll(filepath.Join(root, "sys/dev/block"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../devices/virtual/block/"+name, filepath.Join(root, "sys/dev/block", number)); err != nil {
			t.Skip("symlinks are not available here")
		}
	}
	return root
}

func TestTheDiskCheckFollowsLVMDownToLUKS(t *testing.T) {
	root := blockTree(t,
		"29 1 253:1 / / rw,relatime shared:1 - ext4 /dev/mapper/vg-root rw\n",
		map[string][]string{"dm-1": {"dm-0"}, "dm-0": {"sda3"}, "sda3": nil},
		map[string]string{"dm-1": "LVM-abcdef", "dm-0": "CRYPT-LUKS2-1234-luks-1234"},
		map[string]string{"253:1": "dm-1"})
	s := New()
	Env{Root: root}.diskCheck(&s)
	expect(t, s, DiskEncrypted, Pass, "luks")
}

func TestTheDiskCheckFailsOnAPlainPartition(t *testing.T) {
	root := blockTree(t,
		"29 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n",
		map[string][]string{"sda1": nil},
		nil,
		map[string]string{"8:1": "sda1"})
	s := New()
	Env{Root: root}.diskCheck(&s)
	expect(t, s, DiskEncrypted, Fail, "none")
}

func TestTheDiskCheckCannotTellForContainersAndZFS(t *testing.T) {
	root := blockTree(t, "29 1 0:45 / / rw - overlay overlay rw,lowerdir=/x\n", nil, nil, nil)
	s := New()
	Env{Root: root}.diskCheck(&s)
	expect(t, s, DiskEncrypted, Unknown, "unsupported")
	root = blockTree(t, "29 1 0:30 / / rw - zfs rpool/ROOT/pve-1 rw\n", nil, nil, nil)
	s = New()
	Env{Root: root}.diskCheck(&s)
	expect(t, s, DiskEncrypted, Unknown, "zfs")
}

func TestTheDiskCheckIsUnknownWhenTheMountsCannotBeRead(t *testing.T) {
	s := New()
	Env{Root: t.TempDir()}.diskCheck(&s)
	expect(t, s, DiskEncrypted, Unknown, "unreadable")
}

func TestTheLSMCheck(t *testing.T) {
	check := func(files map[string]string) Snapshot {
		s := New()
		Env{Root: tree(t, files)}.lsmCheck(&s)
		return s
	}
	expect(t, check(map[string]string{"sys/fs/selinux/enforce": "1"}), LSMActive, Pass, "selinux")
	expect(t, check(map[string]string{"sys/fs/selinux/enforce": "0"}), LSMActive, Fail, "permissive")
	expect(t, check(map[string]string{"sys/module/apparmor/parameters/enabled": "Y\n"}), LSMActive, Pass, "apparmor")
	expect(t, check(map[string]string{"sys/fs/selinux/enforce": "0", "sys/module/apparmor/parameters/enabled": "Y"}), LSMActive, Pass, "apparmor")
	expect(t, check(map[string]string{"x": ""}), LSMActive, Fail, "none")
}

func TestTheSecureBootCheck(t *testing.T) {
	check := func(files map[string][]byte) Snapshot {
		root := t.TempDir()
		for path, data := range files {
			full := filepath.Join(root, path)
			_ = os.MkdirAll(filepath.Dir(full), 0o755)
			if err := os.WriteFile(full, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		s := New()
		Env{Root: root}.secureBootCheck(&s)
		return s
	}
	expect(t, check(nil), SecureBoot, NA, "bios")
	const variable = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
	expect(t, check(map[string][]byte{variable: {6, 0, 0, 0, 1}}), SecureBoot, Pass, "on")
	expect(t, check(map[string][]byte{variable: {6, 0, 0, 0, 0}}), SecureBoot, Fail, "off")
	expect(t, check(map[string][]byte{"sys/firmware/efi/runtime": {1}}), SecureBoot, Unknown, "unreadable")
}

func TestTheUpdatesCheck(t *testing.T) {
	check := func(files map[string]string) Snapshot {
		s := New()
		Env{Root: tree(t, files)}.updatesCheck(&s)
		return s
	}
	expect(t, check(map[string]string{"etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"}), AutoUpdates, Pass, "unattended-upgrades")
	expect(t, check(map[string]string{"etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Unattended-Upgrade \"0\";\n"}), AutoUpdates, Fail, "none")
	expect(t, check(map[string]string{"etc/apt/sources.list": ""}), AutoUpdates, Fail, "none")
	expect(t, check(map[string]string{"etc/yum.repos.d/a.repo": ""}), AutoUpdates, Fail, "none")
	expect(t, check(map[string]string{"etc/os-release": "ID=alpine"}), AutoUpdates, NA, "")
}

func TestCollectLinuxOnAnEmptyMachineNeverClaimsAPass(t *testing.T) {
	s := CollectLinux(context.Background(), Env{Root: t.TempDir(), Find: findOnly()})
	for _, check := range s.Checks {
		if check.Result == Pass {
			t.Errorf("%s passed on a machine with nothing to read", check.ID)
		}
	}
	if len(s.Checks) < 8 {
		t.Fatalf("every Linux check must answer, got %d", len(s.Checks))
	}
	if _, _, err := Encode(s); err != nil {
		t.Fatal(err)
	}
}

// fakeRegistry answers from a map of "path|name" to numbers.
type fakeRegistry struct {
	values   map[string]uint64
	services map[string]bool // name -> running
	broken   map[string]bool // path|name that cannot be read
}

func (f fakeRegistry) DWORD(path, name string) (uint64, bool, error) {
	key := path + "|" + name
	if f.broken[key] {
		return 0, false, errors.New("access denied")
	}
	value, found := f.values[key]
	return value, found, nil
}

func (f fakeRegistry) Service(name string) (bool, bool, error) {
	running, installed := f.services[name]
	return installed, running, nil
}

func TestWindowsChecksOnAHardenedMachine(t *testing.T) {
	s := CollectWindows(fakeRegistry{
		values: map[string]uint64{
			rdpTcp + "|UserAuthentication":             1,
			terminalServer + "|fDenyTSConnections":     0,
			lsaKey + "|RunAsPPL":                       1,
			smbServer + "|SMB1":                        0,
			secureBootState + "|UEFISecureBootEnabled": 1,
		},
		services: map[string]bool{"WinDefend": true},
	})
	expect(t, s, FirewallEnabled, Pass, "on")
	expect(t, s, AVRealtime, Pass, "defender")
	expect(t, s, UACEnabled, Pass, "on")
	expect(t, s, LSAProtected, Pass, "on")
	expect(t, s, RDPNLA, Pass, "nla")
	expect(t, s, SMB1Disabled, Pass, "off")
	expect(t, s, SecureBoot, Pass, "on")
	expect(t, s, AutoUpdates, Pass, "automatic")
	// The disk is not guessed from the registry.
	expect(t, s, DiskEncrypted, Unknown, "unsupported")
}

func TestWindowsChecksOnAWeakMachine(t *testing.T) {
	s := CollectWindows(fakeRegistry{
		values: map[string]uint64{
			firewallPolicy + "DomainProfile|EnableFirewall":   0,
			firewallPolicy + "StandardProfile|EnableFirewall": 0,
			firewallPolicy + "PublicProfile|EnableFirewall":   0,
			defenderPolicy + "|DisableAntiSpyware":            1,
			uacKey + "|EnableLUA":                             0,
			terminalServer + "|fDenyTSConnections":            0,
			rdpTcp + "|UserAuthentication":                    0,
			smbServer + "|SMB1":                               1,
			autoUpdateKey + "|NoAutoUpdate":                   1,
		},
		services: map[string]bool{"WinDefend": true},
	})
	expect(t, s, FirewallEnabled, Fail, "off")
	expect(t, s, AVRealtime, Fail, "off")
	expect(t, s, UACEnabled, Fail, "off")
	expect(t, s, LSAProtected, Fail, "off")
	expect(t, s, RDPNLA, Fail, "off")
	expect(t, s, SMB1Disabled, Fail, "on")
	expect(t, s, AutoUpdates, Fail, "off")
}

func TestWindowsFirewallPolicyOverridesTheLocalSetting(t *testing.T) {
	s := CollectWindows(fakeRegistry{values: map[string]uint64{
		firewallPolicy + "PublicProfile|EnableFirewall": 1,
		firewallGroup + "PublicProfile|EnableFirewall":  0,
	}})
	expect(t, s, FirewallEnabled, Fail, "partial")
}

func TestWindowsDefenderStoppedIsUnknownNotOff(t *testing.T) {
	s := CollectWindows(fakeRegistry{services: map[string]bool{}})
	expect(t, s, AVRealtime, Unknown, "not_running")
	// Remote desktop that is switched off is not applicable.
	s = CollectWindows(fakeRegistry{values: map[string]uint64{terminalServer + "|fDenyTSConnections": 1}})
	expect(t, s, RDPNLA, NA, "disabled")
	expect(t, s, SecureBoot, NA, "bios")
}

func TestWindowsAnUnreadableValueMakesOnlyItsOwnChecksUnknown(t *testing.T) {
	s := CollectWindows(fakeRegistry{
		broken:   map[string]bool{lsaKey + "|RunAsPPL": true},
		services: map[string]bool{"WinDefend": true},
	})
	expect(t, s, LSAProtected, Unknown, "unreadable")
	expect(t, s, UACEnabled, Pass, "on")
	expect(t, s, AVRealtime, Pass, "defender")
	if len(s.Problems) != 1 || s.Problems[0] != "registry_unreadable" {
		t.Fatalf("the unreadable read must be noted: %v", s.Problems)
	}
}

func macRun(answers map[string]string) Env {
	return Env{Run: fakeRun(answers), Find: findOnly("sshd")}
}

func TestMacChecksOnAHardenedMac(t *testing.T) {
	s := CollectMac(context.Background(), macRun(map[string]string{
		"defaults read /Library/Preferences/com.apple.alf globalstate": "1\n",
		"fdesetup status": "FileVault is On.\n",
		"spctl --status":  "assessments enabled\n",
		"csrutil status":  "System Integrity Protection status: enabled.\n",
		"defaults read /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall": "1\n",
	}))
	expect(t, s, FirewallEnabled, Pass, "on")
	expect(t, s, DiskEncrypted, Pass, "filevault")
	expect(t, s, GatekeeperEnabled, Pass, "on")
	expect(t, s, SIPEnabled, Pass, "on")
	expect(t, s, AutoUpdates, Pass, "automatic")
}

func TestMacChecksOnAWeakMac(t *testing.T) {
	s := CollectMac(context.Background(), macRun(map[string]string{
		"defaults read /Library/Preferences/com.apple.alf globalstate": "0\n",
		"fdesetup status": "FileVault is Off.\n",
		"spctl --status":  "assessments disabled\n",
		"csrutil status":  "System Integrity Protection status: enabled (Custom Configuration).\n",
		"defaults read /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall": "0\n",
	}))
	expect(t, s, FirewallEnabled, Fail, "off")
	expect(t, s, DiskEncrypted, Fail, "none")
	expect(t, s, GatekeeperEnabled, Fail, "off")
	expect(t, s, SIPEnabled, Fail, "custom")
	expect(t, s, AutoUpdates, Fail, "off")
}

func TestMacToolsThatCannotRunGiveUnknownNeverPass(t *testing.T) {
	s := CollectMac(context.Background(), macRun(nil))
	for _, id := range []string{FirewallEnabled, DiskEncrypted, GatekeeperEnabled, SIPEnabled} {
		expect(t, s, id, Unknown, "unreadable")
	}
}

func TestAStoppedSSHServerIsNotChecked(t *testing.T) {
	root := tree(t, map[string]string{"etc/ssh/sshd_config": "PermitRootLogin yes\n"})
	s := New()
	env := Env{Root: root, Find: findOnly("sshd"), SSHActive: func(context.Context) bool { return false }}
	env.sshChecks(context.Background(), &s)
	expect(t, s, SSHRootLogin, NA, "not_running")
	// A running one is.
	s = New()
	env.SSHActive = func(context.Context) bool { return true }
	env.sshChecks(context.Background(), &s)
	expect(t, s, SSHRootLogin, Fail, "yes")
}

func TestSSHIsOnlyCheckedWhenTheProcessRuns(t *testing.T) {
	root := tree(t, map[string]string{"proc/42/comm": "sshd\n", "proc/43/comm": "bash\n"})
	if !(Env{Root: root}).processRuns("sshd") {
		t.Error("a process named sshd runs")
	}
	if (Env{Root: root}).processRuns("nginx") {
		t.Error("nginx does not run")
	}
}
