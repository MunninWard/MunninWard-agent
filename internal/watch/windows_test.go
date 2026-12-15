package watch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

type fakeRegistry struct {
	subkeys map[string][]string
	values  map[string][]RegValue
}

func (f fakeRegistry) SubKeys(root, path string) ([]string, error) {
	return f.subkeys[root+`\`+path], nil
}

func (f fakeRegistry) Values(root, path string) ([]RegValue, error) {
	return f.values[root+`\`+path], nil
}

func str(name, value string) RegValue { return RegValue{Name: name, Str: value} }
func num(name string, value uint64) RegValue {
	return RegValue{Name: name, Num: value, IsNum: true}
}

func utf16le(text string) []byte {
	units := utf16.Encode([]rune(text))
	out := []byte{0xFF, 0xFE}
	for _, unit := range units {
		out = append(out, byte(unit), byte(unit>>8))
	}
	return out
}

func windowsMachine(t *testing.T) (WinEnv, string) {
	t.Helper()
	root := t.TempDir()
	env := WinEnv{
		SystemRoot:  filepath.Join(root, "Windows"),
		ProgramData: filepath.Join(root, "ProgramData"),
		UsersDir:    filepath.Join(root, "Users"),
	}
	return env, root
}

func writeAt(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsServicesAndDrivers(t *testing.T) {
	env, _ := windowsMachine(t)
	reg := fakeRegistry{
		subkeys: map[string][]string{`HKLM\` + servicesKey: {"Spooler", "svchost-hosted", "Backdoor", "Tcpip", "Noise", "ManualDriver"}},
		values: map[string][]RegValue{
			`HKLM\` + servicesKey + `\Spooler`:                   {str("ImagePath", `C:\Windows\System32\spoolsv.exe`), num("Type", 0x110), num("Start", 2), str("ObjectName", "LocalSystem")},
			`HKLM\` + servicesKey + `\svchost-hosted`:            {str("ImagePath", `%SystemRoot%\system32\svchost.exe -k netsvcs`), num("Type", 0x20), num("Start", 3)},
			`HKLM\` + servicesKey + `\svchost-hosted\Parameters`: {str("ServiceDll", `C:\Users\Public\evil.dll`)},
			`HKLM\` + servicesKey + `\Backdoor`:                  {str("ImagePath", `C:\ProgramData\x\agent.exe --password hunter2`), num("Type", 0x10), num("Start", 2), str("ObjectName", "LocalSystem")},
			`HKLM\` + servicesKey + `\Tcpip`:                     {str("ImagePath", `System32\drivers\tcpip.sys`), num("Type", 1), num("Start", 0)},
			`HKLM\` + servicesKey + `\Noise`:                     {str("Description", "not a service")},
			`HKLM\` + servicesKey + `\ManualDriver`:              {str("ImagePath", `x.sys`), num("Type", 1), num("Start", 3)},
		},
	}
	s := CollectWindows(reg, env)
	spooler := find(t, s, KindService, "service:Spooler")
	if !strings.Contains(spooler.Detail, "spoolsv.exe") || !strings.Contains(spooler.Detail, "automatic") || !strings.Contains(spooler.Detail, "LocalSystem") {
		t.Errorf("a service shows what it runs, how it starts and as whom: %q", spooler.Detail)
	}
	if hosted := find(t, s, KindService, "service:svchost-hosted"); !strings.Contains(hosted.Detail, "evil.dll") {
		t.Errorf("a service hosted by svchost must show the library it loads: %q", hosted.Detail)
	}
	backdoor := find(t, s, KindService, "service:Backdoor")
	if strings.Contains(backdoor.Detail, "hunter2") {
		t.Errorf("a password in a service command line is shown: %q", backdoor.Detail)
	}
	if driver := find(t, s, KindService, "service:Tcpip"); !strings.Contains(driver.Detail, "driver") {
		t.Errorf("a driver that starts at boot is listed as one: %q", driver.Detail)
	}
	if has(s, KindService, "service:Noise") || has(s, KindService, "service:ManualDriver") {
		t.Error("a key that is no service, or a driver that is not started with the system, was listed")
	}
	// Changing what a service runs changes its hash.
	before := backdoor.Hash
	reg.values[`HKLM\`+servicesKey+`\Backdoor`] = []RegValue{str("ImagePath", `C:\ProgramData\x\other.exe`), num("Type", 0x10), num("Start", 2), str("ObjectName", "LocalSystem")}
	if find(t, CollectWindows(reg, env), KindService, "service:Backdoor").Hash == before {
		t.Error("a service that runs another program kept its hash")
	}
}

func TestWindowsRunKeysOfTheMachineAndLoadedUsers(t *testing.T) {
	env, _ := windowsMachine(t)
	run := `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
	sid := "S-1-5-21-111-222-333-1001"
	reg := fakeRegistry{
		subkeys: map[string][]string{
			`HKU\`:                {sid, sid + "_Classes", ".DEFAULT", "S-1-5-18"},
			`HKLM\` + ifeoKey:     {"sethc.exe", "notepad.exe"},
			`HKLM\` + servicesKey: {},
		},
		values: map[string][]RegValue{
			`HKLM\` + run:            {str("Updater", `C:\Program Files\App\upd.exe /silent`)},
			`HKU\` + sid + `\` + run: {str("Sync", `C:\Users\bob\AppData\Roaming\sync.exe --token abc123`)},
			`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`: {str("Shell", "explorer.exe"), str("Userinit", `C:\Windows\system32\userinit.exe,`)},
			`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`:  {str("AppInit_DLLs", `C:\x\hook.dll`), num("LoadAppInit_DLLs", 1)},
			`HKLM\SYSTEM\CurrentControlSet\Control\Lsa`:                  {{Name: "Authentication Packages", Multi: []string{"msv1_0", "evil"}}},
			`HKLM\` + ifeoKey + `\sethc.exe`:                             {str("Debugger", `C:\Windows\System32\cmd.exe`)},
			`HKLM\` + ifeoKey + `\notepad.exe`:                           {str("Other", "x")},
		},
	}
	s := CollectWindows(reg, env)
	find(t, s, KindAutostart, `registry:HKLM\`+run+`\Updater`)
	user := find(t, s, KindAutostart, `registry:HKU\`+sid+`\`+run+`\Sync`)
	if strings.Contains(user.Detail, "abc123") {
		t.Errorf("a token is shown: %q", user.Detail)
	}
	find(t, s, KindAutostart, `registry:HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`)
	find(t, s, KindAutostart, `registry:HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs`)
	if lsa := find(t, s, KindAutostart, `registry:HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages`); !strings.Contains(lsa.Detail, "evil") {
		t.Errorf("a list value shows its items: %q", lsa.Detail)
	}
	find(t, s, KindAutostart, `registry:HKLM\`+ifeoKey+`\sethc.exe\Debugger`)
	for _, entry := range s.Entries {
		if strings.Contains(entry.Key, "_Classes") || strings.Contains(entry.Key, "S-1-5-18") || strings.Contains(entry.Key, `notepad.exe\Other`) {
			t.Errorf("something that is not a signed-in person's key was listed: %s", entry.Key)
		}
	}
}

func TestWindowsStartupFoldersTasksAndFiles(t *testing.T) {
	env, _ := windowsMachine(t)
	const tail = "Microsoft/Windows/Start Menu/Programs/Startup"
	writeAt(t, filepath.Join(env.ProgramData, tail, "tool.lnk"), []byte("lnk"))
	writeAt(t, filepath.Join(env.ProgramData, tail, "desktop.ini"), []byte("ini"))
	writeAt(t, filepath.Join(env.UsersDir, "bob", "AppData/Roaming", tail, "mine.bat"), []byte("echo"))
	writeAt(t, filepath.Join(env.SystemRoot, "System32/drivers/etc/hosts"), []byte("127.0.0.1 localhost\n"))
	task := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>-w hidden -File C:\ProgramData\x.ps1 -Password hunter2</Arguments></Exec></Actions>
</Task>`
	writeAt(t, filepath.Join(env.SystemRoot, "System32/Tasks/Updater"), utf16le(task))
	writeAt(t, filepath.Join(env.SystemRoot, "System32/Tasks/Microsoft/Windows/Defrag/ScheduledDefrag"), []byte(strings.Replace(task, "UTF-16", "UTF-8", 1)))
	s := CollectWindows(fakeRegistry{}, env)
	if !s.Complete {
		t.Fatalf("incomplete: %v", s.Problems)
	}
	find(t, s, KindAutostart, "startup:"+filepath.Join(env.ProgramData, tail, "tool.lnk"))
	find(t, s, KindAutostart, "startup:"+filepath.Join(env.UsersDir, "bob", "AppData/Roaming", tail, "mine.bat"))
	if has(s, KindAutostart, "startup:"+filepath.Join(env.ProgramData, tail, "desktop.ini")) {
		t.Error("desktop.ini is no startup entry")
	}
	updater := find(t, s, KindScheduled, `task:\Updater`)
	for _, want := range []string{"powershell.exe", "-w hidden", "as S-1-5-18", "highest privileges"} {
		if !strings.Contains(updater.Detail, want) {
			t.Errorf("a scheduled task shows %q: %q", want, updater.Detail)
		}
	}
	if strings.Contains(updater.Detail, "hunter2") {
		t.Errorf("a password in a task is shown: %q", updater.Detail)
	}
	if nested := find(t, s, KindScheduled, `task:\Microsoft\Windows\Defrag\ScheduledDefrag`); !strings.Contains(nested.Detail, "powershell.exe") {
		t.Errorf("a task in a folder is read too: %q", nested.Detail)
	}
	find(t, s, KindFile, filepath.Join(env.SystemRoot, "System32/drivers/etc/hosts"))
}

func TestWindowsDecodesUTF16AndUTF8Tasks(t *testing.T) {
	body := `<Task><Actions><Exec><Command>a.exe</Command></Exec></Actions></Task>`
	for name, raw := range map[string][]byte{"utf16": utf16le(body), "utf8": []byte(body), "utf8 with a mark": append([]byte("\xef\xbb\xbf"), body...)} {
		if got := taskDetail(raw); got != "a.exe" {
			t.Errorf("%s: %q", name, got)
		}
	}
	if taskDetail([]byte("not xml at all")) != "" {
		t.Error("something that is not a task must give no command")
	}
}
