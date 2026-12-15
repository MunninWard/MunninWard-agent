package watch

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
)

// Registry is the part of the Windows registry the collector reads. The real one is in the windows
// package; a test gives a fake, so that the collector runs on any system.
type Registry interface {
	// SubKeys names the keys directly under a key. A key that does not exist gives no names and no error.
	SubKeys(root, path string) ([]string, error)
	// Values returns the values of a key. A key that does not exist gives none and no error.
	Values(root, path string) ([]RegValue, error)
}

// Registry roots.
const (
	HKLM = "HKLM"
	HKU  = "HKU"
)

// RegValue is one registry value. Str is set for text values (also the ones that expand variables),
// Num for numbers, Multi for lists of text.
type RegValue struct {
	Name  string
	Str   string
	Num   uint64
	Multi []string
	// IsNum is true for a number, as a zero would otherwise look like no value.
	IsNum bool
}

// WinEnv is where the folders of the machine are.
type WinEnv struct {
	SystemRoot  string // C:\Windows
	ProgramData string // C:\ProgramData
	UsersDir    string // C:\Users
}

// Where Windows starts programs from the registry, for the machine and for every loaded user.
var runKeys = []string{
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Run`,
	`SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`,
	`SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices`,
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`,
	`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`,
	`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`,
}

// Single values that decide what runs at sign-in, at boot or inside every program.
var namedValues = []struct{ path, name string }{
	{`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Shell"},
	{`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Userinit"},
	{`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Taskman"},
	{`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`, "AppInit_DLLs"},
	{`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`, "LoadAppInit_DLLs"},
	{`SYSTEM\CurrentControlSet\Control\Session Manager`, "BootExecute"},
	{`SYSTEM\CurrentControlSet\Control\Lsa`, "Authentication Packages"},
	{`SYSTEM\CurrentControlSet\Control\Lsa`, "Notification Packages"},
	{`SYSTEM\CurrentControlSet\Control\Lsa`, "Security Packages"},
}

const (
	servicesKey = `SYSTEM\CurrentControlSet\Services`
	ifeoKey     = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
	// A service of a user or domain account has a SID like this; others (services, the system) are not
	// signed-in people.
	userHive = `^S-1-5-21-[0-9-]+$`
)

var userHiveRE = regexp.MustCompile(userHive)

// CollectWindows lists what persists on a Windows machine: services and drivers that start with
// the system, what the registry starts at sign-in, the startup folders, scheduled tasks and a few
// files. Only users whose registry hive is loaded (they are signed in) have their Run keys read.
func CollectWindows(reg Registry, env WinEnv) Snapshot {
	s := New()
	windowsServices(&s, reg)
	windowsRegistryStarts(&s, reg)
	windowsStartupFolders(&s, env)
	windowsTasks(&s, env)
	for _, file := range []string{
		filepath.Join(env.SystemRoot, "System32/drivers/etc/hosts"),
		filepath.Join(env.SystemRoot, "System32/WindowsPowerShell/v1.0/profile.ps1"),
		filepath.Join(env.SystemRoot, "System32/WindowsPowerShell/v1.0/Microsoft.PowerShell_profile.ps1"),
	} {
		AddFile(&s, KindFile, file, file)
	}
	return s
}

func regString(values []RegValue, name string) (string, bool) {
	for _, value := range values {
		if strings.EqualFold(value.Name, name) && !value.IsNum && value.Multi == nil {
			return value.Str, true
		}
	}
	return "", false
}

func regNumber(values []RegValue, name string) (uint64, bool) {
	for _, value := range values {
		if strings.EqualFold(value.Name, name) && value.IsNum {
			return value.Num, true
		}
	}
	return 0, false
}

func startType(n uint64) string {
	switch n {
	case 0:
		return "boot"
	case 1:
		return "system"
	case 2:
		return "automatic"
	case 3:
		return "manual"
	case 4:
		return "disabled"
	}
	return fmt.Sprintf("start %d", n)
}

// windowsServices lists the services and the drivers that start before anyone signs in. The command
// is what the service runs (for a service hosted by svchost, the library it loads).
func windowsServices(s *Snapshot, reg Registry) {
	names, err := reg.SubKeys(HKLM, servicesKey)
	if err != nil {
		s.Incomplete("services_unreadable")
		return
	}
	slices.Sort(names)
	for _, name := range names {
		values, err := reg.Values(HKLM, servicesKey+`\`+name)
		if err != nil {
			s.Note(NoteUnreadable)
			continue
		}
		kind, hasType := regNumber(values, "Type")
		start, hasStart := regNumber(values, "Start")
		image, hasImage := regString(values, "ImagePath")
		if !hasType || !hasStart {
			continue
		}
		isService := kind&0x30 != 0 // runs in its own process or shares one
		isDriver := kind&0x3 != 0   // kernel or file system driver
		if !isService && !(isDriver && start <= 2) {
			continue
		}
		if !hasImage && isService {
			continue
		}
		account, _ := regString(values, "ObjectName")
		parameters, _ := reg.Values(HKLM, servicesKey+`\`+name+`\Parameters`)
		dll, _ := regString(parameters, "ServiceDll")
		detail := []string{image}
		if dll != "" {
			detail = append(detail, "dll "+dll)
		}
		detail = append(detail, startType(start))
		if account != "" {
			detail = append(detail, "account "+account)
		}
		if isDriver && !isService {
			detail = append(detail, "driver")
		}
		text := strings.Join(detail, "; ")
		s.Add(Entry{Kind: KindService, Key: "service:" + name, Hash: HashBytes([]byte(fmt.Sprintf("%s|%s|%s|%d|%d", image, dll, account, start, kind))), Detail: MaskCommand(text)})
	}
}

// windowsRegistryStarts lists the Run keys of the machine and of every loaded user, and the single
// values that decide what runs at sign-in.
func windowsRegistryStarts(s *Snapshot, reg Registry) {
	hives := []struct{ root, prefix, label string }{{HKLM, "", "HKLM"}}
	users, err := reg.SubKeys(HKU, "")
	if err != nil {
		s.Note("users_unreadable")
	}
	slices.Sort(users)
	for _, sid := range users {
		if userHiveRE.MatchString(sid) {
			hives = append(hives, struct{ root, prefix, label string }{HKU, sid + `\`, "HKU\\" + sid})
		}
	}
	for _, hive := range hives {
		for _, key := range runKeys {
			values, err := reg.Values(hive.root, hive.prefix+key)
			if err != nil {
				s.Note(NoteUnreadable)
				continue
			}
			for _, value := range values {
				if value.Name == "" || value.IsNum {
					continue
				}
				addRegistryStart(s, hive.label+`\`+key+`\`+value.Name, value)
			}
		}
	}
	for _, spec := range namedValues {
		values, err := reg.Values(HKLM, spec.path)
		if err != nil {
			s.Note(NoteUnreadable)
			continue
		}
		for _, value := range values {
			if strings.EqualFold(value.Name, spec.name) {
				addRegistryStart(s, `HKLM\`+spec.path+`\`+spec.name, value)
			}
		}
	}
	// A program started in place of another ("debugger") runs whenever the other one is started.
	programs, err := reg.SubKeys(HKLM, ifeoKey)
	if err != nil {
		s.Note(NoteUnreadable)
	}
	slices.Sort(programs)
	for _, program := range programs {
		values, err := reg.Values(HKLM, ifeoKey+`\`+program)
		if err != nil {
			continue
		}
		for _, name := range []string{"Debugger", "VerifierDlls", "GlobalFlag"} {
			for _, value := range values {
				if strings.EqualFold(value.Name, name) {
					addRegistryStart(s, `HKLM\`+ifeoKey+`\`+program+`\`+name, value)
				}
			}
		}
	}
}

func addRegistryStart(s *Snapshot, key string, value RegValue) {
	text := value.Str
	if value.IsNum {
		text = fmt.Sprintf("%d", value.Num)
	}
	if value.Multi != nil {
		text = strings.Join(value.Multi, "; ")
	}
	s.Add(Entry{Kind: KindAutostart, Key: "registry:" + key, Hash: HashBytes([]byte(text)), Detail: MaskCommand(text)})
}

// windowsStartupFolders lists what is in the startup folder of the machine and of every account's
// profile. A shortcut is hashed, not followed.
func windowsStartupFolders(s *Snapshot, env WinEnv) {
	const tail = "Microsoft/Windows/Start Menu/Programs/Startup"
	folders := []string{filepath.Join(env.ProgramData, tail)}
	if entries, err := os.ReadDir(env.UsersDir); err == nil {
		count := 0
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			if count++; count > maxHomes {
				s.Note("homes_truncated")
				break
			}
			folders = append(folders, filepath.Join(env.UsersDir, entry.Name(), "AppData/Roaming", tail))
		}
	}
	for _, folder := range folders {
		names, ok := ListDir(s, folder)
		if !ok {
			continue
		}
		for _, name := range names {
			if strings.EqualFold(name, "desktop.ini") {
				continue
			}
			path := filepath.Join(folder, name)
			AddFile(s, KindAutostart, "startup:"+path, path)
		}
	}
}

// taskFile is the part of a scheduled task's XML that says what it runs.
type taskFile struct {
	Principals struct {
		Principal struct {
			UserID   string `xml:"UserId"`
			RunLevel string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Settings struct {
		Enabled string `xml:"Enabled"`
	} `xml:"Settings"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
		ComHandler []struct {
			ClassID string `xml:"ClassId"`
		} `xml:"ComHandler"`
	} `xml:"Actions"`
}

var xmlDeclaration = regexp.MustCompile(`^\s*<\?xml[^>]*\?>`)

// decodeText turns a file that is UTF-16 (with a byte order mark), as task files are, or UTF-8 into text.
func decodeText(raw []byte) string {
	if len(raw) >= 2 && ((raw[0] == 0xFF && raw[1] == 0xFE) || (raw[0] == 0xFE && raw[1] == 0xFF)) {
		little := raw[0] == 0xFF
		units := make([]uint16, 0, len(raw)/2)
		for i := 2; i+1 < len(raw); i += 2 {
			if little {
				units = append(units, uint16(raw[i])|uint16(raw[i+1])<<8)
			} else {
				units = append(units, uint16(raw[i+1])|uint16(raw[i])<<8)
			}
		}
		return string(utf16.Decode(units))
	}
	return strings.TrimPrefix(string(raw), "\ufeff")
}

// taskDetail is what a scheduled task runs, for whom, and whether it is switched on.
func taskDetail(raw []byte) string {
	text := xmlDeclaration.ReplaceAllString(decodeText(raw), "")
	var task taskFile
	decoder := xml.NewDecoder(bytes.NewReader([]byte(text)))
	decoder.Strict = false
	if err := decoder.Decode(&task); err != nil && err != io.EOF {
		return ""
	}
	var parts []string
	for _, exec := range task.Actions.Exec {
		parts = append(parts, strings.TrimSpace(exec.Command+" "+exec.Arguments))
	}
	for _, handler := range task.Actions.ComHandler {
		parts = append(parts, "COM "+strings.TrimSpace(handler.ClassID))
	}
	if user := strings.TrimSpace(task.Principals.Principal.UserID); user != "" {
		parts = append(parts, "as "+user)
	}
	if strings.EqualFold(strings.TrimSpace(task.Principals.Principal.RunLevel), "HighestAvailable") {
		parts = append(parts, "highest privileges")
	}
	if strings.EqualFold(strings.TrimSpace(task.Settings.Enabled), "false") {
		parts = append(parts, "disabled")
	}
	return MaskCommand(strings.Join(parts, "; "))
}

// windowsTasks lists the scheduled tasks from the files Windows keeps them in.
func windowsTasks(s *Snapshot, env WinEnv) {
	root := filepath.Join(env.SystemRoot, "System32/Tasks")
	count := 0
	var walk func(dir, relative string, depth int)
	walk = func(dir, relative string, depth int) {
		names, ok := ListDir(s, dir)
		if !ok {
			return
		}
		for _, name := range names {
			path := filepath.Join(dir, name)
			info, err := os.Lstat(path)
			if err != nil {
				s.Note(NoteUnreadable)
				continue
			}
			switch {
			case info.IsDir():
				if depth < 6 {
					walk(path, relative+`\`+name, depth+1)
				}
			case info.Mode().IsRegular():
				if count++; count > 1000 {
					s.Note("tasks_truncated")
					return
				}
				key := `task:` + relative + `\` + name
				AddFile(s, KindScheduled, key, path)
				if info.Size() <= maxDefinition && len(s.Entries) > 0 && s.Entries[len(s.Entries)-1].Key == key {
					if raw, err := os.ReadFile(path); err == nil {
						s.Entries[len(s.Entries)-1].Detail = taskDetail(raw)
					}
				}
			}
		}
	}
	walk(root, "", 0)
}
