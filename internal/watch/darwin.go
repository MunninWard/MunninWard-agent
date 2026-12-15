package watch

import (
	"bytes"
	"encoding/xml"
	"strings"
)

var darwinFiles = []string{
	"/etc/ssh/sshd_config", "/etc/hosts", "/etc/profile", "/etc/bashrc", "/etc/zshrc", "/etc/zprofile", "/etc/paths",
}

var darwinDirs = []string{"/etc/ssh/sshd_config.d", "/etc/pam.d", "/etc/paths.d"}

var darwinHomeFiles = []string{".zshrc", ".zprofile", ".zshenv", ".bash_profile", ".bashrc", ".profile", ".ssh/rc"}

// CollectDarwin lists what persists on a Mac: launch daemons and agents (with what they run),
// crontabs, periodic scripts, login items and the configuration files that matter. root is "/" on
// a real machine; a test gives a directory that stands for it.
func CollectDarwin(root string) Snapshot {
	s := New()
	t := tree{root: root, s: &s}
	for _, p := range darwinFiles {
		t.file(KindFile, p)
	}
	for _, p := range darwinDirs {
		t.dir(KindFile, p)
	}
	for _, name := range t.names("/Library/LaunchDaemons") {
		p := "/Library/LaunchDaemons/" + name
		t.entry(KindService, "launchd:"+p, p, plistCommand)
	}
	for _, name := range t.names("/Library/LaunchAgents") {
		p := "/Library/LaunchAgents/" + name
		t.entry(KindAutostart, "launchd:"+p, p, plistCommand)
	}
	for _, name := range t.names("/Library/StartupItems") {
		t.file(KindService, "/Library/StartupItems/"+name)
	}
	t.entry(KindScheduled, "cron:/etc/crontab", "/etc/crontab", cronCommands)
	for _, name := range t.names("/usr/lib/cron/tabs") {
		p := "/usr/lib/cron/tabs/" + name
		if !t.isDir(p) {
			t.entry(KindScheduled, "cron:"+p, p, cronCommands)
		}
	}
	for _, period := range []string{"daily", "weekly", "monthly"} {
		for _, name := range t.names("/etc/periodic/" + period) {
			t.file(KindScheduled, "/etc/periodic/"+period+"/"+name)
		}
	}
	count := 0
	for _, name := range t.names("/Users") {
		dir := "/Users/" + name
		if name == "Shared" || name == "Guest" || strings.HasPrefix(name, ".") || !t.isDir(dir) {
			continue
		}
		if count++; count > maxHomes {
			s.Note("homes_truncated")
			break
		}
		for _, file := range darwinHomeFiles {
			t.file(KindFile, dir+"/"+file)
		}
		for _, agent := range t.names(dir + "/Library/LaunchAgents") {
			p := dir + "/Library/LaunchAgents/" + agent
			t.entry(KindAutostart, "launchd:"+p, p, plistCommand)
		}
		// The login items the user added in System Settings; the file is not read, only hashed.
		t.file(KindAutostart, dir+"/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm")
	}
	return s
}

// pnode is one element of a property list.
type pnode struct {
	XMLName  xml.Name
	Text     string  `xml:",chardata"`
	Children []pnode `xml:",any"`
}

// plistCommand reads the label and what a launchd property list runs. A binary property list is not
// read: it is hashed like the others and shown as such.
func plistCommand(content []byte) string {
	if bytes.HasPrefix(content, []byte("bplist")) {
		return "(binary property list)"
	}
	decoder := xml.NewDecoder(bytes.NewReader(content))
	decoder.Strict = false
	decoder.Entity = xml.HTMLEntity
	var root pnode
	if err := decoder.Decode(&root); err != nil || len(root.Children) == 0 || root.Children[0].XMLName.Local != "dict" {
		return ""
	}
	values := map[string]string{}
	pairs := root.Children[0].Children
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i].XMLName.Local != "key" {
			i-- // out of step: look at the next element as a key
			continue
		}
		name, value := strings.TrimSpace(pairs[i].Text), pairs[i+1]
		switch value.XMLName.Local {
		case "string":
			values[name] = strings.TrimSpace(value.Text)
		case "array":
			var items []string
			for _, child := range value.Children {
				if child.XMLName.Local == "string" {
					items = append(items, strings.TrimSpace(child.Text))
				}
			}
			values[name] = strings.Join(items, " ")
		case "true", "false":
			values[name] = value.XMLName.Local
		}
	}
	var parts []string
	if label := values["Label"]; label != "" {
		parts = append(parts, label)
	}
	switch {
	case values["ProgramArguments"] != "":
		parts = append(parts, values["ProgramArguments"])
	case values["Program"] != "":
		parts = append(parts, values["Program"])
	}
	if values["RunAtLoad"] == "true" {
		parts = append(parts, "at load")
	}
	if values["KeepAlive"] == "true" {
		parts = append(parts, "kept alive")
	}
	if values["Disabled"] == "true" {
		parts = append(parts, "disabled")
	}
	return strings.Join(parts, "; ")
}
