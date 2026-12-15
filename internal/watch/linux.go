package watch

import (
	"os"
	"path"
	"strings"
)

// Linux files that decide how the machine behaves or what runs for every user. Package updates
// change some of them; the platform lets a person accept such a change.
var linuxFiles = []string{
	"/etc/ssh/sshd_config", "/etc/ssh/sshrc",
	"/etc/hosts", "/etc/nsswitch.conf", "/etc/environment",
	"/etc/ld.so.preload", "/etc/ld.so.conf",
	"/etc/profile", "/etc/bash.bashrc", "/etc/rc.local",
	"/etc/modules",
}

// Directories whose files are listed one by one.
var linuxDirs = []string{
	"/etc/ssh/sshd_config.d", "/etc/pam.d", "/etc/ld.so.conf.d", "/etc/profile.d",
	"/etc/modules-load.d", "/etc/modprobe.d",
}

// What every account that can sign in has that runs when it does.
var linuxHomeFiles = []string{
	".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout",
	".zshrc", ".zprofile", ".zshenv", ".pam_environment", ".ssh/rc",
}

// CollectLinux lists what persists on a Linux machine (Proxmox included). root is "/" on a real
// machine; a test gives a directory that stands for it.
func CollectLinux(root string) Snapshot {
	s := New()
	t := tree{root: root, s: &s}
	for _, p := range linuxFiles {
		t.file(KindFile, p)
	}
	for _, p := range linuxDirs {
		t.dir(KindFile, p)
	}
	linuxScheduled(t)
	linuxSystemd(t)
	for _, name := range t.names("/etc/init.d") {
		t.file(KindService, "/etc/init.d/"+name)
	}
	for _, h := range t.homes("/etc/passwd") {
		for _, name := range linuxHomeFiles {
			t.file(KindFile, h.dir+"/"+name)
		}
		for _, name := range t.names(h.dir + "/.config/autostart") {
			p := h.dir + "/.config/autostart/" + name
			t.entry(KindAutostart, p, p, desktopCommand)
		}
		for _, name := range t.names(h.dir + "/.config/systemd/user") {
			p := h.dir + "/.config/systemd/user/" + name
			if strings.HasSuffix(name, ".timer") {
				t.entry(KindScheduled, "systemd-user:"+p, p, unitCommands)
			} else if strings.HasSuffix(name, ".service") {
				t.entry(KindService, "systemd-user:"+p, p, unitCommands)
			}
		}
	}
	return s
}

func linuxScheduled(t tree) {
	t.entry(KindScheduled, "cron:/etc/crontab", "/etc/crontab", cronCommands)
	t.entry(KindScheduled, "cron:/etc/anacrontab", "/etc/anacrontab", cronCommands)
	for _, name := range t.names("/etc/cron.d") {
		p := "/etc/cron.d/" + name
		t.entry(KindScheduled, "cron:"+p, p, cronCommands)
	}
	for _, period := range []string{"hourly", "daily", "weekly", "monthly"} {
		for _, name := range t.names("/etc/cron." + period) {
			t.file(KindScheduled, "/etc/cron."+period+"/"+name)
		}
	}
	// A crontab per account: Debian keeps them in one place and Red Hat in another.
	for _, dir := range []string{"/var/spool/cron/crontabs", "/var/spool/cron"} {
		for _, name := range t.names(dir) {
			p := dir + "/" + name
			if t.isDir(p) || strings.HasPrefix(name, ".") {
				continue
			}
			t.entry(KindScheduled, "cron:"+p, p, cronCommands)
		}
	}
	for _, dir := range []string{"/var/spool/cron/atjobs", "/var/spool/at"} {
		for _, name := range t.names(dir) {
			p := dir + "/" + name
			if t.isDir(p) || strings.HasPrefix(name, ".") {
				continue
			}
			t.file(KindScheduled, p)
		}
	}
}

// linuxSystemd lists the units an administrator made, the drop-ins that change a unit and what is
// enabled. A unit that comes with a package is only listed when it is enabled, by its link: its
// file changes with every update of the package.
func linuxSystemd(t tree) {
	const base = "/etc/systemd/system"
	for _, name := range t.names(base) {
		p := base + "/" + name
		full := t.path(p)
		info, err := os.Lstat(full)
		if err != nil {
			continue
		}
		kind := KindService
		if strings.HasSuffix(name, ".timer") {
			kind = KindScheduled
		}
		switch {
		case info.IsDir() && (strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires")):
			for _, child := range t.names(p) {
				linuxEnabled(t, p+"/"+child, child)
			}
		case info.IsDir() && strings.HasSuffix(name, ".d"):
			for _, child := range t.names(p) {
				if strings.HasSuffix(child, ".conf") {
					dropin := p + "/" + child
					t.entry(KindService, "systemd-dropin:"+dropin, dropin, unitCommands)
				}
			}
		case info.Mode()&os.ModeSymlink != 0:
			// An alias, or a unit masked by a link to /dev/null.
			target, err := os.Readlink(full)
			if err != nil || target == "/dev/null" {
				continue
			}
			t.s.Add(Entry{Kind: kind, Key: "systemd:" + name, Hash: HashBytes([]byte("symlink:" + target)), Detail: "link to " + path.Base(target)})
		case info.Mode().IsRegular() && isUnitFile(name):
			t.entry(kind, "systemd:"+name, p, unitCommands)
		}
	}
}

func isUnitFile(name string) bool {
	for _, suffix := range []string{".service", ".timer", ".socket", ".path", ".mount", ".automount"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// linuxEnabled lists a unit that something wants: usually a link to a unit that came with a package.
func linuxEnabled(t tree, p, unit string) {
	full := t.path(p)
	info, err := os.Lstat(full)
	if err != nil {
		return
	}
	kind := KindService
	if strings.HasSuffix(unit, ".timer") {
		kind = KindScheduled
	}
	key := "systemd-enabled:" + p
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(full)
		if err != nil {
			return
		}
		entry := Entry{Kind: kind, Key: key, Hash: HashBytes([]byte("symlink:" + target)), Detail: "enabled; " + path.Base(target)}
		// A unit of the administrator's own (in /etc) is read for what it runs.
		if strings.HasPrefix(target, "/etc/") {
			if content, ok := t.read(target); ok {
				entry.Detail = "enabled; " + MaskCommand(unitCommands(content))
				entry.Hash = HashBytes(append([]byte("symlink:"+target+"\n"), content...))
			}
		}
		t.s.Add(entry)
		return
	}
	if info.Mode().IsRegular() {
		t.entry(kind, key, p, unitCommands)
	}
}
