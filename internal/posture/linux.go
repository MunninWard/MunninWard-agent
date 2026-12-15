package posture

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// linuxToolDirs are the only directories a program is looked for in.
var linuxToolDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// LinuxTool finds a program in the fixed directories.
func LinuxTool(name string) (string, bool) { return FindIn(linuxToolDirs, name) }

// CollectLinux runs the checks that apply to a Linux machine (a Proxmox host included). A check that
// cannot be told gives "unknown", never "pass".
func CollectLinux(ctx context.Context, e Env) Snapshot {
	snapshot := New()
	if e.SSHActive == nil {
		e.SSHActive = func(context.Context) bool { return e.processRuns("sshd") }
	}
	e.sshChecks(ctx, &snapshot)
	e.firewallCheck(ctx, &snapshot)
	e.diskCheck(&snapshot)
	e.lsmCheck(&snapshot)
	e.secureBootCheck(&snapshot)
	e.updatesCheck(&snapshot)
	return snapshot
}

// processRuns tells whether a process with this name runs (read from /proc, no program is run).
func (e Env) processRuns(name string) bool {
	files, _ := filepath.Glob(e.Root + "/proc/[0-9]*/comm")
	for _, file := range files {
		if data, err := os.ReadFile(file); err == nil && strings.TrimSpace(string(data)) == name {
			return true
		}
	}
	return false
}

// diskCheck follows the device the root file system is on down through LVM and device mapper layers
// and tells whether one of them is an encrypted volume (LUKS or plain dm-crypt).
func (e Env) diskCheck(snapshot *Snapshot) {
	device, fsType, ok := e.rootDevice()
	if !ok {
		snapshot.Add(DiskEncrypted, Unknown, "unreadable")
		snapshot.Note("disk_unreadable")
		return
	}
	if device == "" {
		// A container's overlay, a tmpfs or ZFS: there is no block device to follow.
		value := "unsupported"
		if fsType == "zfs" {
			value = "zfs"
		}
		snapshot.Add(DiskEncrypted, Unknown, value)
		return
	}
	found, kind, readable := e.encryptedBelow(device, 0)
	switch {
	case found:
		snapshot.Add(DiskEncrypted, Pass, kind)
	case !readable:
		snapshot.Add(DiskEncrypted, Unknown, "unreadable")
		snapshot.Note("disk_unreadable")
	default:
		snapshot.Add(DiskEncrypted, Fail, "none")
	}
}

// rootDevice finds the name of the block device the root file system is mounted from (as in
// /sys/class/block). The name is empty when the file system has no block device.
func (e Env) rootDevice() (device, fsType string, ok bool) {
	text, err := e.readFile("/proc/self/mountinfo")
	if err != nil {
		return "", "", false
	}
	var majorMinor, source string
	for _, line := range strings.Split(text, "\n") {
		before, after, found := strings.Cut(line, " - ")
		if !found {
			continue
		}
		fields := strings.Fields(before)
		rest := strings.Fields(after)
		if len(fields) < 5 || len(rest) < 2 || fields[4] != "/" {
			continue
		}
		majorMinor, fsType, source = fields[2], rest[0], rest[1]
	}
	if majorMinor == "" {
		return "", "", false
	}
	if name := e.blockNameOf(majorMinor); name != "" {
		return name, fsType, true
	}
	// Some file systems (btrfs) have no device number of their own: follow the source instead.
	if strings.HasPrefix(source, "/dev/") {
		if real, err := filepath.EvalSymlinks(e.Root + source); err == nil {
			if name := filepath.Base(real); e.exists("/sys/class/block/" + name) {
				return name, fsType, true
			}
		}
		if name := filepath.Base(source); e.exists("/sys/class/block/" + name) {
			return name, fsType, true
		}
	}
	return "", fsType, true
}

// blockNameOf turns "major:minor" into the device's name, or "" for a device that is not a block device.
func (e Env) blockNameOf(majorMinor string) string {
	if strings.HasPrefix(majorMinor, "0:") {
		return ""
	}
	target, err := os.Readlink(e.Root + "/sys/dev/block/" + majorMinor)
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

const maxDeviceDepth = 8

// encryptedBelow reports whether the device, or any device it is built on, is an encrypted volume.
// readable is false when the device could not be looked at.
func (e Env) encryptedBelow(name string, depth int) (found bool, kind string, readable bool) {
	if depth > maxDeviceDepth || strings.ContainsAny(name, "/\x00") {
		return false, "", false
	}
	base := "/sys/class/block/" + name
	if !e.exists(base) {
		return false, "", false
	}
	readable = true
	if uuid, err := e.readFile(base + "/dm/uuid"); err == nil {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(uuid), "CRYPT-"); ok {
			if strings.HasPrefix(rest, "LUKS") {
				return true, "luks", true
			}
			return true, "dm-crypt", true
		}
	}
	entries, err := os.ReadDir(e.Root + base + "/slaves")
	if err != nil {
		return false, "", readable
	}
	for _, entry := range entries {
		innerFound, innerKind, innerReadable := e.encryptedBelow(entry.Name(), depth+1)
		if innerFound {
			return true, innerKind, true
		}
		readable = readable && innerReadable
	}
	return false, "", readable
}

// lsmCheck tells whether SELinux enforces or AppArmor is loaded.
func (e Env) lsmCheck(snapshot *Snapshot) {
	if text, err := e.readFile("/sys/fs/selinux/enforce"); err == nil {
		if strings.TrimSpace(text) == "1" {
			snapshot.Add(LSMActive, Pass, "selinux")
			return
		}
		if strings.TrimSpace(text) == "0" {
			// Permissive: AppArmor may still enforce.
			if e.apparmorOn() {
				snapshot.Add(LSMActive, Pass, "apparmor")
				return
			}
			snapshot.Add(LSMActive, Fail, "permissive")
			return
		}
	}
	if e.apparmorOn() {
		snapshot.Add(LSMActive, Pass, "apparmor")
		return
	}
	snapshot.Add(LSMActive, Fail, "none")
}

func (e Env) apparmorOn() bool {
	text, err := e.readFile("/sys/module/apparmor/parameters/enabled")
	return err == nil && strings.HasPrefix(strings.TrimSpace(text), "Y")
}

// secureBootCheck reads the firmware's Secure Boot variable. A machine that boots with BIOS has none.
func (e Env) secureBootCheck(snapshot *Snapshot) {
	if !e.exists("/sys/firmware/efi") {
		snapshot.Add(SecureBoot, NA, "bios")
		return
	}
	files, _ := filepath.Glob(e.Root + "/sys/firmware/efi/efivars/SecureBoot-*")
	if len(files) == 0 {
		snapshot.Add(SecureBoot, Unknown, "unreadable")
		return
	}
	data, err := os.ReadFile(files[0])
	if err != nil || len(data) < 5 {
		snapshot.Add(SecureBoot, Unknown, "unreadable")
		return
	}
	// Four bytes of attributes, then the value.
	if data[4] == 1 {
		snapshot.Add(SecureBoot, Pass, "on")
		return
	}
	snapshot.Add(SecureBoot, Fail, "off")
}

// updatesCheck tells whether security updates install by themselves, for the package systems whose
// configuration says so.
func (e Env) updatesCheck(snapshot *Snapshot) {
	switch {
	case e.exists("/etc/apt"):
		text, _ := e.readFile("/etc/apt/apt.conf.d/20auto-upgrades")
		if apticOn(text, "Unattended-Upgrade") {
			snapshot.Add(AutoUpdates, Pass, "unattended-upgrades")
			return
		}
		snapshot.Add(AutoUpdates, Fail, "none")
	case e.exists("/etc/dnf") || e.exists("/etc/yum.repos.d"):
		for _, pattern := range []string{"/etc/systemd/system/timers.target.wants/dnf-automatic*.timer", "/etc/systemd/system/timers.target.wants/dnf5-automatic*.timer"} {
			if files, _ := filepath.Glob(e.Root + pattern); len(files) > 0 {
				snapshot.Add(AutoUpdates, Pass, "dnf-automatic")
				return
			}
		}
		snapshot.Add(AutoUpdates, Fail, "none")
	default:
		snapshot.Add(AutoUpdates, NA, "")
	}
}

// apticOn reads a line like `APT::Periodic::Unattended-Upgrade "1";` and tells whether it is switched on.
func apticOn(text, key string) bool {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "APT::Periodic::"+key) {
			continue
		}
		value := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "APT::Periodic::"+key)), "\";")
		return value != "" && value != "0"
	}
	return false
}
