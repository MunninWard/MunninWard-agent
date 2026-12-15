//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

// hostPath is where a path of the machine is found: below the host's root when run in a
// container, also when a link there points to an absolute path.
func (p *Platform) hostPath(path string) string {
	full := p.root + path
	for hops := 0; p.root != "" && hops < 8; hops++ {
		target, err := os.Readlink(full)
		if err != nil || !filepath.IsAbs(target) {
			break
		}
		full = p.root + target
	}
	return full
}

func (p *Platform) files() inventory.ConfigFiles {
	return inventory.ConfigFiles{
		Read: func(path string) ([]byte, error) { return os.ReadFile(p.hostPath(path)) },
		List: func(dir string) ([]string, error) {
			entries, err := os.ReadDir(p.hostPath(dir))
			if err != nil {
				return nil, err
			}
			var names []string
			for _, entry := range entries {
				if !entry.IsDir() {
					names = append(names, entry.Name())
				}
			}
			return names, nil
		},
	}
}

// Accounts lists the machine's local accounts from /etc (the host's when run in a container).
func (p *Platform) Accounts(context.Context) (inventory.Snapshot, error) {
	passwd, err := os.ReadFile(p.root + "/etc/passwd")
	if err != nil {
		return inventory.Snapshot{}, fmt.Errorf("read /etc/passwd: %w", err)
	}
	shadow, shadowErr := os.ReadFile(p.root + "/etc/shadow")
	group, groupErr := os.ReadFile(p.root + "/etc/group")
	files := accountFiles{
		passwd: string(passwd), shadow: string(shadow), group: string(group), loginDefs: p.read("/etc/login.defs"),
		shadowReadable: shadowErr == nil, groupReadable: groupErr == nil,
	}
	snapshot := parseAccounts(files, time.Now().Unix()/(24*60*60))
	rights := inventory.UnixSources{
		Files: p.files(), Sudoers: "/etc/sudoers", SshdConfig: "/etc/ssh/sshd_config",
		Keys: func(path string) ([]string, bool) { return inventory.ReadKeys(p.hostPath(path)) },
	}
	if files.groupReadable {
		rights.GroupIDs = groupIDs(files.group)
	}
	inventory.AddUnixRights(&snapshot, rights)
	// Proxmox VE keeps its own users in the cluster file system, apart from /etc/passwd.
	inventory.AddProxmoxUsers(&snapshot, func(path string) ([]byte, error) { return os.ReadFile(p.hostPath(path)) }, time.Now().Unix())
	p.addSessions(&snapshot)
	return snapshot, nil
}

// addSessions reads who is logged in from utmp. A machine without the file has nobody logged in;
// one that cannot be read has sessions that are unknown (never "none").
func (p *Platform) addSessions(snapshot *inventory.Snapshot) {
	data, err := os.ReadFile(p.hostPath("/var/run/utmp"))
	if errors.Is(err, fs.ErrNotExist) {
		// Newer distributions have no utmp at all; systemd knows who is logged in.
		sessions, logindErr := p.logindSessions()
		if logindErr != nil {
			snapshot.Note("sessions_unreadable")
			return
		}
		snapshot.Sessions = sessions
		return
	}
	if err != nil {
		snapshot.Note("sessions_unreadable")
		return
	}
	// The processes of a host that is read through a container are not ours to look at.
	var alive func(pid int) bool
	if p.root == "" {
		alive = func(pid int) bool {
			_, err := os.Stat("/proc/" + strconv.Itoa(pid))
			return err == nil
		}
	}
	sessions, err := inventory.ParseUtmp(data, alive)
	if err != nil {
		snapshot.Note("sessions_unreadable")
		return
	}
	snapshot.Sessions = sessions
}
