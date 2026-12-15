//go:build darwin

package mac

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

const dsclTimeout = 30 * time.Second

func readRecords(ctx context.Context, path string, attributes ...string) ([]record, error) {
	ctx, cancel := context.WithTimeout(ctx, dsclTimeout)
	defer cancel()
	arguments := append([]string{"-plist", ".", "-readall", path}, attributes...)
	output, err := exec.CommandContext(ctx, "/usr/bin/dscl", arguments...).Output()
	if err != nil {
		return nil, fmt.Errorf("dscl %s: %w", path, err)
	}
	return parseRecords(output)
}

var machineFiles = inventory.ConfigFiles{
	Read: os.ReadFile,
	List: func(dir string) ([]string, error) {
		entries, err := os.ReadDir(dir)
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

// Accounts lists the local accounts from the directory service of this machine (".").
func (p *Platform) Accounts(ctx context.Context) (inventory.Snapshot, error) {
	users, err := readRecords(ctx, "/Users", "RecordName", "UniqueID", "PrimaryGroupID", "UserShell", "NFSHomeDirectory", "AuthenticationAuthority")
	if err != nil {
		return inventory.Snapshot{}, fmt.Errorf("list users: %w", err)
	}
	if len(users) == 0 {
		return inventory.Snapshot{}, errors.New("list users: the directory returned none")
	}
	groups, groupsErr := readRecords(ctx, "/Groups", "RecordName", "PrimaryGroupID", "GroupMembership")
	snapshot := buildAccounts(users, groups)
	rights := inventory.UnixSources{
		Files: machineFiles, Sudoers: "/etc/sudoers", SshdConfig: "/etc/ssh/sshd_config", Keys: inventory.ReadKeys,
	}
	if groupsErr != nil {
		snapshot.Incomplete("groups_unreadable")
	} else {
		rights.GroupIDs = groupIDs(groups)
	}
	inventory.AddUnixRights(&snapshot, rights)
	addSessions(&snapshot)
	return snapshot, nil
}

// addSessions reads who is logged in from utmpx. What cannot be read is unknown, never "nobody".
func addSessions(snapshot *inventory.Snapshot) {
	data, err := os.ReadFile("/var/run/utmpx")
	if errors.Is(err, fs.ErrNotExist) {
		snapshot.Sessions = []inventory.Session{}
		return
	}
	if err != nil {
		snapshot.Note("sessions_unreadable")
		return
	}
	sessions, err := inventory.ParseUtmpx(data)
	if err != nil {
		snapshot.Note("sessions_unreadable")
		return
	}
	snapshot.Sessions = sessions
}
