//go:build linux

package linux

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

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
	return parseAccounts(files, time.Now().Unix()/(24*60*60)), nil
}
