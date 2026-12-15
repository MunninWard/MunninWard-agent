//go:build linux

package linux

import (
	"context"

	"github.com/MunninWard/MunninWard-agent/internal/watch"
	"github.com/MunninWard/MunninWard-agent/platform"
)

var _ platform.PersistenceLister = (*Platform)(nil)

// Persistence lists services, scheduled jobs, autostart entries and the configuration files that
// matter, from /etc and the home directories (the host's when run in a container).
func (p *Platform) Persistence(context.Context) (watch.Snapshot, error) {
	root := p.root
	if root == "" {
		root = "/"
	}
	return watch.CollectLinux(root), nil
}
