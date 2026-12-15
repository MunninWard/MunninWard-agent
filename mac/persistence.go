//go:build darwin

package mac

import (
	"context"

	"github.com/MunninWard/MunninWard-agent/internal/watch"
	"github.com/MunninWard/MunninWard-agent/platform"
)

var _ platform.PersistenceLister = (*Platform)(nil)

// Persistence lists launch daemons and agents, crontabs, periodic scripts, login items and the
// configuration files that matter.
func (p *Platform) Persistence(context.Context) (watch.Snapshot, error) {
	return watch.CollectDarwin("/"), nil
}
