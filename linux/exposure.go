//go:build linux

package linux

import (
	"context"

	"github.com/MunninWard/MunninWard-agent/internal/exposure"
	"github.com/MunninWard/MunninWard-agent/platform"
)

var _ platform.ExposureLister = (*Platform)(nil)

// Exposure lists what listens on the network (and which program owns it) and what is installed.
// Run in a container with the host's /proc mounted, it lists the host's.
func (p *Platform) Exposure(context.Context) (exposure.Snapshot, error) {
	root := p.root
	if root == "" {
		root = "/"
	}
	return exposure.CollectLinux(root), nil
}
