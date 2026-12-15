//go:build linux

package linux

import (
	"context"

	"github.com/MunninWard/MunninWard-agent/internal/posture"
	"github.com/MunninWard/MunninWard-agent/platform"
)

var _ platform.PostureChecker = (*Platform)(nil)

// Posture checks how well the machine is hardened. Nothing is changed. Run in a container with the
// host's file system mounted, it reads the host's files (the programs it asks are the container's).
func (p *Platform) Posture(ctx context.Context) (posture.Snapshot, error) {
	return posture.CollectLinux(ctx, posture.Env{Root: p.root, Run: posture.ExecRun, Find: posture.LinuxTool}), nil
}
