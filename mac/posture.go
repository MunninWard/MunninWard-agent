//go:build darwin

package mac

import (
	"context"

	"github.com/MunninWard/MunninWard-agent/internal/posture"
	"github.com/MunninWard/MunninWard-agent/platform"
)

var _ platform.PostureChecker = (*Platform)(nil)

// Posture checks how well the Mac is hardened with a few fixed system programs. Nothing is changed.
func (p *Platform) Posture(ctx context.Context) (posture.Snapshot, error) {
	env := posture.Env{
		Run: posture.ExecRun,
		Find: func(name string) (string, bool) {
			return posture.FindIn([]string{"/usr/sbin", "/usr/bin"}, name)
		},
	}
	env.SSHActive = func(ctx context.Context) bool { return posture.MacSSHRunning(ctx, env) }
	return posture.CollectMac(ctx, env), nil
}
