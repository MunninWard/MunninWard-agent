//go:build darwin

package mac

import (
	"context"
	"os/exec"

	"github.com/MunninWard/MunninWard-agent/internal/exposure"
	"github.com/MunninWard/MunninWard-agent/platform"
)

var _ platform.ExposureLister = (*Platform)(nil)

// Exposure lists the listening ports, the applications and Homebrew's packages.
func (p *Platform) Exposure(context.Context) (exposure.Snapshot, error) {
	return exposure.CollectDarwin("/", func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).Output()
	}), nil
}
