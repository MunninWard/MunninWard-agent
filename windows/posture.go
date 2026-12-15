//go:build windows

package windows

import (
	"context"
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/MunninWard/MunninWard-agent/internal/posture"
	"github.com/MunninWard/MunninWard-agent/platform"
)

var _ platform.PostureChecker = (*Platform)(nil)

// Posture checks how well the machine is hardened from the registry and the service manager. Nothing
// is changed.
func (p *Platform) Posture(context.Context) (posture.Snapshot, error) {
	return posture.CollectWindows(postureRegistry{}), nil
}

// postureRegistry reads the machine's registry and service manager for the posture checks.
type postureRegistry struct{}

func (postureRegistry) DWORD(path, name string) (uint64, bool, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return value, true, nil
}

func (postureRegistry) Service(name string) (installed, running bool, err error) {
	manager, err := mgr.Connect()
	if err != nil {
		return false, false, err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return true, false, err
	}
	return true, status.State == svc.Running, nil
}
