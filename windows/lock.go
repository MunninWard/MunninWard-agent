//go:build windows

package windows

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"

	"github.com/MunninWard/MunninWard-agent/platform"
)

func setServiceSDDL(sddl string) error {
	if err := setSDDLOf(platform.ServiceName, sddl); err != nil {
		return err
	}
	// The relay of a split agent is locked with it (it is as much the agent's connection as the core is).
	if err := setSDDLOf(RelayServiceName, sddl); err != nil && !isNoSuchService(err) {
		return err
	}
	return nil
}

func setSDDLOf(name, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse the service descriptor: %w", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("read the service descriptor: %w", err)
	}
	err = windows.SetNamedSecurityInfo(name, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return fmt.Errorf("set the service descriptor: %w", err)
	}
	return nil
}

// Lock keeps administrators from stopping, reconfiguring or deleting the service with the usual
// tools. An administrator can still change the descriptor (or run as SYSTEM), but the agent notices
// and puts it back, and the guard starts the service again.
func (p *Platform) Lock() error { return setServiceSDDL(LockedServiceSDDL) }

// Unlock gives the service its default descriptor again.
func (p *Platform) Unlock() error {
	err := setServiceSDDL(UnlockedServiceSDDL)
	if err != nil && isNoSuchService(err) {
		return nil
	}
	return err
}

// Locked says whether the service's descriptor is the locked kind.
func (p *Platform) Locked() (bool, error) {
	descriptor, err := windows.GetNamedSecurityInfo(platform.ServiceName, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		if isNoSuchService(err) {
			return false, nil
		}
		return false, fmt.Errorf("read the service descriptor: %w", err)
	}
	if !sddlLocked(descriptor.String()) {
		return false, nil
	}
	if p.Split() {
		relay, err := windows.GetNamedSecurityInfo(RelayServiceName, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			if isNoSuchService(err) {
				return false, nil
			}
			return false, fmt.Errorf("read the relay's service descriptor: %w", err)
		}
		return sddlLocked(relay.String()), nil
	}
	return true, nil
}

// isNoSuchService says the service is not installed.
func isNoSuchService(err error) bool {
	return err != nil && (errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND))
}
