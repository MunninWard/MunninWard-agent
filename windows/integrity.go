//go:build windows

package windows

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/MunninWard/MunninWard-agent/internal/integrity"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// IntegrityProbe follows the service configuration and who may use the state directory.
func (p *Platform) IntegrityProbe() integrity.Probe {
	return serviceProbe{stateDir: p.stateDir, checkACL: !p.customStateDir}
}

type serviceProbe struct {
	stateDir string
	// checkACL is false when MUNINNWARD_STATE_DIR points somewhere of the developer's own.
	checkACL bool
}

// Fingerprints hashes what decides what runs and how it restarts: the command line, the start
// type, the account, the dependencies and the recovery actions. A machine where the agent is not a
// service (started by hand) has none.
func (s serviceProbe) Fingerprints(string) ([]integrity.Fingerprint, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("open the service manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(platform.ServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil, nil
		}
		return nil, fmt.Errorf("open the agent's service: %w", err)
	}
	defer service.Close()
	cfg, err := service.Config()
	if err != nil {
		return nil, fmt.Errorf("read the agent's service configuration: %w", err)
	}
	var parts []string
	parts = append(parts,
		cfg.BinaryPathName,
		fmt.Sprint(cfg.StartType, cfg.ErrorControl, cfg.DelayedAutoStart, cfg.ServiceType, cfg.SidType),
		cfg.ServiceStartName,
		strings.Join(cfg.Dependencies, ","),
	)
	if actions, err := service.RecoveryActions(); err == nil {
		for _, action := range actions {
			parts = append(parts, fmt.Sprint(action.Type, action.Delay))
		}
	}
	return []integrity.Fingerprint{{
		Label: "service", Kind: integrity.KindService,
		Hash: integrity.HashBytes([]byte(strings.Join(parts, "\x00"))),
		What: "The agent's Windows service configuration",
	}}, nil
}

// Problems: accounts other than SYSTEM and Administrators that may use the state directory, where
// the key is.
func (s serviceProbe) Problems(string) ([]integrity.Problem, error) {
	if !s.checkACL {
		return nil, nil
	}
	descriptor, err := windows.GetNamedSecurityInfo(s.stateDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, nil
		}
		return nil, fmt.Errorf("read the access to the state directory: %w", err)
	}
	extra := integrity.UnexpectedTrustees(descriptor.String(), "SY", "BA", "S-1-5-18", "S-1-5-32-544")
	if len(extra) == 0 {
		return nil, nil
	}
	return []integrity.Problem{{
		Key:     "state:acl",
		Message: fmt.Sprintf("%d account(s) besides SYSTEM and Administrators may use the state directory", len(extra)),
	}}, nil
}
