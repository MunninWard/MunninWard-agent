//go:build windows

package windows

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// UseSplit makes the next installation the split agent.
func (p *Platform) UseSplit(on bool) { p.wantSplit = on }

// Split says whether this machine runs the split agent: it was asked for, or it was installed so.
func (p *Platform) Split() bool {
	if p.wantSplit {
		return true
	}
	_, err := os.Stat(filepath.Join(p.stateDir, splitMarker))
	return err == nil
}

// relayDir is where the relay keeps its log (and, in step 5, its downloads). It is not the agent's state directory.
func (p *Platform) relayDir() string {
	return filepath.Join(filepath.Dir(p.stateDir), "relay")
}

// RelayState reports on the relay's service. Present is false on a machine that does not run split.
func (p *Platform) RelayState() (guard.ServiceState, error) {
	if !p.Split() {
		return guard.ServiceState{}, nil
	}
	return keeper{p: p}.stateOf(RelayServiceName)
}

// StartRelay starts the relay's service (the guard and the agent call it).
func (p *Platform) StartRelay() error { return keeper{p: p}.startService(RelayServiceName) }

// installSplit makes the split agent: the core's firewall rule, the relay's service and directory. The core's own
// service has been made by InstallService with the core's arguments.
func (p *Platform) installRelay(m *mgr.Mgr, binary string) error {
	if out, err := exec.Command(systemExe("netsh"), "advfirewall", "firewall", "delete", "rule", "name="+FirewallRuleName).CombinedOutput(); err != nil {
		// Nothing to delete is no failure: netsh says so with an error.
		_ = out
	}
	if out, err := exec.Command(systemExe("netsh"), firewallArgs(platform.ServiceName)...).CombinedOutput(); err != nil {
		return fmt.Errorf("block the network for the core: %w: %s", err, strings.TrimSpace(string(out)))
	}
	cfg := mgr.Config{
		DisplayName:      relayDisplayName,
		Description:      relayDescription,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ErrorControl:     mgr.ErrorNormal,
		ServiceStartName: RelayAccount,
		// The relay has nothing to do without its core, and follows it when it is stopped.
		Dependencies: []string{platform.ServiceName},
	}
	service, err := m.OpenService(RelayServiceName)
	if err == nil {
		stopService(service)
		current, err := service.Config()
		if err != nil {
			service.Close()
			return fmt.Errorf("read the relay's configuration: %w", err)
		}
		cfg.BinaryPathName = windows.ComposeCommandLine(append([]string{binary}, relayCommandArgs()...))
		current.BinaryPathName, current.StartType, current.DelayedAutoStart = cfg.BinaryPathName, cfg.StartType, cfg.DelayedAutoStart
		current.DisplayName, current.Description = cfg.DisplayName, cfg.Description
		current.ServiceStartName, current.Dependencies, current.Password = cfg.ServiceStartName, cfg.Dependencies, ""
		if err := service.UpdateConfig(current); err != nil {
			service.Close()
			return fmt.Errorf("update the relay's configuration: %w", err)
		}
	} else {
		service, err = m.CreateService(RelayServiceName, binary, cfg, relayCommandArgs()...)
		if err != nil {
			return fmt.Errorf("create the relay's service: %w", err)
		}
	}
	defer service.Close()
	if err := narrowRelay(service); err != nil {
		return err
	}
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}
	if err := service.SetRecoveryActions(actions, uint32((24 * time.Hour).Seconds())); err != nil {
		return fmt.Errorf("set the relay's recovery actions: %w", err)
	}
	if err := service.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("set the relay's recovery on failure exits: %w", err)
	}
	if err := p.prepareRelayDir(); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(p.stateDir, splitMarker), []byte("1\n"), 0o600); err != nil {
		return fmt.Errorf("write the split marker: %w", err)
	}
	return nil
}

// narrowRelay takes rights from the relay's token: the service's own SID is its only identity (restricted), and the only
// privilege it keeps is the one that lets it walk through folders.
func narrowRelay(service *mgr.Service) error {
	sidInfo := struct{ Type uint32 }{Type: windows.SERVICE_SID_TYPE_RESTRICTED}
	if err := windows.ChangeServiceConfig2(service.Handle, windows.SERVICE_CONFIG_SERVICE_SID_INFO, (*byte)(unsafe.Pointer(&sidInfo))); err != nil {
		return fmt.Errorf("restrict the relay's SID: %w", err)
	}
	privileges := requiredPrivileges()
	info := struct{ Privileges *uint16 }{Privileges: &privileges[0]}
	if err := windows.ChangeServiceConfig2(service.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&info))); err != nil {
		return fmt.Errorf("take the relay's privileges away: %w", err)
	}
	return nil
}

// relaySID is the relay's service SID (which is also the user of its process).
func relaySID() (string, error) {
	sid, _, _, err := windows.LookupSID("", RelayAccount)
	if err != nil {
		return "", fmt.Errorf("find the relay's account: %w", err)
	}
	return sid.String(), nil
}

// prepareRelayDir makes the relay's directory, closed to everybody but the system, the administrators and the relay.
func (p *Platform) prepareRelayDir() error {
	dir := p.relayDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create the relay's directory: %w", err)
	}
	sid, err := relaySID()
	if err != nil {
		return err
	}
	descriptor, err := windows.SecurityDescriptorFromString(relayDirSDDL(sid))
	if err != nil {
		return fmt.Errorf("parse the relay directory's access list: %w", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("read the relay directory's access list: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("close the relay's directory: %w", err)
	}
	return nil
}

// uninstallRelay removes the relay's service, its directory and the core's firewall rule.
func (p *Platform) uninstallRelay(m *mgr.Mgr) error {
	if service, err := m.OpenService(RelayServiceName); err == nil {
		stopService(service)
		if err := service.Delete(); err != nil {
			service.Close()
			return fmt.Errorf("delete the relay's service: %w", err)
		}
		service.Close()
	}
	_ = exec.Command(systemExe("netsh"), "advfirewall", "firewall", "delete", "rule", "name="+FirewallRuleName).Run()
	_ = os.RemoveAll(p.relayDir())
	_ = os.Remove(filepath.Join(p.stateDir, splitMarker))
	return nil
}

// RunRelayAsService runs the relay under the service manager when it was started by it.
func (p *Platform) RunRelayAsService(run func(ctx context.Context, logs io.Writer) error) (bool, error) {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return false, fmt.Errorf("detect the service manager: %w", err)
	}
	if !isService {
		return false, nil
	}
	logFile, err := openLog(filepath.Join(p.relayDir(), logFileName))
	if err != nil {
		return true, fmt.Errorf("open the relay's log: %w", err)
	}
	defer logFile.Close()
	logging.SetOutput(logFile)
	if err := svc.Run(RelayServiceName, &handler{run: run, logs: logFile}); err != nil {
		return true, fmt.Errorf("run as service: %w", err)
	}
	return true, nil
}
