//go:build windows

package windows

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/platform"
)

const (
	displayName = "MuninnWard monitoring agent"
	description = "Reports system logs and threshold events of this machine to MuninnWard."
	// stateDirSDDL: full control for SYSTEM and Administrators only, not inherited from ProgramData.
	stateDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	logFileName  = "agent.log"
	maxLogBytes  = 10 << 20
)

// SecureStateDir creates the state directory with an ACL that keeps the key from other users.
func (p *Platform) SecureStateDir() error {
	if err := os.MkdirAll(p.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if p.customStateDir {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString(stateDirSDDL)
	if err != nil {
		return fmt.Errorf("parse state directory ACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read state directory ACL: %w", err)
	}
	err = windows.SetNamedSecurityInfo(p.stateDir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return fmt.Errorf("restrict %s (run as Administrator): %w", p.stateDir, err)
	}
	return nil
}

// InstallService registers (or updates) the service, sets restart-on-failure and starts it.
func (p *Platform) InstallService(binary string) error {
	// A service that is locked cannot be opened for changes: the lock is lifted for the installation.
	if err := p.Unlock(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	split := p.Split()
	coreArgs := []string{"run"}
	if split {
		coreArgs = coreCommandArgs()
		// The relay depends on the core: it is stopped and removed first.
		if relay, err := m.OpenService(RelayServiceName); err == nil {
			stopService(relay)
			relay.Close()
		}
	}
	service, err := m.OpenService(platform.ServiceName)
	if err == nil {
		stopService(service)
		cfg, err := service.Config()
		if err != nil {
			service.Close()
			return fmt.Errorf("read the service configuration: %w", err)
		}
		cfg.BinaryPathName = windows.ComposeCommandLine(append([]string{binary}, coreArgs...))
		cfg.StartType, cfg.DelayedAutoStart = mgr.StartAutomatic, true
		cfg.DisplayName, cfg.Description = displayName, description
		if err := service.UpdateConfig(cfg); err != nil {
			service.Close()
			return fmt.Errorf("update the service configuration: %w", err)
		}
	} else {
		service, err = m.CreateService(platform.ServiceName, binary, mgr.Config{
			DisplayName:      displayName,
			Description:      description,
			StartType:        mgr.StartAutomatic,
			DelayedAutoStart: true,
			ErrorControl:     mgr.ErrorNormal,
		}, coreArgs...)
		if err != nil {
			return fmt.Errorf("create the service: %w", err)
		}
	}
	defer service.Close()

	// Restart after a crash or a failure exit (also how an installed update starts).
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}
	if err := service.SetRecoveryActions(actions, uint32((24 * time.Hour).Seconds())); err != nil {
		return fmt.Errorf("set service recovery actions: %w", err)
	}
	if err := service.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("set service recovery on failure exits: %w", err)
	}
	if split {
		// The relay's service and the core's firewall rule exist before the core starts: it needs them to work.
		if err := p.installRelay(m, binary); err != nil {
			return fmt.Errorf("install the relay: %w", err)
		}
	}
	if err := service.Start(); err != nil {
		return fmt.Errorf("start the service: %w", err)
	}
	if split {
		// Started with the core (it depends on it), and started here in case the service manager waits for its delayed start.
		if err := (keeper{p: p}).startService(RelayServiceName); err != nil {
			return fmt.Errorf("start the relay: %w", err)
		}
	}
	// The guard starts the agent again if somebody stops it; without it the agent would be easy to switch off.
	if err := (keeper{p: p}).InstallGuard(binary); err != nil {
		return fmt.Errorf("install the guard: %w", err)
	}
	if err := p.Lock(); err != nil {
		logging.LogError(fmt.Errorf("the service could not be locked: %w", err))
	}
	return nil
}

func stopService(service *mgr.Service) {
	status, err := service.Control(svc.Stop)
	if err != nil {
		return
	}
	deadline := time.Now().Add(30 * time.Second)
	for status.State != svc.Stopped && time.Now().Before(deadline) {
		time.Sleep(300 * time.Millisecond)
		if status, err = service.Query(); err != nil {
			return
		}
	}
}

// UninstallService stops and removes the service (state is kept unless removed separately).
func (p *Platform) UninstallService() error {
	if err := p.Unlock(); err != nil {
		return err
	}
	// The guard goes first, or it would start the agent again.
	if err := (keeper{p: p}).RemoveGuard(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	service, err := m.OpenService(platform.ServiceName)
	if err != nil {
		return nil // not installed
	}
	defer service.Close()
	// The relay first: it depends on the core.
	if err := p.uninstallRelay(m); err != nil {
		return err
	}
	stopService(service)
	if err := service.Delete(); err != nil {
		return fmt.Errorf("delete the service: %w", err)
	}
	return nil
}

// RunAsService runs the agent under the service control manager when started by it.
func (p *Platform) RunAsService(run func(ctx context.Context, logs io.Writer) error) (bool, error) {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return false, fmt.Errorf("detect the service manager: %w", err)
	}
	if !isService {
		return false, nil
	}
	logFile, err := openLog(filepath.Join(p.stateDir, logFileName))
	if err != nil {
		return true, fmt.Errorf("open the service log: %w", err)
	}
	defer logFile.Close()
	// From here on the central logger writes to the service log (stderr goes nowhere).
	logging.SetOutput(logFile)
	if err := svc.Run(platform.ServiceName, &handler{run: run, logs: logFile}); err != nil {
		return true, fmt.Errorf("run as service: %w", err)
	}
	return true, nil
}

// openLog appends to the service log and starts it over when it grows too large.
func openLog(path string) (*os.File, error) {
	if info, err := os.Stat(path); err == nil && info.Size() > maxLogBytes {
		// The old log may stay if this fails (it is then appended to); that is no reason to stop.
		if err := os.Rename(path, path+".1"); err != nil {
			logging.LogError(fmt.Errorf("rotate the service log: %w", err))
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

type handler struct {
	run  func(ctx context.Context, logs io.Writer) error
	logs io.Writer
}

// Execute reports a failure exit when the agent stops on its own with an error, so the service's
// recovery actions restart it.
func (h *handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	// The cause tells the agent whether the machine is shutting down or only the service stops.
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	done := make(chan error, 1)
	go func() {
		defer logging.Recover("service")
		// A panic in the agent becomes an error, so the service reports a failure and restarts.
		done <- logging.Catch("agent", func() error { return h.run(ctx, h.logs) })
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				if request.Cmd == svc.Shutdown {
					cancel(platform.ErrSystemShutdown)
				} else {
					cancel(nil)
				}
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		case err := <-done:
			if err != nil && !errors.Is(err, context.Canceled) {
				logging.LogError(fmt.Errorf("agent stopped: %w", err))
				return true, 1
			}
			return false, 0
		}
	}
}
