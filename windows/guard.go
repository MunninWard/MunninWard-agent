//go:build windows

package windows

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// Keeper is the guard's view of this machine.
func (p *Platform) Keeper() guard.Keeper { return keeper{p: p} }

type keeper struct{ p *Platform }

func (k keeper) State() (guard.ServiceState, error) { return k.stateOf(platform.ServiceName) }

// RelayState and StartRelay make the keeper a guard.RelayKeeper: the guard keeps the relay of a split agent running too.
func (k keeper) RelayState() (guard.ServiceState, error) { return k.p.RelayState() }
func (k keeper) StartRelay() error                       { return k.p.StartRelay() }

// stateOf reads the state of one of the agent's services (the core, or the relay of a split agent).
func (k keeper) stateOf(name string) (guard.ServiceState, error) {
	m, err := mgr.Connect()
	if err != nil {
		return guard.ServiceState{}, fmt.Errorf("open the service manager: %w", err)
	}
	defer m.Disconnect()
	service, err := m.OpenService(name)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return guard.ServiceState{}, nil
		}
		return guard.ServiceState{}, fmt.Errorf("open the service: %w", err)
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return guard.ServiceState{}, fmt.Errorf("query the service: %w", err)
	}
	cfg, err := service.Config()
	if err != nil {
		return guard.ServiceState{}, fmt.Errorf("read the service configuration: %w", err)
	}
	running := status.State == svc.Running || status.State == svc.StartPending || status.State == svc.ContinuePending
	return guard.ServiceState{Present: true, Running: running, Enabled: cfg.StartType != mgr.StartDisabled}, nil
}

func (k keeper) Start() error { return k.startService(platform.ServiceName) }

// startService enables and starts one of the agent's services.
func (k keeper) startService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open the service manager: %w", err)
	}
	defer m.Disconnect()
	service, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("open the service: %w", err)
	}
	defer service.Close()
	cfg, err := service.Config()
	if err != nil {
		return fmt.Errorf("read the service configuration: %w", err)
	}
	if cfg.StartType == mgr.StartDisabled {
		cfg.StartType, cfg.DelayedAutoStart = mgr.StartAutomatic, true
		if err := service.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("enable the service: %w", err)
		}
	}
	if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start the service: %w", err)
	}
	return nil
}

func (k keeper) Repair(binary string) error { return k.p.InstallService(binary) }

func (k keeper) GuardState() (guard.JobState, error) {
	out, err := exec.Command(systemExe("schtasks"), "/Query", "/TN", GuardTaskName, "/XML").Output()
	if err != nil {
		// A task that is not there answers with an error: that is the state, not a failure.
		return guard.JobState{}, nil
	}
	return guard.JobState{Installed: true, Active: taskEnabled(out)}, nil
}

func (k keeper) InstallGuard(binary string) error {
	if err := os.MkdirAll(k.p.stateDir, 0o700); err != nil {
		return fmt.Errorf("create the state directory: %w", err)
	}
	file := filepath.Join(k.p.stateDir, "guard-task.xml")
	if err := os.WriteFile(file, GuardTaskXML(binary), 0o600); err != nil {
		return fmt.Errorf("write the guard task: %w", err)
	}
	defer os.Remove(file)
	if out, err := exec.Command(systemExe("schtasks"), "/Create", "/TN", GuardTaskName, "/XML", file, "/F").CombinedOutput(); err != nil {
		return fmt.Errorf("create the guard task: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (k keeper) RemoveGuard() error {
	state, err := k.GuardState()
	if err != nil || !state.Installed {
		return err
	}
	if out, err := exec.Command(systemExe("schtasks"), "/Delete", "/TN", GuardTaskName, "/F").CombinedOutput(); err != nil {
		return fmt.Errorf("delete the guard task: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
