//go:build darwin

// Package mac runs the agent on macOS: a launchd daemon (root, starts at boot, restarted when it
// exits), state under /Library/Application Support/MuninnWard/agent, metrics through gopsutil
// and unified logging as a log source.
package mac

import (
	"os"
	"runtime"

	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"

	"github.com/MunninWard/MunninWard-agent/internal/config"
	"github.com/MunninWard/MunninWard-agent/internal/logs"
	"github.com/MunninWard/MunninWard-agent/internal/metrics"
	"github.com/MunninWard/MunninWard-agent/platform"
)

type Platform struct {
	collector *metrics.PortableCollector
	stateDir  string
	// wantSplit: the next installation is the split agent (see relay.go).
	wantSplit bool
}

func New() *Platform {
	stateDir := os.Getenv("MUNINNWARD_STATE_DIR")
	if stateDir == "" {
		stateDir = DefaultStateDir
	}
	return &Platform{collector: metrics.NewPortableCollector(), stateDir: stateDir}
}

func (p *Platform) OS() string                   { return "macos" }
func (p *Platform) StateDir() string             { return p.stateDir }
func (p *Platform) Collector() metrics.Collector { return p.collector }

func (p *Platform) HostInfo() map[string]any {
	info := map[string]any{"os": "macos", "arch": runtime.GOARCH, "cpus": runtime.NumCPU(), "distribution": "macOS"}
	if hostname, err := os.Hostname(); err == nil {
		info["hostname"] = hostname
	}
	if details, err := host.Info(); err == nil {
		if details.PlatformVersion != "" {
			info["osVersion"] = details.PlatformVersion
		}
		if details.KernelVersion != "" {
			info["kernel"] = details.KernelVersion
		}
	}
	if vm, err := mem.VirtualMemory(); err == nil {
		info["memoryBytes"] = vm.Total
	}
	return info
}

// LogSource: unified logging (target = an optional predicate, e.g. subsystem == "com.apple.sshd")
// and log files.
func (p *Platform) LogSource(spec config.LogSource, minSeverity string, state *logs.StateStore) (logs.Source, error) {
	switch spec.Type {
	case "macos_unified":
		return &unifiedSource{predicate: spec.Target, minSeverity: minSeverity, state: state, viaHelper: p.Split()}, nil
	case "file":
		if spec.Target == "" {
			return nil, platform.ErrNotSupported
		}
		return &logs.FileSource{Pattern: spec.Target, Origin: "file:" + spec.Target, State: state}, nil
	default:
		return nil, platform.ErrNotSupported
	}
}
