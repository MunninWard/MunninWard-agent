//go:build windows

// Package windows runs the agent on Windows: a Windows service (LocalSystem, automatic start,
// restart on failure), state under %ProgramData%\MuninnWard\agent readable only by SYSTEM and
// Administrators, metrics through gopsutil and the Event Log as a log source.
package windows

import (
	"os"
	"path/filepath"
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
	// customStateDir: MUNINNWARD_STATE_DIR was set (development); its ACL is left alone.
	customStateDir bool
	stateDir       string
	// wantSplit: the next installation is the split agent (see relay.go).
	wantSplit bool
}

func New() *Platform {
	p := &Platform{collector: metrics.NewPortableCollector()}
	if dir := os.Getenv("MUNINNWARD_STATE_DIR"); dir != "" {
		p.stateDir, p.customStateDir = dir, true
	} else {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		p.stateDir = filepath.Join(base, "MuninnWard", "agent")
	}
	return p
}

func (p *Platform) OS() string                   { return "windows" }
func (p *Platform) StateDir() string             { return p.stateDir }
func (p *Platform) Collector() metrics.Collector { return p.collector }

func (p *Platform) HostInfo() map[string]any {
	info := map[string]any{"os": "windows", "arch": runtime.GOARCH, "cpus": runtime.NumCPU()}
	if hostname, err := os.Hostname(); err == nil {
		info["hostname"] = hostname
	}
	if details, err := host.Info(); err == nil {
		if details.Platform != "" {
			info["distribution"] = details.Platform
		}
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

// LogSource: Event Log channels (System, Application, Security, ...) and log files.
func (p *Platform) LogSource(spec config.LogSource, minSeverity string, state *logs.StateStore) (logs.Source, error) {
	switch spec.Type {
	case "windows_eventlog":
		channel := spec.Target
		if channel == "" {
			channel = "System"
		}
		return &eventLogSource{channel: channel, minSeverity: minSeverity, state: state}, nil
	case "file":
		if spec.Target == "" {
			return nil, platform.ErrNotSupported
		}
		return &logs.FileSource{Pattern: spec.Target, Origin: "file:" + spec.Target, State: state}, nil
	default:
		return nil, platform.ErrNotSupported
	}
}
