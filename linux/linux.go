//go:build linux

// Package linux runs the agent on Linux: metrics from /proc and /sys, a systemd service and
// state under /var/lib/muninnward-agent.
//
// MUNINNWARD_HOST_ROOT (e.g. /host) reads the host's /proc, /sys and /etc when the agent runs
// in a container with the host file system mounted.
package linux

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/metrics"
)

// DefaultStateDir is where the service keeps its key, identity, configuration and buffer.
const DefaultStateDir = "/var/lib/muninnward-agent"

// Platform is the Linux implementation of platform.Platform.
type Platform struct {
	root      string
	stateDir  string
	collector *collector
	// wantSplit: the next installation is the split agent (see relay.go).
	wantSplit bool
}

func New() *Platform {
	root := strings.TrimRight(os.Getenv("MUNINNWARD_HOST_ROOT"), "/")
	stateDir := os.Getenv("MUNINNWARD_STATE_DIR")
	if stateDir == "" {
		stateDir = DefaultStateDir
	}
	return &Platform{root: root, stateDir: stateDir, collector: &collector{root: root}}
}

func (p *Platform) OS() string                   { return "linux" }
func (p *Platform) StateDir() string             { return p.stateDir }
func (p *Platform) Collector() metrics.Collector { return p.collector }

func (p *Platform) read(path string) string {
	data, err := os.ReadFile(p.root + path)
	if err != nil {
		return ""
	}
	return string(data)
}

func (p *Platform) HostInfo() map[string]any {
	info := map[string]any{
		"os":   "linux",
		"arch": runtime.GOARCH,
		"cpus": runtime.NumCPU(),
	}
	if hostname := strings.TrimSpace(p.read("/proc/sys/kernel/hostname")); hostname != "" {
		info["hostname"] = hostname
	} else if hostname, err := os.Hostname(); err == nil {
		info["hostname"] = hostname
	}
	if kernel := strings.TrimSpace(p.read("/proc/sys/kernel/osrelease")); kernel != "" {
		info["kernel"] = kernel
	}
	if distro := parseOSRelease(p.read("/etc/os-release")); distro != "" {
		info["distribution"] = distro
	}
	if total, _, ok := parseMeminfo(p.read("/proc/meminfo")); ok {
		info["memoryBytes"] = total
	}
	return info
}

// collector keeps the previous cumulative counters to turn them into rates.
type collector struct {
	root string

	mu       sync.Mutex
	lastAt   time.Time
	lastCPU  *cpuTimes
	lastDisk *ioCounters
	lastNet  *ioCounters
}

func (c *collector) read(path string) string {
	data, err := os.ReadFile(c.root + path)
	if err != nil {
		return ""
	}
	return string(data)
}

func (c *collector) Collect(_ context.Context) (metrics.Sample, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	sample := metrics.Sample{At: now.UTC()}
	elapsed := now.Sub(c.lastAt).Seconds()

	if times, cpus, ok := parseProcStat(c.read("/proc/stat")); ok {
		sample.CPUCount = cpus
		if c.lastCPU != nil {
			if percent, ok := cpuPercent(*c.lastCPU, times); ok {
				sample.CPUPercent = &percent
			}
		}
		c.lastCPU = &times
	}
	if sample.CPUCount == 0 {
		sample.CPUCount = runtime.NumCPU()
	}

	if total, available, ok := parseMeminfo(c.read("/proc/meminfo")); ok {
		used := total - available
		sample.Memory = &metrics.Memory{TotalBytes: total, UsedBytes: used, UsedPercent: clampPercent(float64(used) / float64(total) * 100)}
	}

	for _, m := range parseMounts(c.read("/proc/mounts")) {
		var stat syscall.Statfs_t
		if err := syscall.Statfs(c.root+m.path, &stat); err != nil || stat.Blocks == 0 {
			continue
		}
		size := uint64(stat.Bsize)
		total := stat.Blocks * size
		free := stat.Bfree * size
		avail := stat.Bavail * size
		used := total - free
		// Like df: used / (used + available to unprivileged users).
		percent := 0.0
		if used+avail > 0 {
			percent = clampPercent(float64(used) / float64(used+avail) * 100)
		}
		sample.Disks = append(sample.Disks, metrics.Disk{Mount: m.path, FSType: m.fsType, TotalBytes: total, UsedBytes: used, UsedPercent: percent})
	}

	disk := parseDiskstats(c.read("/proc/diskstats"), c.wholeDisks())
	network := parseNetDev(c.read("/proc/net/dev"))
	if c.lastDisk != nil && elapsed > 0 {
		sample.DiskIO = &metrics.Rate{ReadBytesPerSec: rate(c.lastDisk.a, disk.a, elapsed), WriteBytesPerSec: rate(c.lastDisk.b, disk.b, elapsed)}
	}
	if c.lastNet != nil && elapsed > 0 {
		sample.Network = &metrics.Network{RxBytesPerSec: rate(c.lastNet.a, network.a, elapsed), TxBytesPerSec: rate(c.lastNet.b, network.b, elapsed)}
	}
	c.lastDisk, c.lastNet = &disk, &network

	if l1, l5, l15, ok := parseLoadavg(c.read("/proc/loadavg")); ok {
		sample.Load = &metrics.Load{Load1: l1, Load5: l5, Load15: l15}
	}
	sample.TemperatureC = c.temperature()
	c.lastAt = now
	return sample, nil
}

// wholeDisks lists block devices that are disks, not partitions or loop/ram devices.
func (c *collector) wholeDisks() map[string]bool {
	disks := map[string]bool{}
	entries, err := os.ReadDir(c.root + "/sys/block")
	if err != nil {
		return disks
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") {
			continue
		}
		disks[name] = true
	}
	return disks
}

// temperature is the hottest thermal zone, when the hardware exposes any.
func (c *collector) temperature() *float64 {
	zones, _ := filepath.Glob(c.root + "/sys/class/thermal/thermal_zone*/temp")
	var hottest *float64
	for _, zone := range zones {
		raw, err := os.ReadFile(zone)
		if err != nil {
			continue
		}
		milli, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
		if err != nil || milli <= 0 {
			continue
		}
		value := milli / 1000
		if hottest == nil || value > *hottest {
			hottest = &value
		}
	}
	return hottest
}

func rate(previous, current uint64, seconds float64) float64 {
	if current < previous { // counter reset (device removed, reboot of a VM snapshot)
		return 0
	}
	return float64(current-previous) / seconds
}
