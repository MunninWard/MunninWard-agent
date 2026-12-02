package metrics

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"
)

// PortableCollector measures through gopsutil (pure Go on Windows and macOS, no cgo). Linux has
// its own /proc collector. Values an OS does not offer (load on Windows, temperatures) stay nil.
type PortableCollector struct {
	// SkipFSTypes are file systems not worth watching (virtual, network, read-only images).
	SkipFSTypes map[string]bool

	mu       sync.Mutex
	lastAt   time.Time
	lastDisk *[2]uint64
	lastNet  *[2]uint64
}

func NewPortableCollector() *PortableCollector {
	return &PortableCollector{SkipFSTypes: map[string]bool{
		"devfs": true, "autofs": true, "nullfs": true, "smbfs": true, "nfs": true, "afpfs": true, "webdav": true,
	}}
}

func (c *PortableCollector) Collect(ctx context.Context) (Sample, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	sample := Sample{At: now.UTC(), CPUCount: runtime.NumCPU()}
	if count, err := cpu.CountsWithContext(ctx, true); err == nil && count > 0 {
		sample.CPUCount = count
	}
	// Interval 0: the share since the previous call (the first call has no reference).
	if percents, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(percents) == 1 && !c.lastAt.IsZero() {
		value := clamp(percents[0])
		sample.CPUPercent = &value
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil && vm.Total > 0 {
		sample.Memory = &Memory{TotalBytes: vm.Total, UsedBytes: vm.Used, UsedPercent: clamp(vm.UsedPercent)}
	}
	if partitions, err := disk.PartitionsWithContext(ctx, false); err == nil {
		seen := map[string]bool{}
		for _, partition := range partitions {
			if seen[partition.Mountpoint] || c.SkipFSTypes[strings.ToLower(partition.Fstype)] || isReadOnlyImage(partition) {
				continue
			}
			seen[partition.Mountpoint] = true
			usage, err := disk.UsageWithContext(ctx, partition.Mountpoint)
			if err != nil || usage.Total == 0 {
				continue
			}
			sample.Disks = append(sample.Disks, Disk{
				Mount: partition.Mountpoint, FSType: partition.Fstype,
				TotalBytes: usage.Total, UsedBytes: usage.Used, UsedPercent: clamp(usage.UsedPercent),
			})
		}
	}
	elapsed := now.Sub(c.lastAt).Seconds()
	if counters, err := disk.IOCountersWithContext(ctx); err == nil {
		var total [2]uint64
		for _, counter := range counters {
			total[0] += counter.ReadBytes
			total[1] += counter.WriteBytes
		}
		if c.lastDisk != nil && elapsed > 0 {
			sample.DiskIO = &Rate{ReadBytesPerSec: rate(c.lastDisk[0], total[0], elapsed), WriteBytesPerSec: rate(c.lastDisk[1], total[1], elapsed)}
		}
		c.lastDisk = &total
	}
	if counters, err := net.IOCountersWithContext(ctx, false); err == nil && len(counters) == 1 {
		total := [2]uint64{counters[0].BytesRecv, counters[0].BytesSent}
		if c.lastNet != nil && elapsed > 0 {
			sample.Network = &Network{RxBytesPerSec: rate(c.lastNet[0], total[0], elapsed), TxBytesPerSec: rate(c.lastNet[1], total[1], elapsed)}
		}
		c.lastNet = &total
	}
	if runtime.GOOS != "windows" {
		if avg, err := load.AvgWithContext(ctx); err == nil {
			sample.Load = &Load{Load1: avg.Load1, Load5: avg.Load5, Load15: avg.Load15}
		}
	}
	c.lastAt = now
	return sample, nil
}

// isReadOnlyImage skips mounted disk images and system snapshots (macOS) that are always full.
func isReadOnlyImage(partition disk.PartitionStat) bool {
	for _, option := range partition.Opts {
		if option == "ro" || option == "rdonly" {
			return true
		}
	}
	return false
}

func clamp(value float64) float64 { return max(0, min(100, value)) }

func rate(previous, current uint64, seconds float64) float64 {
	if current < previous {
		return 0
	}
	return float64(current-previous) / seconds
}
