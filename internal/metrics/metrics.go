// Package metrics defines what an agent measures. Each operating system provides a Collector
// (see the linux, windows and mac packages); values a platform cannot measure stay nil.
package metrics

import (
	"context"
	"time"
)

type Memory struct {
	TotalBytes  uint64  `json:"totalBytes"`
	UsedBytes   uint64  `json:"usedBytes"`
	UsedPercent float64 `json:"usedPercent"`
}

type Disk struct {
	Mount       string  `json:"mount"`
	FSType      string  `json:"fsType"`
	TotalBytes  uint64  `json:"totalBytes"`
	UsedBytes   uint64  `json:"usedBytes"`
	UsedPercent float64 `json:"usedPercent"`
}

// Rate is a per-second rate over the interval since the previous sample.
type Rate struct {
	ReadBytesPerSec  float64 `json:"readBytesPerSec"`
	WriteBytesPerSec float64 `json:"writeBytesPerSec"`
}

type Network struct {
	RxBytesPerSec float64 `json:"rxBytesPerSec"`
	TxBytesPerSec float64 `json:"txBytesPerSec"`
}

type Load struct {
	Load1  float64 `json:"load1"`
	Load5  float64 `json:"load5"`
	Load15 float64 `json:"load15"`
}

// Sample is one measurement of the machine.
type Sample struct {
	At           time.Time `json:"at"`
	CPUCount     int       `json:"cpuCount"`
	CPUPercent   *float64  `json:"cpuPercent"`
	Memory       *Memory   `json:"memory"`
	Disks        []Disk    `json:"disks"`
	DiskIO       *Rate     `json:"diskIo"`
	Network      *Network  `json:"network"`
	Load         *Load     `json:"load"`
	TemperatureC *float64  `json:"temperatureC"`
}

// Mounts lists the mount points of a sample (for disk rules).
func (s Sample) Mounts() []string {
	mounts := make([]string, 0, len(s.Disks))
	for _, disk := range s.Disks {
		mounts = append(mounts, disk.Mount)
	}
	return mounts
}

// Collector measures the machine. Rates (CPU, disk I/O, network) compare with the previous
// call, so the first sample may leave them nil.
type Collector interface {
	Collect(ctx context.Context) (Sample, error)
}
