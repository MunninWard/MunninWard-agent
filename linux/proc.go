package linux

import (
	"bufio"
	"strconv"
	"strings"
)

// Parsers for /proc files. They are pure functions over the file contents so they can be
// tested on any OS.

// cpuTimes is the first "cpu" line of /proc/stat: total and idle jiffies.
type cpuTimes struct {
	total uint64
	idle  uint64
}

func parseProcStat(content string) (cpuTimes, int, bool) {
	var times cpuTimes
	found := false
	cpus := 0
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		switch {
		case fields[0] == "cpu":
			// user nice system idle iowait irq softirq steal (guest values are included in user)
			for i, field := range fields[1:] {
				if i >= 8 {
					break
				}
				value, err := strconv.ParseUint(field, 10, 64)
				if err != nil {
					return cpuTimes{}, 0, false
				}
				times.total += value
				if i == 3 || i == 4 { // idle + iowait
					times.idle += value
				}
			}
			found = true
		case strings.HasPrefix(fields[0], "cpu"):
			cpus++
		}
	}
	return times, cpus, found
}

// cpuPercent is the busy share between two readings.
func cpuPercent(previous, current cpuTimes) (float64, bool) {
	if current.total <= previous.total {
		return 0, false
	}
	total := float64(current.total - previous.total)
	idle := float64(current.idle - previous.idle)
	return clampPercent((total - idle) / total * 100), true
}

// parseMeminfo returns total and available bytes (MemAvailable, else free+buffers+cached).
func parseMeminfo(content string) (total, available uint64, ok bool) {
	values := map[string]uint64{}
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		name, rest, found := strings.Cut(scanner.Text(), ":")
		if !found {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		value, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		values[name] = value * 1024 // kB
	}
	total, ok = values["MemTotal"]
	if !ok || total == 0 {
		return 0, 0, false
	}
	available, found := values["MemAvailable"]
	if !found {
		available = values["MemFree"] + values["Buffers"] + values["Cached"]
	}
	return total, min(available, total), true
}

type mount struct {
	device string
	path   string
	fsType string
}

// Real, local file systems worth watching (pseudo and network file systems are skipped).
var diskFSTypes = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"f2fs": true, "jfs": true, "reiserfs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true,
}

func parseMounts(content string) []mount {
	var out []mount
	seen := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 || !diskFSTypes[fields[2]] {
			continue
		}
		path := unescapeMount(fields[1])
		if seen[path] {
			continue
		}
		seen[path] = true
		out = append(out, mount{device: fields[0], path: path, fsType: fields[2]})
	}
	return out
}

// unescapeMount decodes the octal escapes /proc/mounts uses for spaces etc.
func unescapeMount(path string) string {
	if !strings.Contains(path, `\`) {
		return path
	}
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		if path[i] == '\\' && i+4 <= len(path) {
			if value, err := strconv.ParseUint(path[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(value))
				i += 3
				continue
			}
		}
		b.WriteByte(path[i])
	}
	return b.String()
}

// ioCounters are cumulative bytes (disk read/write or network rx/tx).
type ioCounters struct {
	a uint64
	b uint64
}

// parseDiskstats sums sectors read/written of whole disks (512-byte sectors).
func parseDiskstats(content string, wholeDisks map[string]bool) ioCounters {
	var c ioCounters
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 || !wholeDisks[fields[2]] {
			continue
		}
		read, err1 := strconv.ParseUint(fields[5], 10, 64)
		written, err2 := strconv.ParseUint(fields[9], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		c.a += read * 512
		c.b += written * 512
	}
	return c
}

// parseNetDev sums received/transmitted bytes of every interface but loopback.
func parseNetDev(content string) ioCounters {
	var c ioCounters
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		name, rest, found := strings.Cut(scanner.Text(), ":")
		if !found {
			continue
		}
		name = strings.TrimSpace(name)
		fields := strings.Fields(rest)
		if name == "lo" || len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		c.a += rx
		c.b += tx
	}
	return c
}

func parseLoadavg(content string) (l1, l5, l15 float64, ok bool) {
	fields := strings.Fields(content)
	if len(fields) < 3 {
		return 0, 0, 0, false
	}
	var err1, err2, err3 error
	l1, err1 = strconv.ParseFloat(fields[0], 64)
	l5, err2 = strconv.ParseFloat(fields[1], 64)
	l15, err3 = strconv.ParseFloat(fields[2], 64)
	return l1, l5, l15, err1 == nil && err2 == nil && err3 == nil
}

// parseOSRelease returns PRETTY_NAME from /etc/os-release.
func parseOSRelease(content string) string {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		if value, found := strings.CutPrefix(scanner.Text(), "PRETTY_NAME="); found {
			return strings.Trim(value, `"'`)
		}
	}
	return ""
}

func clampPercent(value float64) float64 {
	return max(0, min(100, value))
}
