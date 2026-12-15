//go:build windows

package windows

import (
	"context"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/MunninWard/MunninWard-agent/internal/exposure"
	"github.com/MunninWard/MunninWard-agent/platform"
)

var _ platform.ExposureLister = (*Platform)(nil)

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procExtendedTCPTbl  = iphlpapi.NewProc("GetExtendedTcpTable")
	procExtendedUDPTbl  = iphlpapi.NewProc("GetExtendedUdpTable")
	tcpTableOwnerPIDAll = uintptr(5)
	udpTableOwnerPID    = uintptr(1)
)

// Exposure lists the listening ports with the process that owns each, and the installed programs.
func (p *Platform) Exposure(context.Context) (exposure.Snapshot, error) {
	snapshot := exposure.New()
	var sockets []exposure.WinSocket
	for _, v6 := range []bool{false, true} {
		family := uintptr(windows.AF_INET)
		if v6 {
			family = uintptr(windows.AF_INET6)
		}
		if buf, err := extendedTable(procExtendedTCPTbl, family, tcpTableOwnerPIDAll); err == nil {
			sockets = append(sockets, exposure.ParseTCPTable(buf, v6)...)
		} else {
			snapshot.Incomplete("ports_unreadable")
		}
		if buf, err := extendedTable(procExtendedUDPTbl, family, udpTableOwnerPID); err == nil {
			sockets = append(sockets, exposure.ParseUDPTable(buf, v6)...)
		} else {
			snapshot.Incomplete("ports_unreadable")
		}
	}
	for _, entry := range exposure.PortEntries(exposure.WinListeners(sockets, processName)) {
		snapshot.Add(entry)
	}
	exposure.CollectWindowsPackages(liveRegistry{}, &snapshot)
	return snapshot, nil
}

// extendedTable calls GetExtendedTcpTable or GetExtendedUdpTable, which say how large a buffer they
// need when the first one is too small.
func extendedTable(proc *windows.LazyProc, family, class uintptr) ([]byte, error) {
	if err := proc.Find(); err != nil {
		return nil, err
	}
	size := uint32(16 << 10)
	for attempt := 0; attempt < 5; attempt++ {
		buf := make([]byte, size)
		ret, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		switch windows.Errno(ret) {
		case 0:
			return buf[:size], nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 4 << 10
		default:
			return nil, windows.Errno(ret)
		}
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

// processName gives the name and the executable path of a process, or nothing when it cannot be
// opened (a protected process, or one that has ended).
func processName(pid uint32) (program, path string) {
	if pid == 0 {
		return "System Idle", ""
	}
	if pid == 4 {
		return "System", ""
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", ""
	}
	defer windows.CloseHandle(handle)
	buf := make([]uint16, windows.MAX_PATH*2)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
		return "", ""
	}
	path = windows.UTF16ToString(buf[:size])
	return filepath.Base(path), path
}
