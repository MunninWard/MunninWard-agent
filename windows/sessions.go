//go:build windows

package windows

import (
	"fmt"
	"strings"
	"unsafe"

	syswindows "golang.org/x/sys/windows"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

var (
	wtsapi32                      = syswindows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformaton = wtsapi32.NewProc("WTSQuerySessionInformationW")
)

// WTS_INFO_CLASS values read here.
const (
	wtsClientAddress      = 14
	wtsClientProtocolType = 16
	wtsSessionInfo        = 24

	wtsActive       = 0
	wtsDisconnected = 4

	addressFamilyIPv4 = 2
	protocolRDP       = 2
	protocolICA       = 1
)

// wtsInfo is WTSINFOW: the state, the names and the times of one session.
type wtsInfo struct {
	State                   int32
	SessionID               uint32
	IncomingBytes           uint32
	OutgoingBytes           uint32
	IncomingFrames          uint32
	OutgoingFrames          uint32
	IncomingCompressedBytes uint32
	OutgoingCompressedBytes uint32
	WinStationName          [32]uint16
	Domain                  [17]uint16
	UserName                [21]uint16
	ConnectTime             int64
	DisconnectTime          int64
	LastInputTime           int64
	LogonTime               int64
	CurrentTime             int64
}

// The size is the one the API documents; a different one would read other memory.
var (
	_ [216 - unsafe.Sizeof(wtsInfo{})]byte
	_ [unsafe.Sizeof(wtsInfo{}) - 216]byte
)

// wtsClientAddr is WTS_CLIENT_ADDRESS.
type wtsClientAddr struct {
	AddressFamily uint32
	Address       [20]byte
}

// queryInfo returns the buffer WTSQuerySessionInformation fills for one class, and frees it with free.
func queryInfo(session, class uint32) (buffer unsafe.Pointer, free func(), err error) {
	var size uint32
	result, _, callErr := procWTSQuerySessionInformaton.Call(0, uintptr(session), uintptr(class),
		uintptr(unsafe.Pointer(&buffer)), uintptr(unsafe.Pointer(&size)))
	if result == 0 {
		return nil, nil, fmt.Errorf("WTSQuerySessionInformation: %w", callErr)
	}
	held := buffer
	return buffer, func() { syswindows.WTSFreeMemory(uintptr(held)) }, nil
}

func utf16Text(value []uint16) string {
	return syswindows.UTF16ToString(value)
}

// fileTimeMillis converts a FILETIME (100 ns since 1601) to milliseconds since the Unix epoch.
func fileTimeMillis(filetime int64) int64 {
	const epochDifference = 116444736000000000
	if filetime <= epochDifference {
		return 0
	}
	return (filetime - epochDifference) / 10000
}

// loggedOnSessions lists the sessions that have a user, from the terminal services API.
func loggedOnSessions() (sessions []inventory.Session, err error) {
	var list *syswindows.WTS_SESSION_INFO
	var count uint32
	if err := syswindows.WTSEnumerateSessions(0, 0, 1, &list, &count); err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer syswindows.WTSFreeMemory(uintptr(unsafe.Pointer(list)))
	sessions = []inventory.Session{}
	for _, entry := range unsafe.Slice(list, count) {
		// Session 0 holds the services; the listener sessions have no user.
		if entry.SessionID == 0 {
			continue
		}
		session, ok := sessionOf(entry.SessionID)
		if ok {
			sessions = append(sessions, session)
		}
	}
	return sessions, nil
}

func sessionOf(id uint32) (inventory.Session, bool) {
	buffer, free, err := queryInfo(id, wtsSessionInfo)
	if err != nil {
		return inventory.Session{}, false
	}
	defer free()
	info := *(*wtsInfo)(buffer)
	user := utf16Text(info.UserName[:])
	if user == "" {
		return inventory.Session{}, false
	}
	session := inventory.Session{
		User:  user,
		ID:    fmt.Sprint(id),
		Kind:  inventory.SessionLocal,
		Since: fileTimeMillis(info.LogonTime),
		State: inventory.SessionActive,
	}
	if info.State == wtsDisconnected {
		session.State = inventory.SessionDisconnected
	}
	station := strings.ToLower(utf16Text(info.WinStationName[:]))
	switch {
	case strings.HasPrefix(station, "console"):
		session.Kind = inventory.SessionConsole
	case strings.HasPrefix(station, "rdp"), strings.HasPrefix(station, "ica"):
		session.Kind = inventory.SessionRemote
	default:
		// A disconnected session has no window station name: its protocol says how it came in.
		if protocol, ok := clientProtocol(id); ok && (protocol == protocolRDP || protocol == protocolICA) {
			session.Kind = inventory.SessionRemote
		}
	}
	if session.Kind == inventory.SessionRemote {
		session.From = clientAddress(id)
	}
	return session, true
}

func clientProtocol(id uint32) (uint16, bool) {
	buffer, free, err := queryInfo(id, wtsClientProtocolType)
	if err != nil {
		return 0, false
	}
	defer free()
	return *(*uint16)(buffer), true
}

// clientAddress is the IPv4 address of the remote desktop client; other families are not read.
func clientAddress(id uint32) string {
	buffer, free, err := queryInfo(id, wtsClientAddress)
	if err != nil {
		return ""
	}
	defer free()
	address := *(*wtsClientAddr)(buffer)
	if address.AddressFamily != addressFamilyIPv4 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", address.Address[2], address.Address[3], address.Address[4], address.Address[5])
}
