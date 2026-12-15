package inventory

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// The login records of Unix machines (utmp on Linux, utmpx on macOS) are read here, not with who(1):
// no program is run, and what is read is only the user, terminal, host and time of a login.
//
// Both layouts are little endian on every machine the agent runs on (amd64 and arm64).

const userProcess = 7

const (
	// struct utmp of glibc and musl, 64-bit time fields compatible with 32-bit ones.
	utmpSize     = 384
	utmpType     = 0
	utmpPID      = 4
	utmpLine     = 8
	utmpLineLen  = 32
	utmpUser     = 44
	utmpUserLen  = 32
	utmpHost     = 76
	utmpHostLen  = 256
	utmpTimeSecs = 340
)

const (
	// struct utmpx as macOS writes it to /var/run/utmpx: user, id, line, pid, type, a 32-bit time (also on
	// 64-bit machines), host and padding.
	utmpxSize     = 628
	utmpxUser     = 0
	utmpxUserLen  = 256
	utmpxLine     = 260
	utmpxLineLen  = 32
	utmpxPID      = 292
	utmpxType     = 296
	utmpxTimeSecs = 300
	utmpxHost     = 308
	utmpxHostLen  = 256
)

// ErrUtmpLayout is returned for a file that is not a whole number of records.
var ErrUtmpLayout = errors.New("the login records have an unexpected size")

func cString(data []byte) string {
	if end := strings.IndexByte(string(data), 0); end >= 0 {
		data = data[:end]
	}
	return string(data)
}

// kindOf says what kind of session a terminal and the host written for it describe.
func kindOf(line, host string) string {
	// ":0" is an X display; "::1" and "::ffff:1.2.3.4" are IPv6 addresses.
	display := strings.HasPrefix(host, ":") && !strings.HasPrefix(host, "::")
	remote := host != "" && !display
	switch {
	case line == "console" || strings.HasPrefix(line, "tty") && !strings.HasPrefix(line, "ttys") && !remote:
		return SessionConsole
	case remote && (strings.HasPrefix(line, "pts/") || strings.HasPrefix(line, "ttys")):
		return SessionSSH
	case remote:
		return SessionRemote
	default:
		return SessionLocal
	}
}

// UnixSession describes a login on a terminal that was read from somewhere other than utmp.
func UnixSession(user, line, host string, seconds int64) Session {
	return unixSession(user, line, host, seconds)
}

func unixSession(user, line, host string, seconds int64) Session {
	return Session{
		User:  user,
		ID:    cleanText(line, 64),
		Kind:  kindOf(line, host),
		From:  CleanAddress(host),
		Since: seconds * 1000,
		State: SessionActive,
	}
}

// ParseUtmp reads a Linux utmp file. alive, when given, tells whether a process still exists: a
// record whose process is gone is a session that ended without being written down.
func ParseUtmp(data []byte, alive func(pid int) bool) ([]Session, error) {
	if len(data)%utmpSize != 0 {
		return nil, fmt.Errorf("%w: %d bytes", ErrUtmpLayout, len(data))
	}
	sessions := []Session{}
	for offset := 0; offset+utmpSize <= len(data); offset += utmpSize {
		record := data[offset : offset+utmpSize]
		if int16(binary.LittleEndian.Uint16(record[utmpType:])) != userProcess {
			continue
		}
		if pid := int(int32(binary.LittleEndian.Uint32(record[utmpPID:]))); alive != nil && !alive(pid) {
			continue
		}
		user := cString(record[utmpUser : utmpUser+utmpUserLen])
		line := cString(record[utmpLine : utmpLine+utmpLineLen])
		host := cString(record[utmpHost : utmpHost+utmpHostLen])
		seconds := int64(int32(binary.LittleEndian.Uint32(record[utmpTimeSecs:])))
		sessions = append(sessions, unixSession(user, line, host, seconds))
	}
	return sessions, nil
}

// ParseUtmpx reads a macOS utmpx file (/var/run/utmpx).
func ParseUtmpx(data []byte) ([]Session, error) {
	if len(data)%utmpxSize != 0 {
		return nil, fmt.Errorf("%w: %d bytes", ErrUtmpLayout, len(data))
	}
	sessions := []Session{}
	for offset := 0; offset+utmpxSize <= len(data); offset += utmpxSize {
		record := data[offset : offset+utmpxSize]
		if int16(binary.LittleEndian.Uint16(record[utmpxType:])) != userProcess {
			continue
		}
		user := cString(record[utmpxUser : utmpxUser+utmpxUserLen])
		line := cString(record[utmpxLine : utmpxLine+utmpxLineLen])
		host := cString(record[utmpxHost : utmpxHost+utmpxHostLen])
		seconds := int64(binary.LittleEndian.Uint32(record[utmpxTimeSecs:]))
		sessions = append(sessions, unixSession(user, line, host, seconds))
	}
	return sessions, nil
}
