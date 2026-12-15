package exposure

import (
	"encoding/binary"
	"net/netip"
)

// WinSocket is one row of the Windows connection tables: a local address and port, the state (TCP)
// and the process that owns it.
type WinSocket struct {
	Proto string
	Addr  netip.Addr
	Port  int
	PID   uint32
	State uint32
}

// tcpListen is MIB_TCP_STATE_LISTEN.
const tcpListen = 2

// ParseTCPTable reads a MIB_TCPTABLE_OWNER_PID (v4) or MIB_TCP6TABLE_OWNER_PID (v6) buffer from
// GetExtendedTcpTable and keeps the listening sockets. A buffer that is cut short ends the list.
func ParseTCPTable(buf []byte, v6 bool) []WinSocket {
	rowSize := 24
	if v6 {
		rowSize = 56
	}
	var out []WinSocket
	for _, row := range tableRows(buf, rowSize) {
		var s WinSocket
		s.Proto = "tcp"
		if v6 {
			s.Addr = addr16(row[0:16])
			s.Port = port(row[20:24])
			s.State = binary.LittleEndian.Uint32(row[48:52])
			s.PID = binary.LittleEndian.Uint32(row[52:56])
		} else {
			s.State = binary.LittleEndian.Uint32(row[0:4])
			s.Addr = addr4(row[4:8])
			s.Port = port(row[8:12])
			s.PID = binary.LittleEndian.Uint32(row[20:24])
		}
		if s.State == tcpListen && s.Port != 0 {
			out = append(out, s)
		}
	}
	return out
}

// ParseUDPTable reads a MIB_UDPTABLE_OWNER_PID (v4) or MIB_UDP6TABLE_OWNER_PID (v6) buffer from
// GetExtendedUdpTable. UDP has no connection state: every row is a bound socket.
func ParseUDPTable(buf []byte, v6 bool) []WinSocket {
	rowSize := 12
	if v6 {
		rowSize = 28
	}
	var out []WinSocket
	for _, row := range tableRows(buf, rowSize) {
		var s WinSocket
		s.Proto = "udp"
		if v6 {
			s.Addr = addr16(row[0:16])
			s.Port = port(row[20:24])
			s.PID = binary.LittleEndian.Uint32(row[24:28])
		} else {
			s.Addr = addr4(row[0:4])
			s.Port = port(row[4:8])
			s.PID = binary.LittleEndian.Uint32(row[8:12])
		}
		if s.Port != 0 {
			out = append(out, s)
		}
	}
	return out
}

// tableRows splits a table that starts with a 32-bit row count into its rows.
func tableRows(buf []byte, rowSize int) [][]byte {
	if len(buf) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	var rows [][]byte
	for i := 0; i < count; i++ {
		start := 4 + i*rowSize
		if start+rowSize > len(buf) {
			break
		}
		rows = append(rows, buf[start:start+rowSize])
	}
	return rows
}

// port reads a port that Windows keeps in network byte order in the low 16 bits of a 32-bit value.
func port(raw []byte) int { return int(raw[0])<<8 | int(raw[1]) }

func addr4(raw []byte) netip.Addr {
	a, _ := netip.AddrFromSlice(raw)
	return a
}

func addr16(raw []byte) netip.Addr {
	a, _ := netip.AddrFromSlice(raw)
	return a
}

// WinListeners turns Windows sockets into listeners, naming the program of each with name(pid), which
// gives the program's name and the path of its executable ("" when it cannot be read).
func WinListeners(sockets []WinSocket, name func(pid uint32) (program, path string)) []Listener {
	cache := map[uint32][2]string{}
	var out []Listener
	for _, s := range sockets {
		if !s.Addr.IsValid() {
			continue
		}
		who, seen := cache[s.PID]
		if !seen {
			program, path := name(s.PID)
			who = [2]string{program, path}
			cache[s.PID] = who
		}
		out = append(out, Listener{Proto: s.Proto, Addr: s.Addr, Port: s.Port, Program: who[0], Path: who[1]})
	}
	return out
}
