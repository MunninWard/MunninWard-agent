package exposure

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Listener is one socket that accepts connections (or, for UDP, one that is bound and not connected).
type Listener struct {
	Proto   string // "tcp" or "udp"
	Addr    netip.Addr
	Port    int
	Inode   string
	Program string
	Path    string
}

// Scope says whether others can reach the listener.
func (l Listener) Scope() string {
	addr := l.Addr.Unmap()
	if addr.IsLoopback() {
		return ScopeLocal
	}
	return ScopeAll
}

// PortEntries turns listeners into entries. Ports a program was given at random (32768 and up) are
// one entry per program and protocol, so a program that restarts on another port is not a new port.
func PortEntries(listeners []Listener) []Entry {
	var entries []Entry
	for _, l := range listeners {
		scope := l.Scope()
		key := fmt.Sprintf("%s:%s:%d", l.Proto, scope, l.Port)
		if l.Port >= EphemeralFrom {
			name := l.Program
			if name == "" {
				name = "unknown"
			}
			key = fmt.Sprintf("%s:%s:ephemeral:%s", l.Proto, scope, name)
		}
		entries = append(entries, Entry{Kind: KindPort, Key: key, Detail: l.Program, Path: l.Path})
	}
	return entries
}

// CollectPortsProc lists what listens, from /proc under root, and finds the program of each socket by
// the open files of every process. A process that cannot be read leaves its sockets without a program,
// and the snapshot says so.
func CollectPortsProc(root string) ([]Listener, []string) {
	var problems []string
	var listeners []Listener
	for _, table := range []struct {
		file, proto string
		v6          bool
	}{{"tcp", "tcp", false}, {"tcp6", "tcp", true}, {"udp", "udp", false}, {"udp6", "udp", true}} {
		found, err := readNetTable(filepath.Join(root, "proc", "net", table.file), table.proto, table.v6)
		if err != nil {
			if !os.IsNotExist(err) {
				problems = append(problems, "ports_"+table.file+"_unreadable")
			}
			continue
		}
		listeners = append(listeners, found...)
	}
	owners, readable := socketOwners(filepath.Join(root, "proc"))
	if !readable && len(listeners) > 0 {
		problems = append(problems, "program_of_port_unreadable")
	}
	for i := range listeners {
		if owner, ok := owners[listeners[i].Inode]; ok {
			listeners[i].Program, listeners[i].Path = owner.program, owner.path
		}
	}
	return listeners, problems
}

func readNetTable(path, proto string, v6 bool) ([]Listener, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var out []Listener
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			continue
		}
		// Listening TCP is state 0A. A UDP socket that is bound and not connected is state 07.
		state := fields[3]
		if (proto == "tcp" && state != "0A") || (proto == "udp" && state != "07") {
			continue
		}
		addr, port, ok := parseLocal(fields[1], v6)
		if !ok || port == 0 {
			continue
		}
		out = append(out, Listener{Proto: proto, Addr: addr, Port: port, Inode: fields[9]})
	}
	return out, scanner.Err()
}

// parseLocal reads "0100007F:0016": the address as hexadecimal words in the machine's byte order
// (little endian on every machine the agent runs on) and the port.
func parseLocal(text string, v6 bool) (netip.Addr, int, bool) {
	hexAddr, hexPort, ok := strings.Cut(text, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	want := 8
	if v6 {
		want = 32
	}
	if len(hexAddr) != want {
		return netip.Addr{}, 0, false
	}
	raw := make([]byte, want/2)
	for i := 0; i < want/8; i++ {
		word, err := strconv.ParseUint(hexAddr[i*8:i*8+8], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		// Each 32-bit word is written as a number, so its bytes run backwards.
		raw[i*4], raw[i*4+1], raw[i*4+2], raw[i*4+3] = byte(word), byte(word>>8), byte(word>>16), byte(word>>24)
	}
	addr, ok := netip.AddrFromSlice(raw)
	return addr, int(port), ok
}

type socketOwner struct{ program, path string }

// socketOwners maps a socket's inode to the program that holds it open. It reports false when no
// process could be read at all (not run as root, or /proc is hidden).
func socketOwners(procDir string) (map[string]socketOwner, bool) {
	owners := map[string]socketOwner{}
	dirs, err := os.ReadDir(procDir)
	if err != nil {
		return owners, false
	}
	anyRead := false
	for _, dir := range dirs {
		if !dir.IsDir() || !isNumber(dir.Name()) {
			continue
		}
		fdDir := filepath.Join(procDir, dir.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		anyRead = true
		var program, path string
		loaded := false
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if _, taken := owners[inode]; taken {
				continue
			}
			if !loaded {
				program, path = processName(filepath.Join(procDir, dir.Name()))
				loaded = true
			}
			owners[inode] = socketOwner{program: program, path: path}
		}
	}
	return owners, anyRead
}

func processName(dir string) (program, path string) {
	if data, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
		program = strings.TrimSpace(string(data))
	}
	if target, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		path = target
	}
	return program, path
}

func isNumber(text string) bool {
	if text == "" {
		return false
	}
	for _, r := range text {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
