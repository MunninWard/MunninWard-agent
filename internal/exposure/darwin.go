package exposure

import (
	"bytes"
	"context"
	"encoding/xml"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Runner runs a program with fixed arguments and gives its output. The macOS code passes the real
// one; a test passes a fake.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ParseLsof reads the output of lsof -F (fields p, c and n): one block per process with its name and
// its sockets, a socket being "*:22", "127.0.0.1:631" or "[::1]:631".
func ParseLsof(output, proto string) []Listener {
	var out []Listener
	var program string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'p':
			program = ""
		case 'c':
			program = line[1:]
		case 'n':
			name := line[1:]
			// A connected socket reads "local->remote": only a bound one is a listener.
			if strings.Contains(name, "->") {
				continue
			}
			addr, port, ok := parseLsofName(name)
			if ok {
				out = append(out, Listener{Proto: proto, Addr: addr, Port: port, Program: program})
			}
		}
	}
	return out
}

func parseLsofName(name string) (netip.Addr, int, bool) {
	index := strings.LastIndex(name, ":")
	if index < 0 {
		return netip.Addr{}, 0, false
	}
	host, portText := name[:index], name[index+1:]
	port := 0
	for _, r := range portText {
		if r < '0' || r > '9' {
			return netip.Addr{}, 0, false
		}
		port = port*10 + int(r-'0')
		if port > 65535 {
			return netip.Addr{}, 0, false
		}
	}
	if port == 0 {
		return netip.Addr{}, 0, false
	}
	host = strings.Trim(host, "[]")
	if host == "*" {
		return netip.IPv6Unspecified(), port, true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	return addr, port, true
}

// CollectDarwin lists the listening ports with lsof, the applications in /Applications with their
// version, and Homebrew's packages, from under root.
func CollectDarwin(root string, run Runner) Snapshot {
	snapshot := New()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var listeners []Listener
	for _, query := range []struct {
		proto string
		args  []string
	}{
		{"tcp", []string{"-nP", "+c", "0", "-iTCP", "-sTCP:LISTEN", "-Fpcn"}},
		{"udp", []string{"-nP", "+c", "0", "-iUDP", "-Fpcn"}},
	} {
		out, err := run(ctx, "/usr/sbin/lsof", query.args...)
		// lsof exits with 1 when nothing matches; that leaves the output empty and is not a failure.
		if err != nil && len(out) == 0 && !isExitOne(err) {
			snapshot.Incomplete("ports_unreadable")
			continue
		}
		listeners = append(listeners, ParseLsof(string(out), query.proto)...)
	}
	for _, entry := range PortEntries(listeners) {
		snapshot.Add(entry)
	}

	snapshot.System = &System{ID: "macos"}
	if data, err := os.ReadFile(filepath.Join(root, "System/Library/CoreServices/SystemVersion.plist")); err == nil {
		if version := plistStrings(data)["ProductVersion"]; version != "" {
			snapshot.System.Version = version
		}
	}
	apps, err := filepath.Glob(filepath.Join(root, "Applications", "*.app"))
	if err != nil {
		snapshot.Incomplete("applications_unreadable")
	}
	for _, app := range apps {
		info := filepath.Join(app, "Contents", "Info.plist")
		data, err := os.ReadFile(info)
		if err != nil {
			continue
		}
		if bytes.HasPrefix(data, []byte("bplist")) {
			converted, err := run(ctx, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", "--", info)
			if err != nil {
				snapshot.Note("application_version_unreadable")
				snapshot.Add(Entry{Kind: KindPackage, Key: "macapp:" + strings.TrimSuffix(filepath.Base(app), ".app")})
				continue
			}
			data = converted
		}
		values := plistStrings(data)
		name := values["CFBundleIdentifier"]
		if name == "" {
			name = strings.TrimSuffix(filepath.Base(app), ".app")
		}
		snapshot.Add(Entry{Kind: KindPackage, Key: "macapp:" + name, Version: values["CFBundleShortVersionString"]})
	}
	for _, cellar := range []string{"opt/homebrew/Cellar", "usr/local/Cellar"} {
		formulas, err := os.ReadDir(filepath.Join(root, cellar))
		if err != nil {
			continue
		}
		for _, formula := range formulas {
			versions, err := os.ReadDir(filepath.Join(root, cellar, formula.Name()))
			if err != nil {
				continue
			}
			for _, version := range versions {
				snapshot.Add(Entry{Kind: KindPackage, Key: "brew:" + formula.Name(), Version: version.Name()})
			}
		}
	}
	return snapshot
}

// isExitOne reports whether an error is a plain "exit status 1", which lsof gives for no match.
func isExitOne(err error) bool { return err != nil && strings.Contains(err.Error(), "exit status 1") }

type plistNode struct {
	XMLName  xml.Name
	Text     string      `xml:",chardata"`
	Children []plistNode `xml:",any"`
}

// plistStrings reads the top-level string values of an XML property list.
func plistStrings(content []byte) map[string]string {
	decoder := xml.NewDecoder(bytes.NewReader(content))
	decoder.Strict = false
	decoder.Entity = xml.HTMLEntity
	var root plistNode
	values := map[string]string{}
	if err := decoder.Decode(&root); err != nil || len(root.Children) == 0 || root.Children[0].XMLName.Local != "dict" {
		return values
	}
	pairs := root.Children[0].Children
	for i := 0; i+1 < len(pairs); i++ {
		if pairs[i].XMLName.Local != "key" {
			continue
		}
		if value := pairs[i+1]; value.XMLName.Local == "string" {
			values[strings.TrimSpace(pairs[i].Text)] = strings.TrimSpace(value.Text)
		}
		i++
	}
	return values
}
