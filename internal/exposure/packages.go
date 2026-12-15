package exposure

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Package databases, relative to the system's root.
const (
	dpkgStatus = "var/lib/dpkg/status"
	apkDB      = "lib/apk/db/installed"
	osRelease  = "etc/os-release"
	osReleaseB = "usr/lib/os-release"
)

// rpmCommands are the places rpm is looked for. It is run with fixed arguments and no shell.
var rpmCommands = []string{"/usr/bin/rpm", "/bin/rpm"}

// runRpm lists the installed rpm packages. A variable so a test can replace it.
var runRpm = func(ctx context.Context, root string) ([]byte, error) {
	var lastErr error
	for _, command := range rpmCommands {
		if _, err := os.Stat(command); err != nil {
			lastErr = err
			continue
		}
		args := []string{"-qa", "--qf", `%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n`}
		if root != "" && root != "/" {
			args = append([]string{"--root", root}, args...)
		}
		out, err := exec.CommandContext(ctx, command, args...).Output()
		if err != nil {
			return nil, err
		}
		return out, nil
	}
	return nil, lastErr
}

// collectLinuxPackages adds what the machine's package managers say is installed, and what system it
// is. A machine without a package manager we know (a minimal container, say) reports no packages and
// says so, so the platform does not take that for "nothing installed".
func collectLinuxPackages(root string, snapshot *Snapshot) {
	snapshot.System = readOSRelease(root)
	found := false
	if file, err := os.Open(filepath.Join(root, dpkgStatus)); err == nil {
		found = true
		for _, entry := range parseDpkgStatus(file) {
			snapshot.Add(entry)
		}
		file.Close()
	}
	if file, err := os.Open(filepath.Join(root, apkDB)); err == nil {
		found = true
		for _, entry := range parseApkInstalled(file) {
			snapshot.Add(entry)
		}
		file.Close()
	}
	if !found {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if out, err := runRpm(ctx, root); err == nil {
			found = true
			for _, entry := range parseRpm(string(out)) {
				snapshot.Add(entry)
			}
		}
	}
	if !found {
		snapshot.Incomplete("packages_unknown_manager")
	}
}

// readOSRelease reads the system's id and version from /etc/os-release.
func readOSRelease(root string) *System {
	for _, name := range []string{osRelease, osReleaseB} {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			continue
		}
		if system := parseOSRelease(string(data)); system != nil {
			return system
		}
	}
	return nil
}

func parseOSRelease(text string) *System {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		values[key] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	if values["ID"] == "" {
		return nil
	}
	return &System{ID: strings.ToLower(values["ID"]), Version: values["VERSION_ID"]}
}

// parseDpkgStatus reads /var/lib/dpkg/status: stanzas separated by blank lines. Only packages that
// are installed count (not removed ones whose configuration files are left).
func parseDpkgStatus(r io.Reader) []Entry {
	var entries []Entry
	var name, version, arch, status, source string
	flush := func() {
		if name != "" && version != "" && strings.HasSuffix(status, " installed") {
			key := "dpkg:" + name
			if arch != "" {
				key += ":" + arch
			}
			entries = append(entries, Entry{Kind: KindPackage, Key: key, Version: version, Source: source})
		}
		name, version, arch, status, source = "", "", "", "", ""
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch field {
		case "Package":
			name = value
		case "Version":
			version = value
		case "Architecture":
			arch = value
		case "Status":
			status = value
		case "Source":
			source = value
		}
	}
	flush()
	return entries
}

// parseApkInstalled reads Alpine's /lib/apk/db/installed: blank-line separated stanzas of "P:name",
// "V:version" and "A:architecture".
func parseApkInstalled(r io.Reader) []Entry {
	var entries []Entry
	var name, version, origin string
	flush := func() {
		if name != "" && version != "" {
			entries = append(entries, Entry{Kind: KindPackage, Key: "apk:" + name, Version: version, Source: origin})
		}
		name, version, origin = "", "", ""
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		switch line[0] {
		case 'P':
			name = line[2:]
		case 'V':
			version = line[2:]
		case 'o':
			if line[2:] != name {
				origin = line[2:]
			}
		}
	}
	flush()
	return entries
}

// parseRpm reads the output of rpm -qa with the format "name<TAB>epoch:version-release<TAB>arch".
func parseRpm(text string) []Entry {
	var entries []Entry
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) != 3 || fields[0] == "" || fields[1] == "" || fields[0] == "gpg-pubkey" {
			continue
		}
		version := strings.TrimPrefix(fields[1], "(none):")
		entries = append(entries, Entry{Kind: KindPackage, Key: "rpm:" + fields[0] + ":" + fields[2], Version: version})
	}
	return entries
}
