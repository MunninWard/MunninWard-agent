package watch

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// maxDefinition is the largest definition (a crontab, a unit file, a plist) that is read for the
// command it runs; a larger one is hashed and listed without a command.
const maxDefinition = 64 << 10

// maxHomes bounds how many accounts' home directories are looked at.
const maxHomes = 200

// tree is a directory tree that stands for "/" (the real root, or a temporary one in a test).
type tree struct {
	root string
	s    *Snapshot
}

// path maps a path of the machine to the path to read.
func (t tree) path(p string) string { return filepath.Join(t.root, filepath.FromSlash(p)) }

// file lists one file under its own path.
func (t tree) file(kind, p string) { AddFile(t.s, kind, p, t.path(p)) }

// dir lists the files directly in a directory, each under its own path.
func (t tree) dir(kind, p string) { AddDir(t.s, kind, strings.TrimSuffix(p, "/")+"/", t.path(p)) }

// names lists the names in a directory (a missing directory is not a problem).
func (t tree) names(p string) []string {
	names, _ := ListDir(t.s, t.path(p))
	return names
}

// read returns a file if it is small enough to read for its command.
func (t tree) read(p string) ([]byte, bool) {
	file, err := os.Open(t.path(p))
	if err != nil {
		return nil, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxDefinition {
		return nil, false
	}
	content, err := io.ReadAll(io.LimitReader(file, maxDefinition))
	if err != nil {
		return nil, false
	}
	return content, true
}

// isDir tells whether a path is a directory (not a link to one).
func (t tree) isDir(p string) bool {
	info, err := os.Lstat(t.path(p))
	return err == nil && info.IsDir()
}

// entry lists a file with a command taken from its content. The hash covers the whole file, so any
// change shows, while the command is what a person reads.
func (t tree) entry(kind, key, p string, command func(content []byte) string) {
	info, err := os.Stat(t.path(p))
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	AddFile(t.s, kind, key, t.path(p))
	if command == nil || len(t.s.Entries) == 0 {
		return
	}
	last := &t.s.Entries[len(t.s.Entries)-1]
	if last.Key != key || last.Hash == "" {
		return
	}
	if content, ok := t.read(p); ok {
		last.Detail = MaskCommand(command(content))
	}
}

// cronCommands is what a crontab runs: its lines without comments, blank lines and variables.
func cronCommands(content []byte) string {
	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if name, _, found := strings.Cut(line, "="); found && !strings.ContainsAny(name, " \t@*/") {
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, " ; ")
}

// unitCommands is what a systemd unit runs and when: the lines that start a program, name the user
// it runs as or say when a timer fires.
func unitCommands(content []byte) string {
	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		for _, prefix := range []string{"ExecStart", "ExecStop", "ExecReload", "User=", "OnCalendar=", "OnBootSec=", "OnUnitActiveSec=", "OnStartupSec="} {
			if strings.HasPrefix(line, prefix) {
				lines = append(lines, line)
				break
			}
		}
	}
	return strings.Join(lines, " ; ")
}

// desktopCommand is what an autostart entry of a desktop session runs.
func desktopCommand(content []byte) string {
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		if line := strings.TrimSpace(scanner.Text()); strings.HasPrefix(line, "Exec=") {
			return line
		}
	}
	return ""
}

// home is an account's home directory.
type home struct{ name, dir string }

// homes lists the home directories of the accounts that can sign in: root and the ones with a real
// shell. The account name is not kept in the snapshot, only the directory.
func (t tree) homes(passwd string) []home {
	content, ok := t.read(passwd)
	if !ok {
		return nil
	}
	var out []home
	seen := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), ":")
		if len(parts) < 7 || strings.HasPrefix(parts[0], "#") {
			continue
		}
		dir, shell := parts[5], parts[6]
		if !strings.HasPrefix(dir, "/") || dir == "/" || seen[dir] || !t.isDir(dir) {
			continue
		}
		if parts[2] != "0" && (strings.HasSuffix(shell, "nologin") || strings.HasSuffix(shell, "false") || shell == "") {
			continue
		}
		seen[dir] = true
		out = append(out, home{name: parts[0], dir: dir})
		if len(out) >= maxHomes {
			t.s.Note("homes_truncated")
			break
		}
	}
	return out
}
