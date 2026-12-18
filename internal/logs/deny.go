package logs

import (
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// A file source is told by the platform which path to follow, and the agent runs with the rights of the
// administrator. If the platform's key (or the account of someone who may change the settings) were ever misused, a
// log source would be a way to read any file on the machine and send it away. Files that hold secrets are therefore
// never followed, however the path is written, and the agent's own state directory is one of them.

var protected struct {
	mu   sync.RWMutex
	dirs []string
}

// ProtectDir adds a directory whose files a log source never follows (the agent's state directory, which holds its key).
func ProtectDir(dir string) {
	if dir == "" {
		return
	}
	dir = comparable(dir)
	protected.mu.Lock()
	defer protected.mu.Unlock()
	for _, existing := range protected.dirs {
		if existing == dir {
			return
		}
	}
	protected.dirs = append(protected.dirs, dir)
}

// comparable makes a path comparable: resolved if it exists, clean, with slashes, and in lower case where the
// file system does not tell upper from lower case.
func comparable(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	path = filepath.ToSlash(filepath.Clean(path))
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		path = strings.ToLower(path)
	}
	return path
}

// secretFiles are files that only hold secrets (matched on the resolved path).
var secretFiles = []string{
	"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/master.passwd",
	"/etc/sudoers", "/etc/security/opasswd",
}

// secretDirs are directories where every file is a secret.
var secretDirs = []string{
	"/etc/sudoers.d", "/etc/ssl/private", "/private/etc/sudoers.d", "/private/var/db/dslocal", "/var/db/dslocal",
	"/private/var/db/sudo", "/var/lib/sss/secrets",
}

// windowsSecrets are the parts of a Windows path that mark the account database, the registry hives and the
// directory database.
var windowsSecrets = []string{"/system32/config/sam", "/system32/config/system", "/system32/config/security", "/system32/config/software", "/windows/ntds/ntds.dit"}

// Forbidden says whether a log source may not follow this file.
func Forbidden(path string) bool {
	path = comparable(path)
	protected.mu.RLock()
	defer protected.mu.RUnlock()
	for _, dir := range protected.dirs {
		if path == dir || strings.HasPrefix(path, dir+"/") {
			return true
		}
	}
	for _, file := range secretFiles {
		if path == file || path == "/private"+file {
			return true
		}
	}
	for _, dir := range secretDirs {
		if path == dir || strings.HasPrefix(path, dir+"/") {
			return true
		}
	}
	for _, secret := range windowsSecrets {
		if strings.HasSuffix(path, secret) || strings.Contains(path, secret+".") {
			return true
		}
	}
	base := path[strings.LastIndex(path, "/")+1:]
	switch {
	case strings.HasPrefix(base, "ssh_host_") && strings.HasSuffix(base, "_key"):
		return true
	case strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub"):
		// id_rsa, id_ed25519, id_ecdsa_sk ... (private keys)
		return true
	case strings.HasSuffix(base, ".pem") && strings.Contains(path, "private"):
		return true
	case strings.HasSuffix(path, "/.ssh/authorized_keys") || strings.HasSuffix(path, "/.aws/credentials") ||
		strings.HasSuffix(path, "/.kube/config") || strings.HasSuffix(path, "/.git-credentials"):
		return true
	}
	return false
}
