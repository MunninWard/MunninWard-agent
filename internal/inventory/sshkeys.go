package inventory

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
)

const maxKeyFileBytes = 1 << 20

// defaultKeyFiles is what sshd reads when it is not told otherwise.
var defaultKeyFiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// ParseAuthorizedKeys returns the type and fingerprint of every key in an authorized_keys file,
// never the key or its comment.
func ParseAuthorizedKeys(content []byte) []string {
	keys := []string{}
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := keyFields(line)
		for i := 0; i+1 < len(fields); i++ {
			fingerprint, ok := fingerprintOf(fields[i], fields[i+1])
			if !ok {
				continue
			}
			key := fields[i] + " " + fingerprint
			// Such a key signs certificates that let in whoever holds one.
			if slices.ContainsFunc(fields[:i], func(option string) bool { return strings.Contains(option, "cert-authority") }) {
				key = "cert-authority " + key
			}
			keys = append(keys, key)
			break
		}
	}
	return keys
}

// keyFields splits a line at blanks that are not inside quotes (options may contain them).
func keyFields(line string) []string {
	var fields []string
	quoted, start := false, -1
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && quoted {
			i++
			continue
		}
		if c == '"' {
			quoted = !quoted
		}
		if (c == ' ' || c == '\t') && !quoted {
			if start >= 0 {
				fields = append(fields, line[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		fields = append(fields, line[start:])
	}
	return fields
}

// fingerprintOf checks that a field is a key of the named type and returns its SHA-256 fingerprint,
// written as ssh-keygen does.
func fingerprintOf(keyType, encoded string) (string, bool) {
	if !strings.HasPrefix(keyType, "ssh-") && !strings.HasPrefix(keyType, "ecdsa-sha2-") && !strings.HasPrefix(keyType, "sk-") {
		return "", false
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(blob) < 4 {
		return "", false
	}
	length := int(binary.BigEndian.Uint32(blob))
	if length <= 0 || length > len(blob)-4 || string(blob[4:4+length]) != keyType {
		return "", false
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), true
}

// ReadKeys returns the keys of one authorized_keys file. ok is false when it could not be read,
// which is not the same as holding none. A file that cannot be a normal key file is listed as such:
// it is how somebody would try to hide a key.
func ReadKeys(file string) (keys []string, ok bool) {
	handle, err := os.OpenFile(file, os.O_RDONLY|openNonBlocking, 0)
	if errors.Is(err, fs.ErrNotExist) || isNotDirectory(err) {
		return []string{}, true
	}
	if err != nil {
		return nil, false
	}
	defer func() { _ = handle.Close() }()
	info, err := handle.Stat()
	if err != nil {
		return nil, false
	}
	if !info.Mode().IsRegular() {
		return []string{"not a regular file"}, true
	}
	content, err := io.ReadAll(io.LimitReader(handle, maxKeyFileBytes+1))
	if err != nil {
		return nil, false
	}
	keys = ParseAuthorizedKeys(content[:min(len(content), maxKeyFileBytes)])
	if len(content) > maxKeyFileBytes {
		keys = append(keys, "file larger than 1 MiB")
	}
	return keys, true
}

// KeyFiles collects the AuthorizedKeysFile settings of sshd_config and what it includes, on top of
// the defaults. An extra file that sshd would not read does no harm; a missing one would hide keys.
func KeyFiles(files ConfigFiles, config string) []string {
	out := slices.Clone(defaultKeyFiles)
	seen := 0
	var read func(file string, depth int)
	include := func(value string, depth int) {
		if !path.IsAbs(value) {
			value = path.Join(path.Dir(config), value)
		}
		names, err := files.List(path.Dir(value))
		if err != nil {
			return
		}
		for _, name := range names {
			if matched, err := path.Match(path.Base(value), name); err == nil && matched {
				read(path.Join(path.Dir(value), name), depth+1)
			}
		}
	}
	read = func(file string, depth int) {
		if depth > maxIncludeDepth || seen >= maxSudoersFiles {
			return
		}
		seen++
		content, err := files.Read(file)
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(content), "\n") {
			fields := strings.Fields(strings.Replace(strings.TrimSpace(line), "=", " ", 1))
			if len(fields) < 2 {
				continue
			}
			keyword := fields[0]
			for _, value := range fields[1:] {
				if strings.HasPrefix(value, "#") {
					break
				}
				value = strings.Trim(value, `"`)
				switch {
				case strings.EqualFold(keyword, "AuthorizedKeysFile"):
					if value != "none" && !slices.Contains(out, value) {
						out = append(out, value)
					}
				case strings.EqualFold(keyword, "Include"):
					include(value, depth)
				}
			}
		}
	}
	read(config, 0)
	return out
}

// KeyPaths fills in the %h, %u and %% of the key file settings for one account.
func KeyPaths(patterns []string, name, home string) []string {
	var out []string
	for _, pattern := range patterns {
		file := strings.NewReplacer("%%", "%", "%h", home, "%u", name).Replace(pattern)
		if !path.IsAbs(file) {
			if !path.IsAbs(home) {
				continue
			}
			file = path.Join(home, file)
		}
		if !slices.Contains(out, file) {
			out = append(out, file)
		}
	}
	return out
}
