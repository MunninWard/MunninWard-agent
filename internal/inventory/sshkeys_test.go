package inventory

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// testKey builds a key in the wire format sshd reads.
func testKey(keyType, body string) string {
	blob := binary.BigEndian.AppendUint32(nil, uint32(len(keyType)))
	blob = append(append(blob, keyType...), body...)
	return keyType + " " + base64.StdEncoding.EncodeToString(blob)
}

func TestAuthorizedKeys(t *testing.T) {
	content := "# comment\n" +
		testKey("ssh-ed25519", "one") + " alice@example.test\n" +
		`command="/bin/echo a b",from="10.0.0.1" ` + testKey("ssh-rsa", "two") + " bob\n" +
		"cert-authority " + testKey("ssh-ed25519", "ca") + "\n" +
		"ssh-ed25519 not-a-key someone\n"
	keys := ParseAuthorizedKeys([]byte(content))
	if len(keys) != 3 {
		t.Fatalf("%q", keys)
	}
	for i, prefix := range []string{"ssh-ed25519 SHA256:", "ssh-rsa SHA256:", "cert-authority ssh-ed25519 SHA256:"} {
		if !strings.HasPrefix(keys[i], prefix) {
			t.Errorf("%d: %q", i, keys[i])
		}
	}
	if joined := strings.Join(keys, " "); strings.Contains(joined, "example.test") || strings.Contains(joined, "bob") {
		t.Errorf("a comment got through: %q", joined)
	}
}

func TestReadKeys(t *testing.T) {
	dir := t.TempDir()
	if keys, ok := ReadKeys(filepath.Join(dir, "missing")); !ok || keys == nil || len(keys) != 0 {
		t.Fatalf("no file is no keys: %q %v", keys, ok)
	}
	if keys, ok := ReadKeys(dir); !ok || !reflect.DeepEqual(keys, []string{"not a regular file"}) {
		t.Fatalf("a directory: %q %v", keys, ok)
	}
	file := filepath.Join(dir, "big")
	padding := strings.Repeat("#"+strings.Repeat("x", 99)+"\n", maxKeyFileBytes/100+10)
	if err := os.WriteFile(file, []byte(testKey("ssh-ed25519", "one")+"\n"+padding), 0o600); err != nil {
		t.Fatal(err)
	}
	if keys, ok := ReadKeys(file); !ok || len(keys) != 2 || keys[1] != "file larger than 1 MiB" {
		t.Fatalf("a huge file: %q %v", keys, ok)
	}
}

func TestKeyFilesFollowSshdConfig(t *testing.T) {
	files := fakeFiles(map[string]string{
		"/etc/ssh/sshd_config":             "Include sshd_config.d/*.conf\n#AuthorizedKeysFile /nowhere\n",
		"/etc/ssh/sshd_config.d/k.conf":    "AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/keys/%u # shared\n",
		"/etc/ssh/sshd_config.d/other.bak": "AuthorizedKeysFile /ignored\n",
	})
	patterns := KeyFiles(files, "/etc/ssh/sshd_config")
	want := []string{"/home/alice/.ssh/authorized_keys", "/home/alice/.ssh/authorized_keys2", "/etc/ssh/keys/alice"}
	if got := KeyPaths(patterns, "alice", "/home/alice"); !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	if got := KeyPaths(patterns, "daemon", ""); !reflect.DeepEqual(got, []string{"/etc/ssh/keys/daemon"}) {
		t.Fatalf("without a home: %q", got)
	}
}

func TestAddUnixRights(t *testing.T) {
	files := fakeFiles(map[string]string{"/etc/sudoers": "deploy ALL=(ALL) NOPASSWD: ALL\n%docker ALL=(root) /usr/bin/docker\n"})
	snapshot := Snapshot{Complete: true, Accounts: []Account{
		{ID: "1000", Name: "deploy", Home: "/home/deploy", Groups: []string{"docker"}},
		{ID: "1001", Name: "nfs", Home: "/home/nfs"},
	}}
	keys := func(file string) ([]string, bool) {
		if strings.HasPrefix(file, "/home/nfs/") {
			return nil, false
		}
		if strings.HasSuffix(file, "authorized_keys") {
			return []string{"ssh-ed25519 SHA256:abc"}, true
		}
		return []string{}, true
	}
	sources := UnixSources{
		Files: files, Sudoers: "/etc/sudoers", SshdConfig: "/etc/ssh/sshd_config",
		GroupIDs: map[string]string{"docker": "999"}, Keys: keys,
	}
	AddUnixRights(&snapshot, sources)
	deploy, nfs := snapshot.Accounts[0], snapshot.Accounts[1]
	if !deploy.Admin || len(deploy.Privileges) != 2 || !reflect.DeepEqual(deploy.SSHKeys, []string{"ssh-ed25519 SHA256:abc"}) {
		t.Fatalf("deploy: %+v", deploy)
	}
	// One unreadable key file does not stop the platform from seeing removed accounts.
	if nfs.SSHKeys != nil || nfs.Privileges == nil || !snapshot.Complete {
		t.Fatalf("nfs: %+v %+v", nfs, snapshot)
	}
	data, _, err := Encode(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"sshKeys":null`) || !strings.Contains(string(data), `"privileges":[]`) {
		t.Fatalf("unknown and none look alike: %s", data)
	}
	sources.GroupIDs = nil
	unknown := Snapshot{Complete: true, Accounts: []Account{{ID: "1000", Name: "deploy"}}}
	AddUnixRights(&unknown, sources)
	if unknown.Accounts[0].Privileges != nil {
		t.Fatalf("privileges without groups: %+v", unknown.Accounts[0])
	}
}
