package logs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestForbiddenFilesAreNeverFollowed(t *testing.T) {
	state := t.TempDir()
	ProtectDir(state)
	for _, path := range []string{
		"/etc/shadow", "/etc/gshadow-", "/etc/sudoers", "/etc/sudoers.d/90-cloud", "/etc/ssh/ssh_host_ed25519_key",
		"/root/.ssh/id_ed25519", "/home/anna/.ssh/id_rsa", "/home/anna/.aws/credentials", "/private/etc/master.passwd",
		"/var/db/dslocal/nodes/Default/users/root.plist", "/etc/ssl/private/site.key",
		filepath.Join(state, "identity.key"), filepath.Join(state, "buffer", "00000000000000000001.log"),
		"c:/windows/system32/config/sam", "c:/windows/system32/config/system.log1", "c:/windows/ntds/ntds.dit",
	} {
		if !Forbidden(path) {
			t.Errorf("%s may be followed", path)
		}
	}
	for _, path := range []string{
		"/var/log/syslog", "/var/log/auth.log", "/var/log/nginx/access.log", "/home/anna/.ssh/id_ed25519.pub",
		"/etc/ssh/sshd_config", "c:/windows/system32/winevt/logs/system.evtx", "c:/inetpub/logs/u_ex1.log",
	} {
		if Forbidden(path) {
			t.Errorf("%s is refused", path)
		}
	}
}

func TestForbiddenSeesThroughALink(t *testing.T) {
	state := t.TempDir()
	ProtectDir(state)
	secret := filepath.Join(state, "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "app.log")
	if err := os.Symlink(secret, link); err != nil {
		t.Skip("links cannot be made here")
	}
	if !Forbidden(link) {
		t.Error("a link to the state directory may be followed")
	}
}

func TestAFileSourceLeavesAForbiddenFileAlone(t *testing.T) {
	dir := t.TempDir()
	ProtectDir(dir)
	path := filepath.Join(dir, "app.log")
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := &FileSource{Pattern: path, Origin: "file:" + path}
	source.refuse(path)
	source.refuse(path) // told only once
	if len(source.refused) != 1 {
		t.Fatalf("refused: %v", source.refused)
	}
}
