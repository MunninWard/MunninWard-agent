//go:build windows

package windows

import (
	"os"
	"path/filepath"
)

// systemExe is the full path of a program in Windows' own System32 directory (schtasks, netsh), never one found
// through the search path.
func systemExe(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	path := filepath.Join(root, "System32", name+".exe")
	if _, err := os.Stat(path); err == nil {
		return path
	}
	return name
}
