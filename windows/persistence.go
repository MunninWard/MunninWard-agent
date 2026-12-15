//go:build windows

package windows

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"

	"github.com/MunninWard/MunninWard-agent/internal/watch"
	"github.com/MunninWard/MunninWard-agent/platform"
)

var _ platform.PersistenceLister = (*Platform)(nil)

// Persistence lists services and drivers, what the registry starts, startup folders, scheduled tasks
// and a few files.
func (p *Platform) Persistence(context.Context) (watch.Snapshot, error) {
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	env := watch.WinEnv{SystemRoot: systemRoot, ProgramData: programData, UsersDir: filepath.Join(drive+`\`, "Users")}
	return watch.CollectWindows(liveRegistry{}, env), nil
}

// liveRegistry reads the machine's registry.
type liveRegistry struct{}

func root(name string) registry.Key {
	if name == watch.HKU {
		return registry.USERS
	}
	return registry.LOCAL_MACHINE
}

func (liveRegistry) SubKeys(rootName, path string) ([]string, error) {
	key, err := registry.OpenKey(root(rootName), path, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer key.Close()
	return key.ReadSubKeyNames(-1)
}

func (liveRegistry) Values(rootName, path string) ([]watch.RegValue, error) {
	key, err := registry.OpenKey(root(rootName), path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer key.Close()
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	values := make([]watch.RegValue, 0, len(names))
	for _, name := range names {
		_, kind, err := key.GetValue(name, nil)
		if err != nil {
			continue
		}
		value := watch.RegValue{Name: name}
		switch kind {
		case registry.SZ, registry.EXPAND_SZ:
			// The text as it is stored: it is not expanded, so a variable that changes does not look like a change.
			text, _, err := key.GetStringValue(name)
			if err != nil {
				continue
			}
			value.Str = text
		case registry.DWORD, registry.QWORD:
			number, _, err := key.GetIntegerValue(name)
			if err != nil {
				continue
			}
			value.Num, value.IsNum = number, true
		case registry.MULTI_SZ:
			list, _, err := key.GetStringsValue(name)
			if err != nil {
				continue
			}
			value.Multi = append([]string{}, list...)
		default:
			continue
		}
		values = append(values, value)
	}
	return values, nil
}
