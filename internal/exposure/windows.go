package exposure

import (
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/watch"
)

var uninstallKeys = []string{
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
	`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
}

const currentVersionKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

// CollectWindowsPackages lists the programs Windows has an uninstall entry for, and the Windows
// build. System components, updates and entries without a name are left out.
func CollectWindowsPackages(reg watch.Registry, snapshot *Snapshot) {
	snapshot.System = &System{ID: "windows"}
	if values, err := reg.Values(watch.HKLM, currentVersionKey); err == nil {
		for _, v := range values {
			if v.Name == "CurrentBuildNumber" {
				snapshot.System.Version = v.Str
			}
		}
	}
	for _, base := range uninstallKeys {
		names, err := reg.SubKeys(watch.HKLM, base)
		if err != nil {
			snapshot.Incomplete("programs_unreadable")
			continue
		}
		for _, name := range names {
			values, err := reg.Values(watch.HKLM, base+`\`+name)
			if err != nil {
				snapshot.Note("program_unreadable")
				continue
			}
			var display, version, parent string
			var component bool
			for _, v := range values {
				switch v.Name {
				case "DisplayName":
					display = strings.TrimSpace(v.Str)
				case "DisplayVersion":
					version = strings.TrimSpace(v.Str)
				case "ParentKeyName":
					parent = v.Str
				case "SystemComponent":
					component = v.Num == 1
				}
			}
			if display == "" || parent != "" || component {
				continue
			}
			snapshot.Add(Entry{Kind: KindPackage, Key: "win:" + display, Version: version})
		}
	}
}
