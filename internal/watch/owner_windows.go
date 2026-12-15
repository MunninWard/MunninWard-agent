//go:build windows

package watch

import "os"

// Windows has no uid and no permission bits worth comparing; the owner and the access list are
// not read.
func ownerOf(os.FileInfo) string { return "" }

func modeOf(os.FileInfo) string { return "" }
