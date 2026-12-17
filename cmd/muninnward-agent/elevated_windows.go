//go:build windows

package main

import "golang.org/x/sys/windows"

// isElevated says whether this process runs with the full administrator token.
func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

const elevationHint = "run it in an elevated PowerShell (Run as Administrator)"
