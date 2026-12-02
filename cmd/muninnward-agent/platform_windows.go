//go:build windows

package main

import (
	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/platform"
	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/windows"
)

func currentPlatform() (platform.Platform, error) { return windows.New(), nil }
