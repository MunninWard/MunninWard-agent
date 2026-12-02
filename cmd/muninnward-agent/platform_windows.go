//go:build windows

package main

import (
	"github.com/MunninWard/MunninWard-agent/platform"
	"github.com/MunninWard/MunninWard-agent/windows"
)

func currentPlatform() (platform.Platform, error) { return windows.New(), nil }
