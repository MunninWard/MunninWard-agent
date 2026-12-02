//go:build linux

package main

import (
	"github.com/MunninWard/MunninWard-agent/linux"
	"github.com/MunninWard/MunninWard-agent/platform"
)

func currentPlatform() (platform.Platform, error) { return linux.New(), nil }
