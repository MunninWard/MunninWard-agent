//go:build linux

package main

import (
	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/linux"
	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/platform"
)

func currentPlatform() (platform.Platform, error) { return linux.New(), nil }
