//go:build darwin

package main

import (
	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/mac"
	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/platform"
)

func currentPlatform() (platform.Platform, error) { return mac.New(), nil }
