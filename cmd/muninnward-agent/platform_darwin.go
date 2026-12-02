//go:build darwin

package main

import (
	"github.com/MunninWard/MunninWard-agent/mac"
	"github.com/MunninWard/MunninWard-agent/platform"
)

func currentPlatform() (platform.Platform, error) { return mac.New(), nil }
