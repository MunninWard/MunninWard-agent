//go:build !linux && !windows && !darwin

package main

import (
	"errors"

	"github.com/MunninWard/MunninWard-agent/platform"
)

func currentPlatform() (platform.Platform, error) {
	return nil, errors.New("this operating system is not supported")
}
