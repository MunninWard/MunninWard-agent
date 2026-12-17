//go:build !linux && !windows && !darwin

package main

import "errors"

func startSelfRemoval() error { return errors.New("not supported on this operating system") }
