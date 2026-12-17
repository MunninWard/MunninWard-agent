//go:build !linux && !windows && !darwin

package main

func isElevated() bool { return false }

const elevationHint = "run it with full administrator rights"
