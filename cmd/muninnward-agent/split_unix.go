//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os/user"
	"runtime"
	"strconv"

	"github.com/MunninWard/MunninWard-agent/internal/ipc"
)

// defaultSocketPath is where the core listens. The directory belongs to root and is closed to everybody else.
var defaultSocketPath = func() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/muninnward/core.sock"
	}
	return "/run/muninnward/core.sock"
}()

// coreListenOptions says who may use the core's socket: the relay's account and nobody else.
func coreListenOptions(opts runOptions) (ipc.ListenOptions, error) {
	relayUID, relayGID := opts.relayUID, opts.relayGID
	if opts.relayUser != "" {
		account, err := user.Lookup(opts.relayUser)
		if err != nil {
			return ipc.ListenOptions{}, fmt.Errorf("find the relay's account: %w", err)
		}
		if relayUID, err = strconv.Atoi(account.Uid); err != nil {
			return ipc.ListenOptions{}, fmt.Errorf("the uid of the relay's account: %w", err)
		}
		if relayGID, err = strconv.Atoi(account.Gid); err != nil {
			return ipc.ListenOptions{}, fmt.Errorf("the gid of the relay's account: %w", err)
		}
	}
	if relayUID <= 0 {
		// Never root: a relay that is root is a relay with every right.
		return ipc.ListenOptions{}, errors.New("the relay's account is root or unknown")
	}
	return ipc.ListenOptions{
		// The socket and its directory belong to the core and to the relay's group (the relay has no other way in).
		UID: 0, GID: relayGID, Mode: 0o660,
		Allow: func(peer ipc.Peer) bool { return peer.UID == relayUID },
	}, nil
}
