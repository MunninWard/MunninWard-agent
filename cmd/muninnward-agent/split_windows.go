//go:build windows

package main

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"

	"github.com/MunninWard/MunninWard-agent/internal/ipc"
)

// defaultSocketPath is the core's pipe.
const defaultSocketPath = `\\.\pipe\muninnward-core`

// coreListenOptions says who may use the core's pipe: the system (the core itself) and the relay's service account.
// The access list is the system's own refusal; the rule is the second check, on the connection.
func coreListenOptions(opts runOptions) (ipc.ListenOptions, error) {
	if opts.relayUser == "" {
		return ipc.ListenOptions{}, errors.New("the core needs to know who the relay is: set --relay-user")
	}
	sid, _, _, err := windows.LookupSID("", opts.relayUser)
	if err != nil {
		return ipc.ListenOptions{}, fmt.Errorf("find the relay's account %s: %w", opts.relayUser, err)
	}
	relaySID := sid.String()
	if relaySID == "S-1-5-18" || relaySID == "S-1-5-32-544" {
		return ipc.ListenOptions{}, errors.New("the relay's account is the system or the administrators")
	}
	return ipc.ListenOptions{
		SDDL:  "D:P(A;;GA;;;SY)(A;;GRGW;;;" + relaySID + ")",
		Allow: func(peer ipc.Peer) bool { return peer.SID == relaySID },
	}, nil
}
