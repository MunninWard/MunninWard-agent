//go:build !windows && !linux && !darwin

package ipc

import (
	"errors"
	"net"
)

func peerOf(*net.UnixConn) (Peer, error) {
	return Peer{}, errors.New("this system cannot tell who is at the other end of a socket")
}
