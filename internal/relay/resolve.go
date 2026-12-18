package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/ipc"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
)

const (
	resolveTimeout = 3 * time.Second
	// maxResolved is how many addresses of a host the core takes.
	maxResolved = 16
)

// resolve looks a name up for the core, which has no name server to ask.
func resolve(ctx context.Context, log *slog.Logger, core *ipc.Conn, gen uint32, request ipc.ResolveRequest) {
	defer logging.Recover("relay resolve")
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	answer := ipc.Resolved{}
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", request.Host)
	if err != nil {
		answer.Error = err.Error()
	}
	for _, addr := range found {
		answer.Addrs = append(answer.Addrs, addr.Unmap().String())
	}
	if err := core.SendJSON(ipc.KindResolved, gen, answer); err != nil {
		log.Warn("could not answer a name lookup", "err", err)
	}
}

// Resolve looks a host name up through the relay. The addresses are those of the platform's gateway, which the firewall
// lock of an isolated machine lets through, so an address that cannot be the gateway's (this machine, a multicast or an
// unspecified address) is not taken, and so is nothing beyond a handful.
func (s *Server) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	rc, err := s.waitRelay(ctx)
	if err != nil {
		return nil, err
	}
	gen := rc.nextGen.Add(1)
	answer := make(chan ipc.Resolved, 1)
	rc.mu.Lock()
	rc.resolves[gen] = answer
	rc.mu.Unlock()
	defer func() {
		rc.mu.Lock()
		delete(rc.resolves, gen)
		rc.mu.Unlock()
	}()
	if err := rc.conn.SendJSON(ipc.KindResolve, gen, ipc.ResolveRequest{Host: host}); err != nil {
		return nil, fmt.Errorf("ask the relay to look a name up: %w", err)
	}
	select {
	case resolved := <-answer:
		if resolved.Error != "" {
			return nil, errors.New(resolved.Error)
		}
		return acceptableAddrs(resolved.Addrs), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// acceptableAddrs keeps the addresses a gateway can have.
func acceptableAddrs(texts []string) []netip.Addr {
	var out []netip.Addr
	for _, text := range texts {
		addr, err := netip.ParseAddr(text)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsInterfaceLocalMulticast() {
			continue
		}
		out = append(out, addr)
		if len(out) == maxResolved {
			break
		}
	}
	return out
}

func (rc *relayConn) dispatchResolved(gen uint32, body []byte) error {
	var resolved ipc.Resolved
	if err := ipc.Decode(body, &resolved); err != nil {
		return err
	}
	rc.mu.Lock()
	answer := rc.resolves[gen]
	rc.mu.Unlock()
	if answer == nil {
		return nil
	}
	select {
	case answer <- resolved:
	default:
	}
	return nil
}
