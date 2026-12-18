package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"strconv"

	"github.com/MunninWard/MunninWard-agent/internal/ipc"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/relay"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// runOptions are the flags of `run`. Without a role the agent is whole, as in 0.5.9, and connects itself.
// The split agent (0.5.10) runs as two programs: the core (--role core), which has no network, and the relay
// (--role relay), which has the connection and nothing else (docs/agent-split-plan.md).
type runOptions struct {
	role     string
	socket   string
	relayUID int
	// relayUser names the relay's account; the core looks it up (its user and group) when it starts.
	relayUser string
	coreUID   int
}

func parseRunOptions(args []string) (runOptions, error) {
	var opts runOptions
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.StringVar(&opts.role, "role", "", "core or relay (default: the whole agent)")
	flags.StringVar(&opts.socket, "socket", defaultSocketPath, "the local socket between the core and the relay")
	flags.IntVar(&opts.relayUID, "relay-uid", -1, "the user the relay runs as (core only)")
	flags.StringVar(&opts.relayUser, "relay-user", "", "the account the relay runs as (core only)")
	flags.IntVar(&opts.coreUID, "core-uid", 0, "the user the core runs as (relay only)")
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	if v := os.Getenv("MUNINNWARD_RELAY_UID"); opts.relayUID < 0 && v != "" {
		uid, err := strconv.Atoi(v)
		if err != nil {
			return opts, fmt.Errorf("MUNINNWARD_RELAY_UID: %w", err)
		}
		opts.relayUID = uid
	}
	switch opts.role {
	case "", "core", "relay":
	default:
		return opts, fmt.Errorf("unknown role %q (core, relay or nothing)", opts.role)
	}
	if opts.role == "core" && opts.relayUID < 0 && opts.relayUser == "" {
		return opts, errors.New("the core needs to know who the relay is: set --relay-user")
	}
	return opts, nil
}

// startCoreServer opens the core's socket and starts accepting the relay. Only the relay's user may connect.
func startCoreServer(ctx context.Context, opts runOptions, version string) (*relay.Server, error) {
	relayUID, relayGID := opts.relayUID, -1
	if opts.relayUser != "" {
		account, err := user.Lookup(opts.relayUser)
		if err != nil {
			return nil, fmt.Errorf("find the relay's account: %w", err)
		}
		if relayUID, err = strconv.Atoi(account.Uid); err != nil {
			return nil, fmt.Errorf("the uid of the relay's account: %w", err)
		}
		if relayGID, err = strconv.Atoi(account.Gid); err != nil {
			return nil, fmt.Errorf("the gid of the relay's account: %w", err)
		}
		if relayUID == 0 {
			// Never root: a relay that is root is a relay with every right.
			return nil, errors.New("the relay's account is root")
		}
	}
	listener, err := ipc.Listen(opts.socket, ipc.ListenOptions{
		// The socket and its directory belong to the core and to the relay's group (the relay has no other way in).
		UID: 0, GID: relayGID, Mode: 0o660,
		Allow: func(peer ipc.Peer) bool { return peer.UID == relayUID },
	})
	if err != nil {
		return nil, fmt.Errorf("open the core's socket: %w", err)
	}
	server := &relay.Server{Listener: listener, Logger: logging.Logger(), Version: version}
	go func() {
		defer logging.Recover("relay server")
		if err := server.Serve(ctx); err != nil {
			logging.LogError(fmt.Errorf("relay server: %w", err))
		}
	}()
	return server, nil
}

// runRelay is `run --role relay`.
func runRelay(ctx context.Context, opts runOptions) error {
	return logging.Catch("relay", func() error {
		return relay.Run(ctx, relay.Config{
			SocketPath: opts.socket, CoreUID: opts.coreUID, Version: version, Logger: logging.Logger(),
		})
	})
}

// chooseSplit makes the installation that follows the split agent, where this system can run one.
func chooseSplit(plat platform.Platform, want bool) error {
	if !want {
		return nil
	}
	splittable, ok := plat.(platform.Splittable)
	if !ok {
		return errors.New("the split agent is not available on this operating system yet")
	}
	splittable.UseSplit(true)
	return nil
}
