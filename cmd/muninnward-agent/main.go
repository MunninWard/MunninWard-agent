// Command muninnward-agent monitors a machine for MuninnWard.
//
//	muninnward-agent install --org <id> --agent-id <id> --gateway wss://agent.example.com --token <install token>
//	muninnward-agent pair --gateway wss://agent.example.com
//	muninnward-agent run
//	muninnward-agent status
//	muninnward-agent uninstall [--purge]
//	muninnward-agent version
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/agent"
	"github.com/MunninWard/MunninWard-agent/internal/enroll"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/integrity"
	"github.com/MunninWard/MunninWard-agent/internal/isolation"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/response"
	"github.com/MunninWard/MunninWard-agent/internal/update"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// Set at build time by the release pipeline:
//
//	-ldflags "-X main.version=$(cat VERSION) -X main.releaseKey=<AGENT_RELEASE_PUBLIC_KEY>"
//
// releaseKey verifies update manifests; a build without it never installs updates.
var (
	version    = "0.3.0-dev"
	releaseKey = ""
)

const usage = `MuninnWard monitoring agent

Usage:
  muninnward-agent install --org ID --agent-id ID --gateway URL (--token TOKEN | --token-stdin) [--mode prod|dev] [--no-service]
      Enrol with the single-use install token from the platform and start the service.
      The token can also come from MUNINNWARD_INSTALL_TOKEN.
  muninnward-agent pair --gateway URL [--mode prod|dev] [--no-service]
      Show a pairing code to enter under "Add existing agent" in a project.
      The mode is prod unless given (or MUNINNWARD_MODE): prod only uses wss://. dev also
      allows unencrypted ws:// and is for test installations.
  muninnward-agent run
      Run in the foreground (what the service runs).
  muninnward-agent status
      Show the identity and a current measurement.
  muninnward-agent uninstall [--purge] [--code CODE]
      Remove the agent. An enrolled agent is only removed with the platform's approval: create a removal
      code for it in MuninnWard ("Remove agent") and give it here (or in MUNINNWARD_REMOVAL_CODE, or when
      asked). Running this is reported to the platform as a critical event, with or without a code.
      --purge also deletes the key, the identity and everything else the agent stored.
` + response.CLIUsage + `  muninnward-agent prepare [--removal-code CODE]
      Run by the installers before a new program file is put in place: removes an agent that is already
      installed on this machine. One without protection (older than 0.5.9) is removed at once; one with
      protection needs a removal code from MuninnWard, like uninstall does.
  muninnward-agent guard
      One pass of the guard that keeps the service running (the operating system starts it every few
      seconds; there is no reason to run it by hand).
  muninnward-agent version
`

func main() {
	// A panic in main logs its stack and exits with 1 (a failure the service manager restarts).
	defer logging.RecoverExit("main", 1)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	plat, err := currentPlatform()
	if err != nil {
		fail(fmt.Errorf("detect platform: %w", err))
	}
	store := identity.Store{Dir: plat.StateDir()}
	// Where the operating system can encrypt the key (Windows), new keys are written that way.
	if protecting, ok := plat.(platform.KeyProtecting); ok {
		store.Protector = protecting.KeyProtector()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	args := os.Args[2:]
	switch os.Args[1] {
	case "install", "enroll":
		err = install(ctx, plat, store, args, os.Args[1] == "install")
	case "pair":
		err = pair(ctx, plat, store, args)
	case "run":
		opts, optsErr := parseRunOptions(args)
		if optsErr != nil {
			err = optsErr
			break
		}
		if opts.role == "logtap" {
			runner, ok := plat.(platform.LogTapRunner)
			if !ok {
				err = errors.New("the log helper is only for macOS")
				break
			}
			err = runner.RunLogTap(ctx)
			break
		}
		if opts.role == "relay" {
			// On Windows the service manager starts the relay too.
			if runner, ok := plat.(platform.RelayRunner); ok {
				handled, serviceErr := runner.RunRelayAsService(func(ctx context.Context, output io.Writer) error {
					logging.SetOutput(output)
					return runRelay(ctx, opts)
				})
				if handled {
					err = serviceErr
					break
				}
			}
			err = runRelay(ctx, opts)
			break
		}
		binary := executablePath()
		runAgent := func(ctx context.Context, output io.Writer) error {
			agentLogger := logging.SetOutput(output)
			// A new version counts its starts and rolls back after too many; the old one picks up
			// the outcome of an update to report it.
			updateState, err := update.Startup(store.Dir, binary, version)
			if errors.Is(err, update.ErrRestart) {
				agentLogger.Warn("the update did not come up; the previous version was restored and starts next")
				return err
			}
			if err != nil {
				return fmt.Errorf("update check: %w", err)
			}
			whole := &agent.Agent{
				Store: store, Platform: plat, Logger: agentLogger, Version: version,
				ReleaseKey: releaseKey, Binary: binary, Update: updateState, SelfRemove: startSelfRemoval,
			}
			if opts.role == "core" {
				server, serverErr := startCoreServer(ctx, opts, version)
				if serverErr != nil {
					return serverErr
				}
				whole.Connector = server
				// The core has no network: the relay downloads updates for it, and the core checks them.
				whole.Fetcher = server
				whole.Resolver = server
				// The core cannot see who is at the other end of the relay: only signed frames count.
				whole.RequireSigned = true
			}
			return whole.Run(ctx)
		}
		// Windows starts services through the service control manager.
		if runner, ok := plat.(platform.ServiceRunner); ok {
			handled, serviceErr := runner.RunAsService(runAgent)
			if handled {
				err = serviceErr
				break
			}
		}
		err = runAgent(ctx, os.Stderr)
	case "status":
		err = status(ctx, plat, store)
	case "uninstall":
		err = uninstall(ctx, plat, store, args)
	case "self-remove":
		err = selfRemove(plat, store)
	case "guard":
		err = runGuard(plat, store)
	case "prepare":
		err = prepare(ctx, plat, store, args)
	case "actions":
		err = actions(plat, store, args)
	case "isolation":
		err = isolationCommand(ctx, plat, store, args)
	case "version", "--version", "-v":
		fmt.Println(version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fail(err)
	}
}

// actions is `muninnward-agent actions ...`: what this machine allows the platform to order. It
// runs on the machine as its administrator; the platform has no way to do it.
func actions(plat platform.Platform, store identity.Store, args []string) error {
	mode := identity.ModeProd
	if _, state, err := store.Load(); err == nil && state.Mode != "" {
		mode = state.Mode
	}
	hooks := response.Hooks{
		// The firewall lock of an isolated machine has to be back before the network is up at boot.
		PolicyChanged: func(policy response.Policy) error {
			locker, ok := plat.(platform.EarlyLocker)
			if !ok {
				return nil
			}
			if policy.Allows(response.PermIsolate) {
				return locker.InstallEarlyLock(executablePath())
			}
			return locker.RemoveEarlyLock()
		},
		ReleaseIsolation: func() error {
			controller, err := isolationController(plat, store)
			if err != nil {
				return err
			}
			return controller.Release(context.Background())
		},
	}
	return response.RunCLI(store.Dir, mode, args, os.Stdout, hooks)
}

// isolationController gives access to the isolation of this machine from the command line.
func isolationController(plat platform.Platform, store identity.Store) (*isolation.Controller, error) {
	capable, ok := plat.(platform.IsolationCapable)
	if !ok || capable.Network() == nil {
		return nil, errors.New("this machine cannot be isolated")
	}
	controller := &isolation.Controller{Dir: store.Dir, Network: capable.Network(), Logger: logging.Logger()}
	if err := controller.Open(); err != nil {
		return nil, err
	}
	return controller, nil
}

// isolationCommand is `muninnward-agent isolation apply`, which the early boot unit runs: it puts
// the firewall lock of an isolated machine back before the network is configured.
func isolationCommand(ctx context.Context, plat platform.Platform, store identity.Store, args []string) error {
	if len(args) != 1 || args[0] != "apply" {
		return errors.New("usage: muninnward-agent isolation apply")
	}
	controller, err := isolationController(plat, store)
	if err != nil {
		return err
	}
	controller.Resume(ctx)
	return nil
}

// executablePath is the running binary with symlinks resolved ("" when unknown: no updates).
func executablePath() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// fail is where every error of a command ends: logged once, centrally, then exit 1.
func fail(err error) {
	logging.LogError(err, "command", command())
	os.Exit(1)
}

func command() string {
	if len(os.Args) > 1 {
		return os.Args[1]
	}
	return ""
}

func readToken(flagValue string, fromStdin bool) (string, error) {
	if fromStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read the install token from stdin: %w", err)
		}
		return strings.TrimSpace(line), nil
	}
	if flagValue != "" {
		return flagValue, nil
	}
	return strings.TrimSpace(os.Getenv("MUNINNWARD_INSTALL_TOKEN")), nil
}

func install(ctx context.Context, plat platform.Platform, store identity.Store, args []string, withService bool) error {
	flags := flag.NewFlagSet("install", flag.ContinueOnError)
	org := flags.String("org", "", "organization id shown with the install command")
	agentID := flags.String("agent-id", "", "agent id shown with the install command")
	gateway := flags.String("gateway", "", "agent gateway URL, e.g. wss://agent.example.com")
	tokenFlag := flags.String("token", "", "single-use install token")
	tokenStdin := flags.Bool("token-stdin", false, "read the install token from standard input")
	noService := flags.Bool("no-service", false, "only enrol, do not install the service")
	split := flags.Bool("split", true, "install the split agent: a core without network and a relay without rights (--split=false installs the whole agent as in 0.5.9)")
	modeFlag := modeFlag(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if withService && !*noService {
		if err := requireElevated(isElevated); err != nil {
			return err
		}
	}
	if err := chooseSplit(plat, *split); err != nil {
		return err
	}
	if err := refuseToOverwrite(plat, store); err != nil {
		return err
	}
	token, err := readToken(*tokenFlag, *tokenStdin)
	if err != nil {
		return err
	}
	if *agentID == "" || *gateway == "" || token == "" {
		return errors.New("--agent-id, --gateway and an install token are required")
	}
	mode, err := identity.ParseMode(*modeFlag)
	if err != nil {
		return err
	}
	// Refused here, before the single-use token is sent anywhere.
	client, err := enroll.NewClient(*gateway, mode)
	if err != nil {
		return fmt.Errorf("gateway URL: %w", err)
	}
	warnIfDev(mode)
	key, err := identity.NewKey()
	if err != nil {
		return fmt.Errorf("create agent key: %w", err)
	}
	assigned, err := client.Enroll(ctx, protocol.EnrollRequest{
		AgentID:      *agentID,
		Token:        token,
		PublicKey:    identity.PublicKey(key),
		AgentVersion: version,
		HostInfo:     plat.HostInfo(),
	})
	if err != nil {
		return fmt.Errorf("enrol: %w", err)
	}
	// The platform decides the organization; refuse to run if it is not the one the user expected.
	if *org != "" && !strings.EqualFold(assigned.OrganizationID, *org) {
		return fmt.Errorf("the platform assigned organization %s, not %s: not installing", assigned.OrganizationID, *org)
	}
	if err := secureState(plat); err != nil {
		return fmt.Errorf("secure state directory: %w", err)
	}
	if err := identity.CheckURL(mode, assigned.ConnectURL); err != nil {
		return fmt.Errorf("the platform gave an unencrypted agent address: %w", err)
	}
	if err := store.Save(key, identity.State{Identity: assigned, EnrolledAt: time.Now().UTC(), Mode: mode}); err != nil {
		return fmt.Errorf("save identity: %w", err)
	}
	// A new installation starts from what is on the machine now.
	integrity.Forget(store.Dir)
	fmt.Printf("Enrolled agent %s in organization %s.\n", assigned.AgentID, assigned.OrganizationID)
	return startService(ctx, plat, store, withService && !*noService)
}

func pair(ctx context.Context, plat platform.Platform, store identity.Store, args []string) error {
	flags := flag.NewFlagSet("pair", flag.ContinueOnError)
	gateway := flags.String("gateway", "", "agent gateway URL, e.g. wss://agent.example.com")
	noService := flags.Bool("no-service", false, "only pair, do not install the service")
	split := flags.Bool("split", true, "install the split agent: a core without network and a relay without rights (--split=false installs the whole agent as in 0.5.9)")
	modeFlag := modeFlag(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !*noService {
		if err := requireElevated(isElevated); err != nil {
			return err
		}
	}
	if err := chooseSplit(plat, *split); err != nil {
		return err
	}
	if err := refuseToOverwrite(plat, store); err != nil {
		return err
	}
	if *gateway == "" {
		return errors.New("--gateway is required")
	}
	mode, err := identity.ParseMode(*modeFlag)
	if err != nil {
		return err
	}
	client, err := enroll.NewClient(*gateway, mode)
	if err != nil {
		return fmt.Errorf("gateway URL: %w", err)
	}
	warnIfDev(mode)
	key, err := identity.NewKey()
	if err != nil {
		return fmt.Errorf("create agent key: %w", err)
	}
	pairing, err := client.StartPairing(ctx, protocol.PairRequest{
		PublicKey:    identity.PublicKey(key),
		OS:           plat.OS(),
		AgentVersion: version,
		HostInfo:     plat.HostInfo(),
	})
	if err != nil {
		return fmt.Errorf("start pairing: %w", err)
	}
	fmt.Printf("\n  Pairing code:  %s\n\n", pairing.Code)
	fmt.Printf("In MuninnWard, open the project, choose Monitoring agents > Add existing agent and enter the code.\n")
	fmt.Printf("Waiting until %s ...\n", pairing.ExpiresAt)
	assigned, err := client.WaitForPairing(ctx, pairing)
	if err != nil {
		return fmt.Errorf("wait for pairing: %w", err)
	}
	if err := secureState(plat); err != nil {
		return fmt.Errorf("secure state directory: %w", err)
	}
	if err := identity.CheckURL(mode, assigned.ConnectURL); err != nil {
		return fmt.Errorf("the platform gave an unencrypted agent address: %w", err)
	}
	if err := store.Save(key, identity.State{Identity: assigned, EnrolledAt: time.Now().UTC(), Mode: mode}); err != nil {
		return fmt.Errorf("save identity: %w", err)
	}
	// A new installation starts from what is on the machine now.
	integrity.Forget(store.Dir)
	fmt.Printf("Paired: agent %s in organization %s.\n", assigned.AgentID, assigned.OrganizationID)
	return startService(ctx, plat, store, !*noService)
}

func status(ctx context.Context, plat platform.Platform, store identity.Store) error {
	_, state, err := store.Load()
	if err != nil {
		return fmt.Errorf("load identity: %w", err)
	}
	settled, _ := state.SettleMode()
	out := map[string]any{"identity": state.Identity, "enrolledAt": state.EnrolledAt, "mode": settled.Mode, "version": version, "stateDir": store.Dir}
	if sample, err := agent.Snapshot(ctx, plat.Collector()); err == nil {
		out["sample"] = sample
	} else {
		out["sampleError"] = err.Error()
	}
	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("encode status: %w", err)
	}
	fmt.Println(string(encoded))
	return nil
}

// modeFlag adds --mode, with MUNINNWARD_MODE as the value when the flag is not given.
func modeFlag(flags *flag.FlagSet) *string {
	return flags.String("mode", os.Getenv("MUNINNWARD_MODE"), "prod (default, wss only) or dev (allows ws)")
}

func warnIfDev(mode string) {
	if mode != identity.ModeDev {
		return
	}
	fmt.Fprintln(os.Stderr, "WARNING: development mode. The connection to the platform may be unencrypted,")
	fmt.Fprintln(os.Stderr, "         so anyone on the network can read and change what this agent sends.")
}

// secureState restricts the state directory before the key is written (where the OS needs it).
func secureState(plat platform.Platform) error {
	if securer, ok := plat.(platform.StateSecurer); ok {
		return securer.SecureStateDir()
	}
	return nil
}
