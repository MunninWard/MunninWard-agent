package response

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
)

// CLIUsage describes the `actions` command.
const CLIUsage = `  muninnward-agent actions status
      Show which actions the platform may order on this machine. They are set in the platform
      (under Response in the agent's settings) and cannot be set on the machine.
  muninnward-agent actions release-isolation
      Lift an isolation on this machine yourself (firewall lock off, network adapters up).
`

// Hooks are what the command needs from the operating system and the agent.
type Hooks struct {
	// Current is the policy of the last verified configuration from the platform; found is false
	// when there is none yet.
	Current func() (policy Policy, found bool, err error)
	// ReleaseIsolation lifts the isolation on this machine.
	ReleaseIsolation func() error
}

// ErrSetInPlatform is the answer to a command that tried to change the actions on the machine.
var ErrSetInPlatform = errors.New("which actions the platform may order is set in the platform, under Response in the agent's settings; it cannot be set on the machine")

// RunCLI runs `muninnward-agent actions ...`. mode is the agent's mode (prod or dev).
func RunCLI(mode string, args []string, out io.Writer, hooks Hooks) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	switch args[0] {
	case "status":
		return printStatus(mode, out, hooks)
	case "allow", "deny":
		return ErrSetInPlatform
	case "release-isolation":
		if hooks.ReleaseIsolation == nil {
			return errors.New("this machine cannot be isolated")
		}
		if err := hooks.ReleaseIsolation(); err != nil {
			return err
		}
		fmt.Fprintln(out, "The isolation is lifted: the firewall lock is removed and the network adapters are brought up.")
		return nil
	default:
		return fmt.Errorf("unknown actions command %q: use status or release-isolation", args[0])
	}
}

func printStatus(mode string, out io.Writer, hooks Hooks) error {
	policy := AllowAll()
	if hooks.Current != nil {
		current, found, err := hooks.Current()
		if err != nil {
			fmt.Fprintf(out, "The configuration from the platform cannot be read (%v): every action is allowed until a verified one arrives.\n", err)
		} else if found {
			policy = current
		} else {
			fmt.Fprintln(out, "No configuration from the platform yet: every action is allowed until one arrives.")
		}
	}
	fmt.Fprintf(out, "Actions the platform may order (set in the platform): %s\n", listOrNone(policy.Allowed))
	if mode == identity.ModeDev {
		fmt.Fprintln(out, "This agent is in dev mode (for test installations): it carries out orders over a connection that may be unencrypted.")
	}
	if policy.Checkin() > 0 {
		fmt.Fprintf(out, "While isolated it asks the platform every %s whether the isolation is lifted.\n", policy.Checkin().Round(time.Minute))
	}
	return nil
}

func listOrNone(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}
