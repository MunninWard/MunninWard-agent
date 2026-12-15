package response

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
)

// CLIUsage describes the `actions` command.
const CLIUsage = `  muninnward-agent actions status
      Show which actions this machine allows the platform to order.
  muninnward-agent actions allow ACTIONS
      Allow actions (comma separated, or all): lock_account, kill_session, block_ip, isolate.
      Nothing is allowed until you do. Only an administrator on this machine can change it;
      the platform cannot.
  muninnward-agent actions deny ACTIONS
      Take actions away again (or all).
  muninnward-agent actions release-isolation
      Lift an isolation on this machine yourself (firewall lock off, network adapters up).
`

// Hooks are what the command needs from the operating system.
type Hooks struct {
	// PolicyChanged runs after the policy was changed (the early firewall lock follows "isolate").
	PolicyChanged func(Policy) error
	// ReleaseIsolation lifts the isolation on this machine.
	ReleaseIsolation func() error
}

// RunCLI runs `muninnward-agent actions ...`. mode is the agent's mode (prod or dev).
func RunCLI(dir, mode string, args []string, out io.Writer, hooks Hooks) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	switch args[0] {
	case "status":
		return printStatus(dir, mode, out)
	case "allow", "deny":
		if len(args) != 2 {
			return errors.New("name the actions, for example: actions " + args[0] + " block_ip,kill_session")
		}
		names, err := ParsePermissions(args[1])
		if err != nil {
			return err
		}
		policy, err := LoadPolicy(dir)
		if err != nil && !errors.Is(err, ErrInsecurePolicy) {
			// A damaged file is replaced by what the administrator now says.
			policy = Policy{}
		}
		if args[0] == "allow" {
			policy.Allowed = append(policy.Allowed, names...)
		} else {
			policy.Allowed = slices.DeleteFunc(policy.Allowed, func(name string) bool { return slices.Contains(names, name) })
		}
		slices.Sort(policy.Allowed)
		policy.Allowed = slices.Compact(policy.Allowed)
		if err := SavePolicy(dir, policy); err != nil {
			return err
		}
		fmt.Fprintf(out, "Allowed now: %s\n", listOrNone(policy.Allowed))
		if hooks.PolicyChanged != nil {
			if err := hooks.PolicyChanged(policy); err != nil {
				return fmt.Errorf("the setting was saved, but the machine could not be prepared: %w", err)
			}
		}
		if mode == identity.ModeDev {
			fmt.Fprintln(out, "This agent is in dev mode: it never carries out an action. Install it in prod mode to use them.")
		}
		return nil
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
		return fmt.Errorf("unknown actions command %q: use status, allow, deny or release-isolation", args[0])
	}
}

func printStatus(dir, mode string, out io.Writer) error {
	policy, err := LoadPolicy(dir)
	if err != nil {
		fmt.Fprintf(out, "Actions: none allowed (%v)\n", err)
		return nil
	}
	fmt.Fprintf(out, "Actions the platform may order: %s\n", listOrNone(policy.Allowed))
	if mode == identity.ModeDev {
		fmt.Fprintln(out, "This agent is in dev mode: it never carries out an action.")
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
