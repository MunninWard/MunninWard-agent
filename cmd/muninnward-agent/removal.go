package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/removal"
	"github.com/MunninWard/MunninWard-agent/internal/response"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// How long the command waits for the running agent to pick up a request, and for the platform's answer.
var (
	pickUpTimeout = 10 * time.Second
	answerTimeout = 90 * time.Second
)

// uninstall removes the agent. An enrolled agent needs the platform's approval first: nobody can
// remove it just by being administrator on the machine.
func uninstall(ctx context.Context, plat platform.Platform, store identity.Store, args []string) error {
	flags := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := flags.Bool("purge", false, "also delete the key and identity")
	codeFlag := flags.String("code", os.Getenv("MUNINNWARD_REMOVAL_CODE"), "removal code created in MuninnWard")
	if err := flags.Parse(args); err != nil {
		return err
	}
	return removeWithApproval(ctx, plat, store, *purge, strings.TrimSpace(*codeFlag))
}

// removeWithApproval removes the agent after the platform approved it with the code (asked for on the
// terminal when it is empty). An agent that was never enrolled has nobody to ask.
func removeWithApproval(ctx context.Context, plat platform.Platform, store identity.Store, purge bool, code string) error {
	key, state, err := store.Load()
	switch {
	case errors.Is(err, identity.ErrNotEnrolled):
		// Never enrolled, or already removed: nothing to ask the platform.
	case err != nil:
		return fmt.Errorf("read the agent's identity: %w", err)
	default:
		who := removal.Identity{AgentID: state.AgentID, PublicKey: identity.PublicKey(key), SigningKey: state.ConfigSigningKey}
		if code == "" {
			// The running agent is told before anybody is asked for the code: whoever sees the prompt and
			// gives up (Ctrl-C, closed terminal) has already been reported as a critical event.
			announceAttempt(ctx, store, purge)
			code = askForCode(ctx)
		}
		if err := askPlatform(ctx, store, who, purge, code); err != nil {
			return err
		}
	}
	return perform(plat, store, purge)
}

// announceAttempt hands the running agent an attempt without a code, so it is reported at once.
// What it answers does not matter: the attempt is what counts.
func announceAttempt(ctx context.Context, store identity.Store, purge bool) {
	if err := logging.Catch("announce removal attempt", func() error {
		request := removal.Request{ID: removal.NewRequestID(), Purge: purge, At: time.Now().UTC(), Origin: removal.CaptureOrigin()}
		if err := removal.WriteRequest(store.Dir, request); err != nil {
			return fmt.Errorf("hand the attempt to the agent: %w", err)
		}
		waitUntilTaken(ctx, store)
		return nil
	}); err != nil {
		logging.LogError(err)
	}
}

// askForCode asks on the terminal (stderr, so the answer is not mixed into piped output). An
// installer that is piped into a shell has no standard input to read from: the terminal itself is used.
//
// The read happens beside the wait for ctx: Ctrl-C (or a stop signal) ends the prompt at once instead of
// waiting for a line that nobody types. An empty answer is then an attempt without a code.
func askForCode(ctx context.Context) string {
	fmt.Fprint(os.Stderr, "Removal code (created in MuninnWard under \"Remove agent\"): ")
	input := io.Reader(os.Stdin)
	if tty, err := os.Open(terminalDevice); err == nil {
		defer tty.Close()
		input = tty
	}
	answer := make(chan string, 1)
	go func() {
		defer logging.Recover("read the removal code")
		line, _ := bufio.NewReader(input).ReadString('\n')
		answer <- strings.TrimSpace(line)
	}()
	select {
	case line := <-answer:
		return line
	case <-ctx.Done():
		fmt.Fprintln(os.Stderr)
		return ""
	}
}

// askPlatform hands the request to the running agent and waits for the platform's proof. The agent
// records the attempt as a critical event the moment it picks the request up.
func askPlatform(ctx context.Context, store identity.Store, who removal.Identity, purge bool, code string) error {
	removal.Clear(store.Dir)
	request := removal.Request{ID: removal.NewRequestID(), Code: code, Purge: purge, At: time.Now().UTC(), Origin: removal.CaptureOrigin()}
	if err := removal.WriteRequest(store.Dir, request); err != nil {
		return fmt.Errorf("hand the request to the agent: %w", err)
	}
	// The approval stays when the platform gave it: the running agent has to see it while the service is
	// stopped, or the stop would count as one nobody approved (perform clears it afterwards).
	approved := false
	defer func() {
		if approved {
			removal.ClearRequest(store.Dir)
			return
		}
		removal.Clear(store.Dir)
	}()
	if code == "" {
		waitUntilTaken(ctx, store)
		return errors.New("a removal code is required. This attempt was reported to the platform. Create a code in MuninnWard (Remove agent) and run the command again")
	}
	fmt.Println("Asking the platform to check the code...")
	deadline := time.NewTimer(answerTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(300 * time.Millisecond)
	defer tick.Stop()
	for {
		if denial, ok, _ := removal.ReadDenial(store.Dir); ok && denial.RequestID == request.ID {
			return denialError(denial)
		}
		if approval, ok, err := removal.ReadApproval(store.Dir); err == nil && ok {
			if err := removal.VerifyApproval(approval, who, request.ID, time.Now()); err != nil {
				return fmt.Errorf("the approval does not verify, nothing is removed: %w", err)
			}
			fmt.Println("The platform approved the removal.")
			approved = true
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("the platform did not answer. The agent has to be running and connected to the platform to approve a removal")
		case <-tick.C:
		}
	}
}

// waitUntilTaken gives the running agent a moment to record the attempt.
func waitUntilTaken(ctx context.Context, store identity.Store) {
	deadline := time.NewTimer(pickUpTimeout)
	defer deadline.Stop()
	for {
		if _, err := os.Stat(store.Dir + string(os.PathSeparator) + removal.RequestFile); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			fmt.Fprintln(os.Stderr, "WARNING: the agent service did not pick up the request. Is it running?")
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func denialError(denial removal.Denial) error {
	switch denial.Code {
	case "invalid":
		if denial.AttemptsLeft <= 0 {
			return errors.New("that is not a removal code: it is eight letters and digits like K7QM-4XPD")
		}
		return fmt.Errorf("the removal code is wrong (%d attempts left)", denial.AttemptsLeft)
	case "expired":
		return errors.New("the removal code has expired: create a new one in MuninnWard")
	case "locked":
		return errors.New("the removal code is locked after too many wrong attempts: create a new one in MuninnWard")
	case "none":
		return errors.New("no removal code has been created for this agent: create one in MuninnWard (Remove agent)")
	case "unavailable":
		return errors.New("the platform could not check the code just now: try again in a minute")
	case "unsupported":
		return errors.New("the platform cannot check removal codes: it has to be updated first")
	case "no_code":
		return errors.New("a removal code is required")
	}
	return fmt.Errorf("the removal was refused (%s)", denial.Code)
}

// selfRemove is what runs after the platform revoked the agent: it removes the agent, outside the
// service it removes, once the signed revoked message verifies again.
func selfRemove(plat platform.Platform, store identity.Store) error {
	approval, ok, err := removal.ReadApproval(store.Dir)
	if err != nil {
		return err
	}
	if !ok || approval.Kind != removal.KindRevoked {
		return errors.New("there is no revoked message to act on")
	}
	key, state, err := store.Load()
	if err != nil {
		return fmt.Errorf("read the agent's identity: %w", err)
	}
	who := removal.Identity{AgentID: state.AgentID, PublicKey: identity.PublicKey(key), SigningKey: state.ConfigSigningKey}
	if err := removal.VerifyApproval(approval, who, "", time.Now()); err != nil {
		return fmt.Errorf("the revoked message does not verify, nothing is removed: %w", err)
	}
	return perform(plat, store, true)
}

// perform removes the service and, with purge, everything the agent stored.
func perform(plat platform.Platform, store identity.Store, purge bool) error {
	if purge {
		// The list of blocked addresses goes with the data, so the blocks go first.
		if capable, ok := plat.(platform.ResponseCapable); ok {
			if err := response.LiftAllBlocks(context.Background(), store.Dir, capable.Responder()); err != nil {
				fmt.Fprintln(os.Stderr, "WARNING: "+err.Error()+"; check the firewall on this machine.")
			}
		}
	}
	if err := plat.UninstallService(); err != nil && !errors.Is(err, platform.ErrNotSupported) {
		return fmt.Errorf("uninstall service: %w", err)
	}
	if purge {
		if err := store.Purge(); err != nil {
			return fmt.Errorf("remove the agent's data: %w", err)
		}
		return nil
	}
	removal.Clear(store.Dir)
	return nil
}
