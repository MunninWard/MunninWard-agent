package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/integrity"
	"github.com/MunninWard/MunninWard-agent/internal/release"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// protectedFrom is the first version of the agent that cannot be removed or overwritten without the
// platform's approval (the guard, the lock and the removal codes).
const protectedFrom = "0.5.9"

// existing is what an installation that is already on the machine looks like.
type existing struct {
	// Enrolled: there is an identity (or what is left of one).
	Enrolled bool
	// Service: the service is registered.
	Service bool
	// Guard: the guard's job is installed. Only an agent with protection installs it.
	Guard bool
	// Locked: the lock on the service is in place.
	Locked bool
	// Version is the version recorded by the agent's integrity check ("" when unknown).
	Version string
}

func (e existing) present() bool { return e.Enrolled || e.Service || e.Guard }

// protected says whether the installation is one that needs the platform's approval to be removed.
// Any one sign is enough: the guard and the lock only exist where the agent put them, and a version
// from 0.5.9 on is protected whatever was done to the rest.
func (e existing) protected() bool {
	if e.Guard || e.Locked {
		return true
	}
	return versionIsProtected(e.Version)
}

func versionIsProtected(version string) bool {
	if version == "" {
		return false
	}
	if _, err := release.ParseVersion(version); err != nil {
		return false
	}
	return version == protectedFrom || release.Newer(version, protectedFrom)
}

// inspectExisting looks at what is installed now, without changing anything.
func inspectExisting(plat platform.Platform, store identity.Store) existing {
	var found existing
	if _, _, err := store.Load(); !errors.Is(err, identity.ErrNotEnrolled) {
		found.Enrolled = true
	}
	if guarded, ok := plat.(platform.Guarded); ok {
		keeper := guarded.Keeper()
		if state, err := keeper.State(); err == nil {
			found.Service = state.Present
		}
		if job, err := keeper.GuardState(); err == nil {
			found.Guard = job.Installed
		}
	}
	if lockable, ok := plat.(platform.Lockable); ok {
		if locked, err := lockable.Locked(); err == nil {
			found.Locked = locked
		}
	}
	found.Version = integrity.RecordedVersion(store)
	return found
}

// refuseToOverwrite stops an enrolment or pairing on a machine that already has an agent: the new
// identity would replace the old one, and a protected agent must not be replaced by anyone who only
// has an install token. The installers run prepare first, which removes it with the platform's approval.
func refuseToOverwrite(plat platform.Platform, store identity.Store) error {
	if !inspectExisting(plat, store).present() {
		return nil
	}
	return errors.New("an agent is already installed on this machine. Use the installation command from MuninnWard, which removes it first (with a removal code when it is protected), or remove it with: muninnward-agent uninstall --purge")
}

// prepare removes an agent that is already installed, before the installer puts a new program file
// in place. An agent from before 0.5.9 has no protection and cannot be asked: it is removed at once.
// A protected one goes through the same approval as uninstall, with a removal code from the platform.
func prepare(ctx context.Context, plat platform.Platform, store identity.Store, args []string) error {
	flags := flag.NewFlagSet("prepare", flag.ContinueOnError)
	codeFlag := flags.String("removal-code", os.Getenv("MUNINNWARD_REMOVAL_CODE"), "removal code created in MuninnWard")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := requireElevated(isElevated); err != nil {
		return err
	}
	found := inspectExisting(plat, store)
	if !found.present() {
		return nil
	}
	if found.protected() {
		fmt.Println("An agent with protection is installed on this machine. It is removed first, with the platform's approval.")
		return removeWithApproval(ctx, plat, store, true, strings.TrimSpace(*codeFlag))
	}
	if found.Version != "" {
		fmt.Printf("An agent without protection (version %s) is installed on this machine. It is removed first.\n", found.Version)
	} else {
		fmt.Println("An agent without protection is installed on this machine. It is removed first.")
	}
	return perform(plat, store, true)
}
