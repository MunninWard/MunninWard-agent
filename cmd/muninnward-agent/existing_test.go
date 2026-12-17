package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/guard"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/integrity"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/platform"
)

// fakeMachine is a platform that only knows what the inspection asks about.
type fakeMachine struct {
	platform.Platform
	service guard.ServiceState
	job     guard.JobState
	locked  bool
}

func (f *fakeMachine) Keeper() guard.Keeper  { return fakeKeeper{f} }
func (f *fakeMachine) Locked() (bool, error) { return f.locked, nil }
func (f *fakeMachine) Lock() error           { return nil }
func (f *fakeMachine) Unlock() error         { return nil }

type fakeKeeper struct{ m *fakeMachine }

func (k fakeKeeper) State() (guard.ServiceState, error)  { return k.m.service, nil }
func (k fakeKeeper) Start() error                        { return nil }
func (k fakeKeeper) Repair(string) error                 { return nil }
func (k fakeKeeper) GuardState() (guard.JobState, error) { return k.m.job, nil }
func (k fakeKeeper) InstallGuard(string) error           { return nil }
func (k fakeKeeper) RemoveGuard() error                  { return nil }

func enrolled(t *testing.T) identity.Store {
	t.Helper()
	store := identity.Store{Dir: t.TempDir()}
	key, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	state := identity.State{
		Identity:   protocol.Identity{AgentID: "agent-1", OrganizationID: "org-1", ProjectID: "project-1", ConnectURL: "wss://agent.example.com/connect", ConfigSigningKey: "c2lnbmluZy1rZXk=", ProtocolVersion: 1},
		EnrolledAt: time.Now().UTC(),
		Mode:       identity.ModeProd,
	}
	if err := store.Save(key, state); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestAnAgentIsProtectedFromTheGuardTheLockOrTheVersion(t *testing.T) {
	cases := map[string]struct {
		found existing
		want  bool
	}{
		"nothing":              {existing{}, false},
		"an old agent":         {existing{Enrolled: true, Service: true, Version: "0.5.8"}, false},
		"an unknown version":   {existing{Enrolled: true, Service: true}, false},
		"a development build":  {existing{Enrolled: true, Version: "dev"}, false},
		"the guard is there":   {existing{Enrolled: true, Service: true, Guard: true, Version: "0.5.8"}, true},
		"the lock is there":    {existing{Enrolled: true, Service: true, Locked: true}, true},
		"the first protected":  {existing{Enrolled: true, Version: "0.5.9"}, true},
		"a later version":      {existing{Enrolled: true, Version: "0.5.10"}, true},
		"a much later version": {existing{Enrolled: true, Version: "0.6.0"}, true},
		"the one before it":    {existing{Enrolled: true, Version: "0.5.8"}, false},
	}
	for name, c := range cases {
		if got := c.found.protected(); got != c.want {
			t.Errorf("%s: protected = %v, want %v", name, got, c.want)
		}
	}
}

func TestInspectionSeesWhatIsInstalled(t *testing.T) {
	empty := identity.Store{Dir: t.TempDir()}
	if found := inspectExisting(&fakeMachine{}, empty); found.present() {
		t.Fatalf("an empty machine looks installed: %+v", found)
	}
	machine := &fakeMachine{service: guard.ServiceState{Present: true, Running: true}, job: guard.JobState{Installed: true, Active: true}, locked: true}
	store := enrolled(t)
	if err := store.WriteFile(integrity.BaselineFile, []byte(`{"version":"0.5.9","hashes":{}}`)); err != nil {
		t.Fatal(err)
	}
	found := inspectExisting(machine, store)
	if !found.Enrolled || !found.Service || !found.Guard || !found.Locked || found.Version != "0.5.9" || !found.protected() {
		t.Fatalf("what is installed was not seen: %+v", found)
	}
}

func TestAnEnrolmentDoesNotOverwriteAnAgentThatIsAlreadyThere(t *testing.T) {
	store := enrolled(t)
	for name, args := range map[string][]string{
		"install": {"--agent-id", "agent-1", "--gateway", "wss://agent.example.com", "--token", "x", "--no-service"},
		"pair":    {"--gateway", "wss://agent.example.com", "--no-service"},
	} {
		var err error
		if name == "install" {
			err = install(context.Background(), &fakeMachine{}, store, args, true)
		} else {
			err = pair(context.Background(), &fakeMachine{}, store, args)
		}
		if err == nil || !strings.Contains(err.Error(), "already installed") {
			t.Errorf("%s over an existing agent: %v", name, err)
		}
		if _, _, err := store.Load(); err != nil {
			t.Errorf("%s changed the identity that was there: %v", name, err)
		}
	}
}

func TestVersionsFromTheFirstProtectedOnAreProtected(t *testing.T) {
	for version, want := range map[string]bool{"": false, "garbage": false, "0.5.8": false, "0.5.9": true, "0.5.10": true, "0.6.0": true, "1.0.0": true} {
		if got := versionIsProtected(version); got != want {
			t.Errorf("%q: %v, want %v", version, got, want)
		}
	}
}
