// Package guard keeps the agent running. A second, tiny job on the machine (a systemd timer, a
// scheduled task, a launchd job) runs `muninnward-agent guard` every few seconds. If the agent's
// service is stopped, disabled or gone and the platform has not approved that, the guard starts it
// again and leaves a note, which the agent turns into a critical event as soon as it is up.
//
// The agent watches the guard in return: when the guard's job is missing or stopped, the agent puts
// it back and reports it. Nobody who is only administrator on the machine can switch the agent off
// quietly without the platform's approval (see package removal); they can only make it noisy.
package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/removal"
)

// Files in the state directory.
const (
	// LastStopFile is written by the agent as it stops and says why.
	LastStopFile = "last-stop.json"
	// MarkerFile is written by the guard when it had to intervene; the agent reports and removes it.
	MarkerFile = "stopped-unauthorized.json"
)

// How the guard found the service.
const (
	HowStopped  = "stopped"  // the service was not running
	HowDisabled = "disabled" // the service was running or stopped, but would not start at boot
	HowRemoved  = "removed"  // the service definition was gone
)

// An agent that stopped for one of these reasons less than this long ago is not "stopped without
// the platform's approval": an update restarts it, the machine going down stops it.
const legitStopGrace = 5 * time.Minute

// ServiceState is what the guard needs to know about the agent's service.
type ServiceState struct {
	// Present: the service definition exists (the unit file, the Windows service, the launchd job).
	Present bool
	// Running: the process is up (or being started by the service manager's own restart).
	Running bool
	// Enabled: the service starts at boot and can be started (not disabled or masked).
	Enabled bool
}

// Service is the agent's service as the operating system sees it.
type Service interface {
	State() (ServiceState, error)
	// Start enables the service where it was disabled, and starts it.
	Start() error
	// Repair registers the service and the guard again for binary after the definition was removed.
	Repair(binary string) error
}

// JobState is the state of the guard's own job.
type JobState struct {
	Installed bool
	// Active: the job will run (the timer is running, the task is enabled, the job is loaded).
	Active bool
}

// Keeper is implemented by an operating system that can run a guard.
type Keeper interface {
	Service
	// GuardState reports on the guard's own job.
	GuardState() (JobState, error)
	// InstallGuard creates (or repairs) the guard's job for binary and starts it.
	InstallGuard(binary string) error
	// RemoveGuard removes the guard's job.
	RemoveGuard() error
}

// RelayKeeper is implemented where the agent runs split: the guard keeps the relay running too. A relay that is
// down is not an unauthorized stop of the agent (the agent still runs); it is started again, and the agent
// reports it.
type RelayKeeper interface {
	// RelayState says whether this is a split agent (Present) and whether the relay runs.
	RelayState() (ServiceState, error)
	StartRelay() error
}

// Marker is what the guard leaves when it had to start the agent again.
type Marker struct {
	How     string    `json:"how"`
	Detail  string    `json:"detail,omitempty"`
	FirstAt time.Time `json:"firstAt"`
	LastAt  time.Time `json:"lastAt"`
	Count   int       `json:"count"`
}

// LastStop is what the agent writes as it stops.
type LastStop struct {
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// Outcome says what a pass of the guard did.
type Outcome struct {
	// Action is what was done: nothing, started, enabled, repaired, or skipped.
	Action string
	// Alarm: the guard left a note, because nobody approved the stop.
	Alarm bool
}

// Pass is one run of the guard.
func Pass(store identity.Store, svc Service, binary string, now time.Time) (Outcome, error) {
	key, state, err := store.Load()
	if err != nil {
		// Without an identity there is nothing to keep running (not installed yet, or removed).
		if errors.Is(err, identity.ErrNotEnrolled) {
			return Outcome{Action: "skipped"}, nil
		}
		return Outcome{}, fmt.Errorf("read the agent's identity: %w", err)
	}
	who := removal.Identity{AgentID: state.AgentID, PublicKey: identity.PublicKey(key), SigningKey: state.ConfigSigningKey}
	if removal.Approved(store.Dir, who, now) {
		return Outcome{Action: "skipped"}, nil
	}
	current, err := svc.State()
	if err != nil {
		return Outcome{}, fmt.Errorf("read the state of the service: %w", err)
	}
	if current.Present && current.Running && current.Enabled {
		return keepRelay(svc), nil
	}
	switch {
	case !current.Present:
		if err := RecordMarker(store.Dir, HowRemoved, "the service definition was removed", now); err != nil {
			return Outcome{}, err
		}
		if err := svc.Repair(binary); err != nil {
			return Outcome{Alarm: true}, fmt.Errorf("register the service again: %w", err)
		}
		return Outcome{Action: "repaired", Alarm: true}, nil
	case current.Running:
		if err := RecordMarker(store.Dir, HowDisabled, "the service was set not to start", now); err != nil {
			return Outcome{}, err
		}
		if err := svc.Start(); err != nil {
			return Outcome{Alarm: true}, fmt.Errorf("enable the service: %w", err)
		}
		return Outcome{Action: "enabled", Alarm: true}, nil
	}
	alarm := !LegitStop(store.Dir, now)
	if alarm {
		how, detail := HowStopped, "the service was not running"
		if !current.Enabled {
			how, detail = HowDisabled, "the service was stopped and set not to start"
		}
		if err := RecordMarker(store.Dir, how, detail, now); err != nil {
			return Outcome{}, err
		}
	}
	if err := svc.Start(); err != nil {
		return Outcome{Alarm: alarm}, fmt.Errorf("start the service: %w", err)
	}
	return Outcome{Action: "started", Alarm: alarm}, nil
}

// keepRelay starts the relay again where the agent runs split and the relay is not running.
func keepRelay(svc Service) Outcome {
	relay, ok := svc.(RelayKeeper)
	if !ok {
		return Outcome{}
	}
	state, err := relay.RelayState()
	if err != nil || !state.Present || (state.Running && state.Enabled) {
		return Outcome{}
	}
	if err := relay.StartRelay(); err != nil {
		return Outcome{}
	}
	return Outcome{Action: "relay started"}
}

// LegitStop says whether the agent stopped itself for a reason that needs no alarm a short time ago.
func LegitStop(dir string, now time.Time) bool {
	var stop LastStop
	if err := read(dir, LastStopFile, &stop); err != nil {
		return false
	}
	if stop.At.After(now.Add(time.Minute)) || now.Sub(stop.At) > legitStopGrace {
		return false
	}
	switch stop.Reason {
	case "update", "system_shutdown", "removal":
		return true
	}
	return false
}

// WriteLastStop records why the agent stops.
func WriteLastStop(dir, reason string, at time.Time) error {
	return write(dir, LastStopFile, LastStop{Reason: reason, At: at.UTC()})
}

// ClearLastStop forgets the last stop (the agent is up again).
func ClearLastStop(dir string) {
	_ = os.Remove(filepath.Join(dir, LastStopFile))
}

// RecordMarker leaves the note for the agent; a note that is still there is counted up.
func RecordMarker(dir, how, detail string, now time.Time) error {
	marker := Marker{How: how, Detail: detail, FirstAt: now.UTC(), LastAt: now.UTC(), Count: 1}
	var earlier Marker
	if err := read(dir, MarkerFile, &earlier); err == nil && earlier.Count > 0 {
		marker.FirstAt = earlier.FirstAt
		marker.Count = earlier.Count + 1
	}
	return write(dir, MarkerFile, marker)
}

// TakeMarker returns the guard's note and removes it; ok is false when there is none.
func TakeMarker(dir string) (marker Marker, ok bool, err error) {
	path := filepath.Join(dir, MarkerFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Marker{}, false, nil
		}
		return Marker{}, false, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Marker{}, false, err
	}
	if err := json.Unmarshal(raw, &marker); err != nil {
		return Marker{}, false, fmt.Errorf("read the guard's note: %w", err)
	}
	return marker, true, nil
}

func read(dir, name string, into any) error {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// write replaces the file atomically; only the account the agent runs as can read it.
func write(dir, name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(raw)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp.Name())
		return errors.Join(werr, cerr)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}
