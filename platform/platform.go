// Package platform is what an operating system must provide to run the agent. Each OS lives in
// its own package (linux, windows, mac); adding an OS means implementing Platform there and
// returning it from a build-tagged Current().
package platform

import (
	"context"
	"errors"
	"io"

	"github.com/MunninWard/MunninWard-agent/internal/config"
	"github.com/MunninWard/MunninWard-agent/internal/exposure"
	"github.com/MunninWard/MunninWard-agent/internal/guard"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/integrity"
	"github.com/MunninWard/MunninWard-agent/internal/inventory"
	"github.com/MunninWard/MunninWard-agent/internal/isolation"
	"github.com/MunninWard/MunninWard-agent/internal/logs"
	"github.com/MunninWard/MunninWard-agent/internal/metrics"
	"github.com/MunninWard/MunninWard-agent/internal/posture"
	"github.com/MunninWard/MunninWard-agent/internal/response"
	"github.com/MunninWard/MunninWard-agent/internal/watch"
)

// ErrNotSupported is returned for features an OS implementation does not have yet.
var ErrNotSupported = errors.New("not supported on this operating system yet")

// ServiceName is the name of the background service on every OS.
const ServiceName = "muninnward-agent"

type Platform interface {
	// OS is the platform's name in the agent protocol: linux, windows or macos.
	OS() string
	// StateDir holds the key, identity, cached configuration and buffer.
	StateDir() string
	// Collector measures the machine.
	Collector() metrics.Collector
	// HostInfo describes the machine for the platform (host name, OS release, ...).
	HostInfo() map[string]any
	// LogSource builds a configured log source (ErrNotSupported for types the OS lacks).
	// minSeverity lets sources skip lines early; state keeps their read positions.
	LogSource(spec config.LogSource, minSeverity string, state *logs.StateStore) (logs.Source, error)
	// InstallService registers the agent binary as a service that starts at boot, runs without
	// a logged-in user and is restarted when it crashes, then starts it.
	InstallService(binary string) error
	// UninstallService stops and removes the service.
	UninstallService() error
}

// ServiceRunner is implemented where the service manager starts the agent in its own way
// (Windows services). RunAsService returns false when the process was not started as a service;
// otherwise it runs the agent until the service is stopped, with logs going to logs.
type ServiceRunner interface {
	RunAsService(run func(ctx context.Context, logs io.Writer) error) (bool, error)
}

// RelayRunner is implemented where the relay of the split agent is a service of its own (Windows).
type RelayRunner interface {
	RunRelayAsService(run func(ctx context.Context, logs io.Writer) error) (bool, error)
}

// LogTapRunner is implemented where the split agent needs a helper outside the core's sandbox to read the system log (macOS).
type LogTapRunner interface {
	RunLogTap(ctx context.Context) error
}

// StateSecurer restricts the state directory before the key is written to it (Windows ACLs;
// Unix uses file modes).
type StateSecurer interface {
	SecureStateDir() error
}

// KeyProtecting is implemented where the operating system can encrypt the agent's key (Windows).
type KeyProtecting interface {
	KeyProtector() identity.Protector
}

// IntegrityProber is implemented where the agent can follow its service definition (the systemd
// unit, the launchd job, the Windows service) and the permissions around its key.
type IntegrityProber interface {
	IntegrityProbe() integrity.Probe
}

// Guarded is implemented where the agent runs with a guard: a second job that starts the agent again
// when somebody stops, disables or removes its service without the platform's approval.
type Guarded interface {
	Keeper() guard.Keeper
}

// Lockable is implemented where the agent can make its service, and the guard's job, hard to stop,
// change or remove (a systemd unit that refuses a stop and cannot be written to, a service ACL, an
// immutable launchd plist). Whoever is administrator can still undo it, but not unnoticed: the
// agent reports a lock that was lifted and puts it back. ErrNotSupported where the system cannot.
type Lockable interface {
	// Lock puts the lock in place.
	Lock() error
	// Unlock lifts it (before the platform-approved removal, and before the service is installed again).
	Unlock() error
	// Locked says whether the lock is in place.
	Locked() (bool, error)
}

// Splittable is implemented where the agent can run as two programs (agent 0.5.10): the core, which has the key and
// the rights but no network, and the relay, which has the connection to the platform and nothing else. See
// docs/agent-split-plan.md.
type Splittable interface {
	// UseSplit makes the next InstallService install the split agent.
	UseSplit(on bool)
	// Split says whether this machine runs the split agent (it stays so until the agent is removed).
	Split() bool
	// RelayState reports on the relay's service.
	RelayState() (guard.ServiceState, error)
	// StartRelay starts the relay's service again.
	StartRelay() error
}

// ShutdownReporter is implemented where the agent can tell that the machine is going down.
type ShutdownReporter interface {
	ShuttingDown() bool
}

// ErrSystemShutdown is the cause of the context the service runner cancels when the machine is
// shutting down (Windows tells a shutdown from a stop of the service).
var ErrSystemShutdown = errors.New("the system is shutting down")

// ResponseCapable is implemented where the agent can carry out the platform's orders (lock an
// account, end a session, block an address). Where it is not, every order is refused.
type ResponseCapable interface {
	Responder() response.Responder
}

// IsolationCapable is implemented where the agent can cut the machine off from the network.
type IsolationCapable interface {
	// Network returns nil where it cannot.
	Network() isolation.Network
}

// EarlyLocker is implemented where the firewall lock of an isolated machine must be put back
// before the agent starts at boot. The agent installs it while the platform allows isolation (the "isolate" order in its settings) and removes it when it does not.
type EarlyLocker interface {
	InstallEarlyLock(binary string) error
	RemoveEarlyLock() error
}

// PersistenceLister is implemented where the agent can list what persists on the machine: services,
// scheduled jobs, autostart entries and the configuration files that matter. extraPaths are the
// files the administrator asked to watch; the caller adds them, so a platform may ignore them.
type PersistenceLister interface {
	Persistence(ctx context.Context) (watch.Snapshot, error)
}

// ExposureLister is implemented where the agent can list the listening ports and the installed
// packages (agent 0.5.7).
type ExposureLister interface {
	Exposure(ctx context.Context) (exposure.Snapshot, error)
}

// PostureChecker is implemented where the agent can check how well the machine is hardened (agent
// 0.5.8). It only reads: it never changes a setting.
type PostureChecker interface {
	Posture(ctx context.Context) (posture.Snapshot, error)
}

// AccountLister is implemented where the agent can list the machine's user accounts.
type AccountLister interface {
	Accounts(ctx context.Context) (inventory.Snapshot, error)
}
