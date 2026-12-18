// Package config holds the agent settings managed from the platform. A configuration is only
// ever applied after its signature (by the platform key pinned at enrolment) verifies.
package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/logs"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

// SchemaVersion is the configuration shape this agent understands.
const SchemaVersion = 1

// ErrBadSignature means the configuration did not come from the platform.
var ErrBadSignature = errors.New("configuration signature does not verify")

type Sustained struct {
	Enabled     bool    `json:"enabled"`
	Threshold   float64 `json:"threshold"`
	DurationSec int     `json:"durationSec"`
	CooldownSec int     `json:"cooldownSec"`
}

type Optional struct {
	Enabled     bool     `json:"enabled"`
	Threshold   *float64 `json:"threshold"`
	DurationSec int      `json:"durationSec"`
	CooldownSec int      `json:"cooldownSec"`
}

type Disk struct {
	Enabled     bool     `json:"enabled"`
	Threshold   float64  `json:"threshold"`
	CooldownSec int      `json:"cooldownSec"`
	Mounts      []string `json:"mounts"`
}

type Toggle struct {
	Enabled bool `json:"enabled"`
}

// Inventory is the account inventory. Settings from before 0.5.1 do not have it.
type Inventory struct {
	Enabled     bool `json:"enabled"`
	IntervalSec int  `json:"intervalSec"`
}

// Persistence is the watch over services, scheduled jobs, autostart entries and configuration files
// (agent 0.5.6). Paths are files the administrator asks to watch in addition to the built-in list.
type Persistence struct {
	Enabled     bool     `json:"enabled"`
	IntervalSec int      `json:"intervalSec"`
	Paths       []string `json:"paths,omitempty"`
}

// Exposure is the list of listening ports and installed packages (agent 0.5.7).
type Exposure struct {
	Enabled     bool `json:"enabled"`
	IntervalSec int  `json:"intervalSec"`
}

// Posture is the security checks: firewall, disk encryption, SSH settings and so on (agent 0.5.8).
type Posture struct {
	Enabled     bool `json:"enabled"`
	IntervalSec int  `json:"intervalSec"`
}

type LogSource struct {
	Type    string `json:"type"`
	Enabled bool   `json:"enabled"`
	Target  string `json:"target,omitempty"`
}

type Config struct {
	SchemaVersion int `json:"schemaVersion"`
	Reporting     struct {
		MetricsIntervalSec   int `json:"metricsIntervalSec"`
		HeartbeatIntervalSec int `json:"heartbeatIntervalSec"`
	} `json:"reporting"`
	Logs struct {
		Enabled     bool        `json:"enabled"`
		MinSeverity string      `json:"minSeverity"`
		Sources     []LogSource `json:"sources"`
		// Profile names the profile the user chose in the platform. The agent only uses the
		// concrete fields; the name is kept so it can be shown and logged.
		Profile string `json:"profile,omitempty"`
		// Rules refine MinSeverity per kind of log line (first match wins). Agents before 0.4.0
		// ignore them.
		Rules []logs.Rule `json:"rules,omitempty"`
	} `json:"logs"`
	Monitoring struct {
		CPU         Sustained `json:"cpu"`
		Memory      Sustained `json:"memory"`
		Disk        Disk      `json:"disk"`
		DiskIO      Toggle    `json:"diskIo"`
		Network     Toggle    `json:"network"`
		Load        Optional  `json:"load"`
		Temperature Optional  `json:"temperature"`
	} `json:"monitoring"`
	Inventory   *Inventory   `json:"inventory,omitempty"`
	Persistence *Persistence `json:"persistence,omitempty"`
	Exposure    *Exposure    `json:"exposure,omitempty"`
	Posture     *Posture     `json:"posture,omitempty"`
	// Response says which orders the platform may give this machine (agents from 0.5.11). Absent:
	// all of them.
	Response *Response `json:"response,omitempty"`
}

// Response is the platform's setting of which orders this machine accepts. The names are the
// permissions of the response package (lock_account, kill_session, block_ip, isolate); unknown
// names are ignored there. CheckinMinutes is how often an isolated machine asks the platform
// whether the isolation is lifted (0: never; the response package caps it at 24 hours).
type Response struct {
	Allowed        []string `json:"allowed"`
	CheckinMinutes int      `json:"checkinMinutes"`
}

// InventorySettings says whether the accounts are collected and how often (10 s to 1 h). Without
// a setting they are, every minute.
func (c Config) InventorySettings() (bool, time.Duration) {
	if c.Inventory == nil {
		return true, time.Minute
	}
	seconds := c.Inventory.IntervalSec
	if seconds <= 0 {
		seconds = 60
	}
	return c.Inventory.Enabled, time.Duration(min(max(seconds, 10), 3600)) * time.Second
}

// PersistenceSettings says whether services, scheduled jobs, autostart entries and configuration
// files are watched, how often (1 min to 1 h) and which extra files. Without a setting they are,
// every five minutes. A path that cannot be watched is left out here and noted in the snapshot.
func (c Config) PersistenceSettings() (enabled bool, interval time.Duration, paths []string) {
	if c.Persistence == nil {
		return true, 5 * time.Minute, nil
	}
	seconds := c.Persistence.IntervalSec
	if seconds <= 0 {
		seconds = 300
	}
	return c.Persistence.Enabled, time.Duration(min(max(seconds, 60), 3600)) * time.Second, c.Persistence.Paths
}

// ExposureSettings says whether listening ports and installed packages are listed and how often
// (1 min to 1 h). Without a setting they are, every five minutes.
func (c Config) ExposureSettings() (enabled bool, interval time.Duration) {
	if c.Exposure == nil {
		return true, 5 * time.Minute
	}
	seconds := c.Exposure.IntervalSec
	if seconds <= 0 {
		seconds = 300
	}
	return c.Exposure.Enabled, time.Duration(min(max(seconds, 60), 3600)) * time.Second
}

// PostureSettings says whether the security checks run and how often (5 min to 24 h). Without a
// setting they do, every hour.
func (c Config) PostureSettings() (enabled bool, interval time.Duration) {
	if c.Posture == nil {
		return true, time.Hour
	}
	seconds := c.Posture.IntervalSec
	if seconds <= 0 {
		seconds = 3600
	}
	return c.Posture.Enabled, time.Duration(min(max(seconds, 300), 86400)) * time.Second
}

// MetricsInterval is how often performance values are collected (at least 10 s).
func (c Config) MetricsInterval() time.Duration {
	return time.Duration(max(c.Reporting.MetricsIntervalSec, 10)) * time.Second
}

// Default is used until the first configuration from the platform arrives.
func Default() Config {
	var c Config
	c.SchemaVersion = SchemaVersion
	c.Reporting.MetricsIntervalSec = 30
	c.Reporting.HeartbeatIntervalSec = 30
	c.Monitoring.CPU = Sustained{Enabled: true, Threshold: 90, DurationSec: 60, CooldownSec: 900}
	c.Monitoring.Memory = Sustained{Enabled: true, Threshold: 90, DurationSec: 60, CooldownSec: 900}
	c.Monitoring.Disk = Disk{Enabled: true, Threshold: 95, CooldownSec: 3600}
	return c
}

// Signed is a configuration exactly as received, with its version and signature.
type Signed struct {
	Version   int             `json:"version"`
	Raw       json.RawMessage `json:"config"`
	Signature string          `json:"signature"`
}

// Verify checks the platform's signature and decodes the configuration.
func Verify(signingKey, agentID string, signed Signed) (Config, error) {
	key, err := base64.RawURLEncoding.DecodeString(signingKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return Config{}, errors.New("pinned configuration key is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil {
		return Config{}, ErrBadSignature
	}
	text, err := protocol.ConfigSignaturePayload(agentID, signed.Version, signed.Raw)
	if err != nil {
		return Config{}, fmt.Errorf("canonical configuration: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(key), []byte(text), signature) {
		return Config{}, ErrBadSignature
	}
	var cfg Config
	if err := json.Unmarshal(signed.Raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode configuration: %w", err)
	}
	if cfg.SchemaVersion != SchemaVersion {
		return Config{}, fmt.Errorf("configuration schema %d is not supported by this agent version", cfg.SchemaVersion)
	}
	// The filter is verified here, on the machine: an invalid one is refused as a whole.
	if cfg.Logs.Enabled {
		if err := logs.ValidateRules(cfg.Logs.MinSeverity, cfg.Logs.Rules); err != nil {
			return Config{}, fmt.Errorf("log settings: %w", err)
		}
	}
	return cfg, nil
}
