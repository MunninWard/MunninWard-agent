package posture

import (
	"context"
	"strings"
)

// The programs the macOS checks run, always by their full path.
const (
	defaultsTool  = "/usr/bin/defaults"
	firewallTool  = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	fdesetupTool  = "/usr/bin/fdesetup"
	spctlTool     = "/usr/sbin/spctl"
	csrutilTool   = "/usr/bin/csrutil"
	launchctlTool = "/bin/launchctl"
)

// CollectMac runs the checks that apply to a Mac. A tool that cannot be run gives "unknown".
func CollectMac(ctx context.Context, e Env) Snapshot {
	snapshot := New()
	e.sshChecks(ctx, &snapshot)
	e.macFirewall(ctx, &snapshot)
	e.macFileVault(ctx, &snapshot)
	e.macGatekeeper(ctx, &snapshot)
	e.macSIP(ctx, &snapshot)
	e.macUpdates(ctx, &snapshot)
	return snapshot
}

func (e Env) run(ctx context.Context, program string, args ...string) (string, bool) {
	if e.Run == nil {
		return "", false
	}
	out, err := e.Run(ctx, program, args...)
	return strings.TrimSpace(out), err == nil
}

// macFirewall reads the application firewall's global state: 0 off, 1 on, 2 block all.
func (e Env) macFirewall(ctx context.Context, snapshot *Snapshot) {
	// Newer macOS no longer keeps the state in a preference file, so the firewall's own tool is asked first.
	if out, ok := e.run(ctx, firewallTool, "--getglobalstate"); ok {
		switch {
		case strings.Contains(out, "State = 0"):
			snapshot.Add(FirewallEnabled, Fail, "off")
			return
		case strings.Contains(out, "State = 1"), strings.Contains(out, "State = 2"):
			snapshot.Add(FirewallEnabled, Pass, "on")
			return
		}
	}
	out, ok := e.run(ctx, defaultsTool, "read", "/Library/Preferences/com.apple.alf", "globalstate")
	switch {
	case !ok:
		snapshot.Add(FirewallEnabled, Unknown, "unreadable")
	case out == "0":
		snapshot.Add(FirewallEnabled, Fail, "off")
	case out == "1" || out == "2":
		snapshot.Add(FirewallEnabled, Pass, "on")
	default:
		snapshot.Add(FirewallEnabled, Unknown, "unreadable")
	}
}

func (e Env) macFileVault(ctx context.Context, snapshot *Snapshot) {
	out, ok := e.run(ctx, fdesetupTool, "status")
	switch {
	case !ok:
		snapshot.Add(DiskEncrypted, Unknown, "unreadable")
	case strings.HasPrefix(out, "FileVault is On"):
		snapshot.Add(DiskEncrypted, Pass, "filevault")
	case strings.HasPrefix(out, "FileVault is Off"):
		snapshot.Add(DiskEncrypted, Fail, "none")
	default:
		snapshot.Add(DiskEncrypted, Unknown, "unreadable")
	}
}

func (e Env) macGatekeeper(ctx context.Context, snapshot *Snapshot) {
	out, ok := e.run(ctx, spctlTool, "--status")
	switch {
	case !ok && out == "":
		snapshot.Add(GatekeeperEnabled, Unknown, "unreadable")
	case strings.Contains(out, "assessments enabled"):
		snapshot.Add(GatekeeperEnabled, Pass, "on")
	case strings.Contains(out, "assessments disabled"):
		snapshot.Add(GatekeeperEnabled, Fail, "off")
	default:
		snapshot.Add(GatekeeperEnabled, Unknown, "unreadable")
	}
}

// macSIP reads `csrutil status`. A custom configuration means some protections are off, so it fails.
func (e Env) macSIP(ctx context.Context, snapshot *Snapshot) {
	out, ok := e.run(ctx, csrutilTool, "status")
	lower := strings.ToLower(out)
	switch {
	case !ok && out == "":
		snapshot.Add(SIPEnabled, Unknown, "unreadable")
	case strings.Contains(lower, "custom configuration"):
		snapshot.Add(SIPEnabled, Fail, "custom")
	case strings.Contains(lower, "status: enabled"):
		snapshot.Add(SIPEnabled, Pass, "on")
	case strings.Contains(lower, "status: disabled"):
		snapshot.Add(SIPEnabled, Fail, "off")
	default:
		snapshot.Add(SIPEnabled, Unknown, "unreadable")
	}
}

// macUpdates reads whether critical and security updates install by themselves. A key that was never
// set has the default, which is on.
func (e Env) macUpdates(ctx context.Context, snapshot *Snapshot) {
	if e.Run == nil {
		snapshot.Add(AutoUpdates, Unknown, "unreadable")
		return
	}
	value := "default"
	for _, key := range []string{"CriticalUpdateInstall", "AutomaticCheckEnabled"} {
		out, err := e.Run(ctx, defaultsTool, "read", "/Library/Preferences/com.apple.SoftwareUpdate", key)
		if err == nil && strings.TrimSpace(out) == "0" {
			snapshot.Add(AutoUpdates, Fail, "off")
			return
		}
		if err == nil {
			value = "automatic"
		}
	}
	snapshot.Add(AutoUpdates, Pass, value)
}

// MacSSHRunning tells whether Remote Login is on: its launchd job is then loaded.
func MacSSHRunning(ctx context.Context, e Env) bool {
	if e.Run == nil {
		return true
	}
	_, err := e.Run(ctx, launchctlTool, "print", "system/com.openssh.sshd")
	return err == nil
}
