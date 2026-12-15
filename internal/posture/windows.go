package posture

// Registry is what the Windows checks read: numbers under HKEY_LOCAL_MACHINE and the state of services.
// The platform gives it the real registry; tests give it a map.
type Registry interface {
	// DWORD reads a number. found is false when the key or the value does not exist.
	DWORD(path, name string) (value uint64, found bool, err error)
	// Service says whether a service is installed and whether it runs.
	Service(name string) (installed, running bool, err error)
}

const (
	firewallPolicy  = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`
	firewallGroup   = `SOFTWARE\Policies\Microsoft\WindowsFirewall\`
	defenderPolicy  = `SOFTWARE\Policies\Microsoft\Windows Defender`
	defenderRealtim = `\Real-Time Protection`
	defenderLocal   = `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`
	lsaKey          = `SYSTEM\CurrentControlSet\Control\Lsa`
	terminalServer  = `SYSTEM\CurrentControlSet\Control\Terminal Server`
	rdpTcp          = terminalServer + `\WinStations\RDP-Tcp`
	smbServer       = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	smb1Driver      = `SYSTEM\CurrentControlSet\Services\mrxsmb10`
	secureBootState = `SYSTEM\CurrentControlSet\Control\SecureBoot\State`
	uacKey          = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	autoUpdateKey   = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
)

// reader remembers that something could not be read, so the checks that depend on it say so
// instead of passing.
type reader struct {
	reg Registry
	// failed is set when a read of the check that runs now failed; ever when any read did.
	failed, ever bool
}

// next starts a check.
func (r *reader) next() { r.failed = false }

func (r *reader) fail() { r.failed, r.ever = true, true }

func (r *reader) dword(path, name string) (uint64, bool) {
	value, found, err := r.reg.DWORD(path, name)
	if err != nil {
		r.fail()
		return 0, false
	}
	return value, found
}

// CollectWindows runs the checks that apply to a Windows machine. Disk encryption is reported as
// unknown: BitLocker's state is only dependable through WMI, and a guess from the registry would be
// worse than no answer.
func CollectWindows(reg Registry) Snapshot {
	r := &reader{reg: reg}
	snapshot := New()
	r.firewall(&snapshot)
	r.defender(&snapshot)
	r.uac(&snapshot)
	r.lsa(&snapshot)
	r.rdp(&snapshot)
	r.smb1(&snapshot)
	r.secureBoot(&snapshot)
	r.updates(&snapshot)
	snapshot.Add(DiskEncrypted, Unknown, "unsupported")
	if r.ever {
		snapshot.Note("registry_unreadable")
	}
	return snapshot
}

// firewall reads the three profiles; a policy from the domain overrides the machine's own setting.
func (r *reader) firewall(snapshot *Snapshot) {
	r.next()
	on, off := 0, 0
	for _, profile := range []string{"DomainProfile", "StandardProfile", "PublicProfile"} {
		value, found := r.dword(firewallGroup+profile, "EnableFirewall")
		if !found {
			value, found = r.dword(firewallPolicy+profile, "EnableFirewall")
		}
		// A profile without the value has the firewall on: that is the default.
		if !found || value != 0 {
			on++
		} else {
			off++
		}
	}
	switch {
	case r.failed:
		snapshot.Add(FirewallEnabled, Unknown, "unreadable")
	case off == 0:
		snapshot.Add(FirewallEnabled, Pass, "on")
	case on == 0:
		snapshot.Add(FirewallEnabled, Fail, "off")
	default:
		snapshot.Add(FirewallEnabled, Fail, "partial")
	}
}

// defender tells whether Microsoft Defender protects in real time. A machine with another product
// has Defender stopped: that is "unknown", not "off", because the registry cannot say what runs instead.
func (r *reader) defender(snapshot *Snapshot) {
	r.next()
	disabled := false
	for _, probe := range [][2]string{
		{defenderPolicy, "DisableAntiSpyware"},
		{defenderPolicy + defenderRealtim, "DisableRealtimeMonitoring"},
		{defenderLocal, "DisableRealtimeMonitoring"},
	} {
		if value, found := r.dword(probe[0], probe[1]); found && value == 1 {
			disabled = true
		}
	}
	installed, running, err := r.reg.Service("WinDefend")
	switch {
	case err != nil:
		r.fail()
		snapshot.Add(AVRealtime, Unknown, "unreadable")
	case disabled:
		snapshot.Add(AVRealtime, Fail, "off")
	case installed && running:
		snapshot.Add(AVRealtime, Pass, "defender")
	default:
		snapshot.Add(AVRealtime, Unknown, "not_running")
	}
}

func (r *reader) uac(snapshot *Snapshot) {
	r.next()
	value, found := r.dword(uacKey, "EnableLUA")
	switch {
	case r.failed:
		snapshot.Add(UACEnabled, Unknown, "unreadable")
	case found && value == 0:
		snapshot.Add(UACEnabled, Fail, "off")
	default:
		snapshot.Add(UACEnabled, Pass, "on")
	}
}

func (r *reader) lsa(snapshot *Snapshot) {
	r.next()
	value, found := r.dword(lsaKey, "RunAsPPL")
	switch {
	case r.failed:
		snapshot.Add(LSAProtected, Unknown, "unreadable")
	case found && (value == 1 || value == 2):
		snapshot.Add(LSAProtected, Pass, "on")
	default:
		snapshot.Add(LSAProtected, Fail, "off")
	}
}

// rdp checks network level authentication, but only where remote desktop is on.
func (r *reader) rdp(snapshot *Snapshot) {
	r.next()
	deny, found := r.dword(terminalServer, "fDenyTSConnections")
	if found && deny != 0 {
		snapshot.Add(RDPNLA, NA, "disabled")
		return
	}
	nla, nlaFound := r.dword(rdpTcp, "UserAuthentication")
	switch {
	case r.failed:
		snapshot.Add(RDPNLA, Unknown, "unreadable")
	case !found:
		// Without the value the machine has not been set up for remote desktop.
		snapshot.Add(RDPNLA, NA, "disabled")
	case nlaFound && nla == 0:
		snapshot.Add(RDPNLA, Fail, "off")
	default:
		snapshot.Add(RDPNLA, Pass, "nla")
	}
}

// smb1 tells whether the old SMBv1 protocol is on: the server setting if there is one, and otherwise
// whether the client driver for it is active.
func (r *reader) smb1(snapshot *Snapshot) {
	r.next()
	if value, found := r.dword(smbServer, "SMB1"); found {
		if value == 0 {
			snapshot.Add(SMB1Disabled, Pass, "off")
		} else {
			snapshot.Add(SMB1Disabled, Fail, "on")
		}
		return
	}
	start, found := r.dword(smb1Driver, "Start")
	switch {
	case r.failed:
		snapshot.Add(SMB1Disabled, Unknown, "unreadable")
	case !found || start == 4:
		snapshot.Add(SMB1Disabled, Pass, "off")
	default:
		snapshot.Add(SMB1Disabled, Fail, "on")
	}
}

func (r *reader) secureBoot(snapshot *Snapshot) {
	r.next()
	value, found := r.dword(secureBootState, "UEFISecureBootEnabled")
	switch {
	case r.failed:
		snapshot.Add(SecureBoot, Unknown, "unreadable")
	case !found:
		snapshot.Add(SecureBoot, NA, "bios")
	case value == 1:
		snapshot.Add(SecureBoot, Pass, "on")
	default:
		snapshot.Add(SecureBoot, Fail, "off")
	}
}

// updates reads the update policy: automatic unless a policy turns it off or sets "never check".
func (r *reader) updates(snapshot *Snapshot) {
	r.next()
	no, noFound := r.dword(autoUpdateKey, "NoAutoUpdate")
	options, optionsFound := r.dword(autoUpdateKey, "AUOptions")
	switch {
	case r.failed:
		snapshot.Add(AutoUpdates, Unknown, "unreadable")
	case (noFound && no == 1) || (optionsFound && options == 1):
		snapshot.Add(AutoUpdates, Fail, "off")
	default:
		snapshot.Add(AutoUpdates, Pass, "automatic")
	}
}
