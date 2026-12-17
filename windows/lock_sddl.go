package windows

import "strings"

// The service's security descriptor. The default gives Administrators full control, so anybody who
// is administrator can stop, reconfigure and delete the agent with sc or Stop-Service. The locked one
// keeps SYSTEM (which the agent and the guard run as) in full control and gives Administrators
// only what is needed to look at the service, to start it and to change the descriptor again: the
// installer and the platform-approved removal do that; somebody who tries to stop the agent gets
// "access denied" and has to change the descriptor first, which the agent notices and puts back.
const (
	// UnlockedServiceSDDL is the default descriptor of a service.
	UnlockedServiceSDDL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
	// LockedServiceSDDL lets Administrators read, start and change the descriptor, not stop, pause,
	// reconfigure or delete the service.
	LockedServiceSDDL = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLORCWD;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
)

// The rights that stop, reconfigure or delete a service: stop (WP), pause (DT), change the
// configuration (DC), delete (SD), take ownership (WO) and everything (GA, GW).
var disruptiveRights = []string{"WP", "DT", "DC", "SD", "WO", "GA", "GW", "KA"}

// sddlLocked reads the DACL of a service as SDDL and says whether it keeps everybody but SYSTEM (and
// the trusted installer) from stopping, reconfiguring or deleting it.
func sddlLocked(sddl string) bool {
	dacl := sddl
	if i := strings.Index(dacl, "D:"); i >= 0 {
		dacl = dacl[i+2:]
	}
	if i := strings.Index(dacl, "S:"); i >= 0 {
		dacl = dacl[:i]
	}
	seen := false
	for _, ace := range strings.Split(dacl, "(") {
		ace = strings.TrimSuffix(strings.TrimSpace(ace), ")")
		fields := strings.Split(ace, ";")
		if len(fields) < 6 {
			continue
		}
		seen = true
		kind, rights, trustee := fields[0], fields[2], fields[5]
		if kind != "A" && kind != "OA" {
			continue
		}
		if trustee == "SY" || strings.HasPrefix(trustee, "S-1-5-80-") || trustee == "S-1-5-18" {
			continue
		}
		for _, disruptive := range disruptiveRights {
			// Rights come in pairs of letters: compare pairs, not substrings that straddle two of them.
			for i := 0; i+1 < len(rights); i += 2 {
				if rights[i:i+2] == disruptive {
					return false
				}
			}
		}
	}
	return seen
}
