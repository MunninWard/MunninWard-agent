package windows

import "testing"

func TestTheLockedDescriptorKeepsAdministratorsFromStoppingTheService(t *testing.T) {
	if !sddlLocked(LockedServiceSDDL) {
		t.Error("the locked descriptor is not read as locked")
	}
	if sddlLocked(UnlockedServiceSDDL) {
		t.Error("the default descriptor is read as locked")
	}
}

func TestAnyoneElseWhoMayStopTheServiceMakesItUnlocked(t *testing.T) {
	for name, sddl := range map[string]string{
		"users may stop":           "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPWPLORCWD;;;BU)",
		"everyone may delete":      "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;SD;;;WD)",
		"authenticated may do all": "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;GA;;;AU)",
		"a sid may reconfigure":    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;DC;;;S-1-5-21-1-2-3-1001)",
	} {
		if sddlLocked(sddl) {
			t.Errorf("%s: read as locked", name)
		}
	}
	// Letters of two neighbouring rights must not be mistaken for a right of their own (RP then WD is not PW).
	if !sddlLocked("D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLORCWD;;;BA)") {
		t.Error("neighbouring rights were read as one")
	}
}

func TestTheTrustedInstallerAndSystemMayDoAnything(t *testing.T) {
	sddl := "D:(A;;GA;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;;CCLCSWRPLORCWD;;;BA)"
	if !sddlLocked(sddl) {
		t.Error("SYSTEM or the trusted installer made the descriptor look unlocked")
	}
}

func TestNoDescriptorIsNotLocked(t *testing.T) {
	for _, sddl := range []string{"", "D:", "O:BAG:SY"} {
		if sddlLocked(sddl) {
			t.Errorf("%q is read as locked", sddl)
		}
	}
}
