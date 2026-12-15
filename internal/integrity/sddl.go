package integrity

import "strings"

// UnexpectedTrustees lists the accounts an SDDL string gives access to, other than the allowed
// ones. Only "allow" entries of the discretionary list count; deny entries and the audit list do
// not grant anything. Trustees are compared as written (an alias like SY or a SID like S-1-5-18),
// so the caller passes both forms of what it expects.
//
// Windows describes the access to the state directory this way; the parser lives here, without
// Windows calls, so that it can be tested everywhere.
func UnexpectedTrustees(sddl string, allowed ...string) []string {
	dacl := sddl
	if at := strings.Index(dacl, "D:"); at >= 0 {
		dacl = dacl[at+2:]
	} else {
		return nil
	}
	if at := strings.Index(dacl, "S:"); at >= 0 {
		dacl = dacl[:at]
	}
	ok := make(map[string]bool, len(allowed))
	for _, trustee := range allowed {
		ok[strings.ToUpper(trustee)] = true
	}
	var unexpected []string
	seen := map[string]bool{}
	for {
		open := strings.IndexByte(dacl, '(')
		if open < 0 {
			break
		}
		closing := strings.IndexByte(dacl[open:], ')')
		if closing < 0 {
			break
		}
		entry := dacl[open+1 : open+closing]
		dacl = dacl[open+closing+1:]
		fields := strings.Split(entry, ";")
		// type;flags;rights;object;inherited object;trustee[;resource attribute]
		if len(fields) < 6 {
			continue
		}
		switch fields[0] {
		case "A", "OA", "XA", "ZA":
		default:
			continue
		}
		trustee := strings.ToUpper(strings.TrimSpace(fields[5]))
		if trustee == "" || ok[trustee] || seen[trustee] {
			continue
		}
		seen[trustee] = true
		unexpected = append(unexpected, trustee)
	}
	return unexpected
}
