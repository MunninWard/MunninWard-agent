package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// MaxListed is how many privileges or SSH keys one account lists.
const MaxListed = 50

// viaMarker ends an entry that the account has through a group: "… [via %sudo]".
const viaMarker = " [via %"

// Via marks an entry as one the account has through a group.
func Via(entry, group string) string {
	if group == "" {
		return entry
	}
	return entry + viaMarker + group + "]"
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:8])
}

// shorten bounds one entry. What is cut off is summed up with a digest, so that a change in it
// still shows. The group an entry comes through is kept.
func shorten(entry string) string {
	entry = strings.ToValidUTF8(entry, "�")
	if len(entry) <= maxTextLen {
		return entry
	}
	body, via := entry, ""
	if at := strings.LastIndex(entry, viaMarker); at >= 0 && len(entry)-at < maxTextLen/2 {
		body, via = entry[:at], entry[at:]
	}
	tail := "… (" + digest(body) + ")"
	return clipTo(body, maxTextLen-len(tail)-len(via)) + tail + via
}

// listed sorts and bounds the entries of one account. nil stays nil: it means unknown.
func listed(entries []string) []string {
	if entries == nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry != "" {
			out = append(out, shorten(entry))
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > MaxListed {
		rest := out[MaxListed-1:]
		summary := fmt.Sprintf("%d more (%s)", len(rest), digest(strings.Join(rest, "\n")))
		out = append(out[:MaxListed-1:MaxListed-1], summary)
	}
	return out
}
