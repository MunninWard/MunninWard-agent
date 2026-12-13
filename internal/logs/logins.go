package logs

import (
	"strings"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
)

// SuccessfulLogin reports whether a line records somebody getting in: a Windows logon (4624) or
// an accepted SSH authentication. These have their own rate limit, so that a flood of failed
// attempts cannot push out the one that succeeded.
//
// It only picks the limit, so a forged line at worst shares it.
func SuccessfulLogin(event Event) (yes bool) {
	defer logging.Recover("successful login check")
	if event.Fields["channel"] == "Security" {
		return event.Fields["eventId"] == 4624
	}
	message := event.Message
	switch event.Fields["identifier"] {
	case "sshd", "sshd-session":
		return strings.HasPrefix(message, "Accepted ")
	case nil:
		// A line from a file: the program is in the first "name[pid]: " header.
		header, text, found := strings.Cut(message, "]: ")
		return found && strings.HasPrefix(text, "Accepted ") &&
			(strings.Contains(header, " sshd[") || strings.Contains(header, " sshd-session["))
	}
	return false
}
