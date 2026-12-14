package identity

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Mode says how strict the agent is about the addresses it talks to.
const (
	// ModeProd is the default: only encrypted connections (wss, https).
	ModeProd = "prod"
	// ModeDev allows unencrypted ws and http, with a warning. For test installations only.
	ModeDev = "dev"
)

// ErrInsecureURL is returned when a production agent is asked to use an unencrypted address.
var ErrInsecureURL = errors.New("the address is not encrypted: use wss:// (only for test installations: --mode dev)")

// ParseMode reads a mode given by a person; empty means prod.
func ParseMode(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", ModeProd:
		return ModeProd, nil
	case ModeDev:
		return ModeDev, nil
	default:
		return "", fmt.Errorf("unknown mode %q: use prod or dev", value)
	}
}

// Insecure reports whether rawURL is anything but an encrypted address. An address that cannot
// be read counts as insecure.
func Insecure(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	switch strings.ToLower(parsed.Scheme) {
	case "wss", "https":
		return false
	default:
		return true
	}
}

// CheckURL refuses an unencrypted address unless the mode is dev.
func CheckURL(mode, rawURL string) error {
	if mode != ModeDev && Insecure(rawURL) {
		return fmt.Errorf("%s: %w", rawURL, ErrInsecureURL)
	}
	return nil
}

// CheckRedirect refuses a redirect to an unencrypted address outside dev mode (for
// http.Client.CheckRedirect).
func CheckRedirect(mode string) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return CheckURL(mode, req.URL.String())
	}
}

// SettleMode returns the state with a mode, and whether it had to be chosen now. Agents
// installed before modes existed keep working: one with an unencrypted address becomes dev
// (and warns), every other one prod. A value that is neither is treated as prod.
func (s State) SettleMode() (State, bool) {
	switch s.Mode {
	case ModeProd, ModeDev:
		return s, false
	case "":
		if Insecure(s.ConnectURL) {
			s.Mode = ModeDev
		} else {
			s.Mode = ModeProd
		}
		return s, true
	default:
		s.Mode = ModeProd
		return s, true
	}
}
