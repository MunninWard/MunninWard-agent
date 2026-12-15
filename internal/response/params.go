package response

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Params are the parameters of an order. Which fields an action takes is fixed (see Parse); any
// other field makes the order invalid.
type Params struct {
	Account string `json:"account,omitempty"`
	Session string `json:"session,omitempty"`
	IP      string `json:"ip,omitempty"`
	// Seconds is how long an address stays blocked; 0 until it is lifted.
	Seconds int64 `json:"seconds,omitempty"`
}

// Limits of a block. A block is at least a minute so that the kernel's timeout can hold it.
const (
	MinBlockSeconds = 60
	MaxBlockSeconds = 400 * 24 * 3600
	maxNameLen      = 256
	maxSessionLen   = 64
	// A block covers one address or a small network, never a large part of the internet.
	minPrefixV4 = 24
	minPrefixV6 = 64
)

// ParsedOrder is a checked order.
type ParsedOrder struct {
	Account string
	Session string
	Target  netip.Prefix
	// Until is when a block ends; zero for one that stays until it is lifted.
	Until time.Time
}

// ParseParams decodes and checks the parameters for an action. now gives the end of a block.
func ParseParams(action string, raw json.RawMessage, now time.Time) (ParsedOrder, error) {
	var params Params
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(bytes.TrimSpace(raw)) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		if err := decoder.Decode(&params); err != nil {
			return ParsedOrder{}, refuse(CodeParams)
		}
		if decoder.More() {
			return ParsedOrder{}, refuse(CodeParams)
		}
	}
	var parsed ParsedOrder
	switch action {
	case LockAccount, UnlockAccount:
		if !plainText(params.Account, maxNameLen) || params.Session != "" || params.IP != "" || params.Seconds != 0 {
			return ParsedOrder{}, refuse(CodeParams)
		}
		parsed.Account = params.Account
	case KillSession:
		if !plainText(params.Account, maxNameLen) || !plainText(params.Session, maxSessionLen) || params.IP != "" || params.Seconds != 0 {
			return ParsedOrder{}, refuse(CodeParams)
		}
		parsed.Account, parsed.Session = params.Account, params.Session
	case BlockIP, UnblockIP:
		if params.Account != "" || params.Session != "" {
			return ParsedOrder{}, refuse(CodeParams)
		}
		target, err := ParseTarget(params.IP)
		if err != nil {
			return ParsedOrder{}, err
		}
		parsed.Target = target
		if action == UnblockIP {
			if params.Seconds != 0 {
				return ParsedOrder{}, refuse(CodeParams)
			}
			break
		}
		if params.Seconds != 0 {
			if params.Seconds < MinBlockSeconds || params.Seconds > MaxBlockSeconds {
				return ParsedOrder{}, refuse(CodeParams)
			}
			parsed.Until = now.Add(time.Duration(params.Seconds) * time.Second)
		}
	case Isolate, Release:
		if params != (Params{}) {
			return ParsedOrder{}, refuse(CodeParams)
		}
	default:
		return ParsedOrder{}, refuse(CodeUnknown)
	}
	return parsed, nil
}

// ParseTarget reads an address or a network ("203.0.113.9", "203.0.113.0/24") and refuses what
// should never be blocked or is too wide: loopback, link-local, multicast, the unspecified
// address and networks larger than /24 (IPv6 /64).
func ParseTarget(text string) (netip.Prefix, error) {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > 64 {
		return netip.Prefix{}, refuse(CodeParams)
	}
	var prefix netip.Prefix
	if strings.Contains(text, "/") {
		parsed, err := netip.ParsePrefix(text)
		if err != nil {
			return netip.Prefix{}, refuse(CodeParams)
		}
		prefix = parsed
	} else {
		addr, err := netip.ParseAddr(text)
		if err != nil {
			return netip.Prefix{}, refuse(CodeParams)
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	// An IPv4 address written as ::ffff:a.b.c.d is that IPv4 address.
	if addr := prefix.Addr(); addr.Is4In6() {
		bits := prefix.Bits() - 96
		if bits < 0 {
			return netip.Prefix{}, refuse(CodeTooWide)
		}
		prefix = netip.PrefixFrom(addr.Unmap(), bits)
	}
	if addr := prefix.Addr(); addr.Zone() != "" {
		return netip.Prefix{}, refuse(CodeParams)
	}
	prefix = prefix.Masked()
	addr := prefix.Addr()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return netip.Prefix{}, refuse(CodeProtected)
	}
	minimum := minPrefixV4
	if addr.Is6() {
		minimum = minPrefixV6
	}
	if prefix.Bits() < minimum {
		return netip.Prefix{}, refuse(CodeTooWide)
	}
	return prefix, nil
}

// plainText accepts a non-empty name or terminal without control characters.
func plainText(text string, limit int) bool {
	if text == "" || len(text) > limit || !utf8.ValidString(text) || strings.TrimSpace(text) != text {
		return false
	}
	return !strings.ContainsFunc(text, func(r rune) bool { return unicode.IsControl(r) || r == '�' })
}
