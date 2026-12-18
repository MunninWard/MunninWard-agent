package ipc

import (
	"encoding/json"
	"fmt"
)

// Hello is what a relay says first: which program it is, so that a core can tell a relay of
// another version from its own.
type Hello struct {
	Role    string `json:"role"`
	Version string `json:"version"`
}

// OpenRequest asks the relay to connect to the platform. The core is the one that knows the address
// (it is part of the agent's identity); the relay checks it against the mode all the same.
type OpenRequest struct {
	URL  string `json:"url"`
	Mode string `json:"mode"`
	// UserAgent is sent with the handshake.
	UserAgent string `json:"userAgent"`
	// Pins are the addresses (host:port) the relay must connect to, in place of looking the host up:
	// set while the machine is isolated.
	Pins []string `json:"pins,omitempty"`
}

// FetchRequest asks the relay to download a file. The core does not trust the answer: it checks size and hash itself.
type FetchRequest struct {
	URL  string `json:"url"`
	Mode string `json:"mode"`
	// MaxBytes is the most the relay may pass on.
	MaxBytes int64 `json:"maxBytes"`
}

// ResolveRequest asks the relay to look a host name up: the core has no network, and not even a name server to ask.
type ResolveRequest struct {
	Host string `json:"host"`
}

// Resolved is the relay's answer. What it says is not trusted: the core looks at every address before it uses one.
type Resolved struct {
	Addrs []string `json:"addrs,omitempty"`
	Error string   `json:"error,omitempty"`
}

// FetchChunk is the size of a part of a download (well below MaxBody).
const FetchChunk = 1 << 20

// CloseNotice carries the close code of the connection to the platform (-1: none).
type CloseNotice struct {
	Code   int    `json:"code"`
	Reason string `json:"reason,omitempty"`
	// Error is the failure that ended the connection, when it was not a close.
	Error string `json:"error,omitempty"`
}

// Failure says why a connection could not be opened.
type Failure struct {
	Error string `json:"error"`
	// Code is the close code of the platform's refusal (0: none), so that "forbidden" is told from a network failure.
	Code int `json:"code,omitempty"`
}

// Encode turns a message body into JSON.
func Encode(body any) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("ipc: encode: %w", err)
	}
	return raw, nil
}

// Decode reads a message body. The reader has checked the size; the shape is checked here (unknown fields are refused).
func Decode(raw []byte, into any) error {
	decoder := json.NewDecoder(bytesReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return fmt.Errorf("ipc: decode: %w", err)
	}
	return nil
}
