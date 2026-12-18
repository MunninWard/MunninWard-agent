// Package ipc is the local channel between the agent's core and its relay (agent 0.5.10).
//
// The core (root, no network) and the relay (a locked account that holds the connection to the
// platform) talk over a Unix socket. Everything that comes from the relay is untrusted: the reader
// checks the size before it allocates, knows only a short list of message kinds and never looks
// inside a body (the agent checks the signature of a frame before it reads what is in it).
package ipc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Kind says what a message is.
type Kind byte

// Core to relay.
const (
	// KindOpen asks the relay to open a connection to the platform (body: OpenRequest as JSON).
	KindOpen Kind = 1
	// KindClose asks the relay to close the connection (body: CloseNotice as JSON).
	KindClose Kind = 3
	// KindFetch asks the relay to download a file for the core (body: FetchRequest as JSON). The number says which download.
	KindFetch Kind = 4
	// KindRestart tells the relay it is not the version of the core: it ends, and the service manager starts the one that is.
	KindRestart Kind = 5
	// KindResolve asks the relay to look a host name up (body: ResolveRequest as JSON).
	KindResolve Kind = 6
)

// Both ways.
const (
	// KindFrame is one text frame of the platform protocol, as it goes over the connection.
	KindFrame Kind = 2
)

// Relay to core.
const (
	// KindHello is the first message of a relay (body: Hello as JSON).
	KindHello Kind = 16
	// KindOpened says the connection to the platform is open.
	KindOpened Kind = 17
	// KindClosed says the connection to the platform ended (body: CloseNotice as JSON).
	KindClosed Kind = 18
	// KindOpenFailed says the connection could not be opened (body: Failure as JSON).
	KindOpenFailed Kind = 19
	// KindFetchData is a part of the file being downloaded (the body is the bytes).
	KindFetchData Kind = 20
	// KindFetchDone says the download is complete.
	KindFetchDone Kind = 21
	// KindFetchFailed says the download failed (body: Failure as JSON).
	KindFetchFailed Kind = 22
	// KindResolved answers a KindResolve (body: Resolved as JSON).
	KindResolved Kind = 23
)

func (k Kind) valid() bool {
	switch k {
	case KindOpen, KindClose, KindFetch, KindRestart, KindFrame, KindHello, KindOpened, KindClosed, KindOpenFailed,
		KindFetchData, KindFetchDone, KindFetchFailed, KindResolve, KindResolved:
		return true
	}
	return false
}

// MaxBody is the largest body a message may have: a frame of the protocol is at most 4 MiB
// (the agent's read limit), and the rest is a small JSON document.
const MaxBody = 5 << 20

// headerSize is the kind (1 byte), the generation of the connection (4 bytes) and the length (4 bytes).
const headerSize = 9

// Errors of the reader.
var (
	ErrTooLarge    = errors.New("ipc: message too large")
	ErrUnknownKind = errors.New("ipc: unknown message kind")
)

// Write writes one message. The header and the body go in one write, so that a message is never
// split by a writer that fails half way into two messages.
//
// gen says which connection to the platform the message belongs to: the core numbers its connections, the relay
// repeats the number, and what comes with another number than the current one is old and thrown away. (A message
// that was on its way when a connection ended must not be taken for part of the next.) 0 is for what belongs to no connection.
func Write(w io.Writer, kind Kind, gen uint32, body []byte) error {
	if !kind.valid() {
		return fmt.Errorf("%w: %d", ErrUnknownKind, kind)
	}
	if len(body) > MaxBody {
		return fmt.Errorf("%w: %d bytes", ErrTooLarge, len(body))
	}
	buffer := make([]byte, headerSize+len(body))
	buffer[0] = byte(kind)
	binary.BigEndian.PutUint32(buffer[1:5], gen)
	binary.BigEndian.PutUint32(buffer[5:headerSize], uint32(len(body)))
	copy(buffer[headerSize:], body)
	if _, err := w.Write(buffer); err != nil {
		return fmt.Errorf("ipc: write: %w", err)
	}
	return nil
}

// Read reads one message. The kind and the length are checked before anything is allocated, so a
// peer that lies about the length cannot make the reader use memory.
func Read(r io.Reader) (Kind, uint32, []byte, error) {
	var header [headerSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, 0, nil, fmt.Errorf("ipc: read: %w", err)
	}
	kind := Kind(header[0])
	if !kind.valid() {
		return 0, 0, nil, fmt.Errorf("%w: %d", ErrUnknownKind, header[0])
	}
	gen := binary.BigEndian.Uint32(header[1:5])
	length := binary.BigEndian.Uint32(header[5:])
	if length > MaxBody {
		return 0, 0, nil, fmt.Errorf("%w: %d bytes", ErrTooLarge, length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, 0, nil, fmt.Errorf("ipc: read body: %w", err)
	}
	return kind, gen, body, nil
}
