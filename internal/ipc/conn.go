package ipc

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"sync"
	"time"
)

func bytesReader(raw []byte) io.Reader { return bytes.NewReader(raw) }

// WriteTimeout is how long a write may take before the peer counts as stuck.
const WriteTimeout = 10 * time.Second

// Conn is one end of the channel.
type Conn struct {
	raw    net.Conn
	reader *bufio.Reader
	mu     sync.Mutex
}

// NewConn wraps a connection.
func NewConn(raw net.Conn) *Conn {
	return &Conn{raw: raw, reader: bufio.NewReaderSize(raw, 64<<10)}
}

// Send writes one message. Writers take turns.
func (c *Conn) Send(kind Kind, gen uint32, body []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.raw.SetWriteDeadline(time.Now().Add(WriteTimeout))
	return Write(c.raw, kind, gen, body)
}

// SendJSON writes a message whose body is a JSON document.
func (c *Conn) SendJSON(kind Kind, gen uint32, body any) error {
	raw, err := Encode(body)
	if err != nil {
		return err
	}
	return c.Send(kind, gen, raw)
}

// Recv reads the next message. Only one goroutine reads.
func (c *Conn) Recv() (Kind, uint32, []byte, error) {
	return Read(c.reader)
}

// Close closes the connection (it ends a Recv that waits).
func (c *Conn) Close() error { return c.raw.Close() }
