package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/MunninWard/MunninWard-agent/internal/ipc"
)

// download is a file the core asked the relay for.
type download struct {
	chunks chan []byte
	done   chan error
	max    int64
	got    int64
	once   sync.Once
}

func (d *download) finish(err error) { d.once.Do(func() { d.done <- err }) }

// Fetch downloads a file through the relay and writes it to w. The relay passes on at most maxBytes; whether the file is the
// one that was meant (size and hash from a signed manifest) is for the caller to check, and nothing the relay sends is
// trusted before then. The relay has no place to keep the file: it only passes it on.
func (s *Server) Fetch(ctx context.Context, url, mode string, maxBytes int64, w io.Writer) error {
	rc, err := s.waitRelay(ctx)
	if err != nil {
		return err
	}
	gen := rc.nextGen.Add(1)
	d := &download{chunks: make(chan []byte, 16), done: make(chan error, 1), max: maxBytes}
	rc.mu.Lock()
	rc.fetches[gen] = d
	rc.mu.Unlock()
	defer func() {
		rc.mu.Lock()
		delete(rc.fetches, gen)
		rc.mu.Unlock()
	}()
	if err := rc.conn.SendJSON(ipc.KindFetch, gen, ipc.FetchRequest{URL: url, Mode: mode, MaxBytes: maxBytes}); err != nil {
		return fmt.Errorf("ask the relay to download: %w", err)
	}
	for {
		select {
		case chunk := <-d.chunks:
			if _, err := w.Write(chunk); err != nil {
				return fmt.Errorf("write the download: %w", err)
			}
		case err := <-d.done:
			// What is in the queue came before the end.
			for {
				select {
				case chunk := <-d.chunks:
					if _, werr := w.Write(chunk); werr != nil {
						return fmt.Errorf("write the download: %w", werr)
					}
					continue
				default:
				}
				break
			}
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// dispatchFetch handles a message about a download. One for a download that has ended is thrown away.
func (rc *relayConn) dispatchFetch(ctx context.Context, kind ipc.Kind, gen uint32, body []byte) error {
	rc.mu.Lock()
	d := rc.fetches[gen]
	rc.mu.Unlock()
	if d == nil {
		return nil
	}
	switch kind {
	case ipc.KindFetchData:
		d.got += int64(len(body))
		if d.got > d.max {
			d.finish(errors.New("the relay passed on more than it was allowed to"))
			return nil
		}
		select {
		case d.chunks <- append([]byte(nil), body...):
		case <-ctx.Done():
			return ctx.Err()
		}
	case ipc.KindFetchDone:
		d.finish(nil)
	case ipc.KindFetchFailed:
		var failure ipc.Failure
		if err := ipc.Decode(body, &failure); err != nil {
			return err
		}
		d.finish(errors.New(failure.Error))
	}
	return nil
}
