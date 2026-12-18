package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/ipc"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
)

// fetchTimeout is how long a download may take (the largest release is a few tens of megabytes).
const fetchTimeout = 10 * time.Minute

// fetch downloads a file for the core and sends it in parts. The relay never keeps the file: it has nowhere to write, and what
// the core receives it checks against the signed manifest before it uses a byte.
func fetch(ctx context.Context, log *slog.Logger, core *ipc.Conn, gen uint32, request ipc.FetchRequest) {
	defer logging.Recover("relay fetch")
	if err := fetchInto(ctx, core, gen, request); err != nil {
		log.Warn("a download for the core failed", "err", err)
		_ = core.SendJSON(ipc.KindFetchFailed, gen, ipc.Failure{Error: err.Error()})
		return
	}
	_ = core.Send(ipc.KindFetchDone, gen, nil)
}

func fetchInto(ctx context.Context, core *ipc.Conn, gen uint32, request ipc.FetchRequest) error {
	if request.MaxBytes <= 0 {
		return errors.New("no size limit was given")
	}
	if err := identity.CheckURL(request.Mode, request.URL); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	client := &http.Client{CheckRedirect: identity.CheckRedirect(request.Mode)}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, request.URL, nil)
	if err != nil {
		return fmt.Errorf("download request: %w", err)
	}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download: HTTP %d", response.StatusCode)
	}
	if response.ContentLength > request.MaxBytes {
		return fmt.Errorf("the file is larger than the %d bytes allowed", request.MaxBytes)
	}
	buffer := make([]byte, ipc.FetchChunk)
	var total int64
	for {
		n, readErr := io.ReadFull(response.Body, buffer)
		if n > 0 {
			total += int64(n)
			if total > request.MaxBytes {
				return fmt.Errorf("the file is larger than the %d bytes allowed", request.MaxBytes)
			}
			if err := core.Send(ipc.KindFetchData, gen, buffer[:n]); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			return nil
		}
		if readErr != nil {
			return fmt.Errorf("download: %w", readErr)
		}
	}
}
