//go:build darwin

package mac

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
)

// RunLogTap is the log helper: a daemon of root, outside the core's sandbox, that runs `log` for the core (see
// logtap_parse.go). Only root can reach its socket, and what it runs is fixed to /usr/bin/log with arguments it builds.
func (p *Platform) RunLogTap(ctx context.Context) error {
	return logging.Catch("log helper", func() error {
		dir := filepath.Dir(LogTapSocket)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("restrict %s: %w", dir, err)
		}
		_ = os.Remove(LogTapSocket)
		listener, err := net.Listen("unix", LogTapSocket)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", LogTapSocket, err)
		}
		defer listener.Close()
		if err := os.Chmod(LogTapSocket, 0o600); err != nil {
			return fmt.Errorf("restrict %s: %w", LogTapSocket, err)
		}
		go func() {
			defer logging.Recover("log helper close")
			<-ctx.Done()
			_ = listener.Close()
		}()
		slots := make(chan struct{}, 4)
		for {
			conn, err := listener.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("accept: %w", err)
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer logging.Recover("log helper request")
					defer func() { <-slots }()
					serveLogTap(ctx, conn)
				}()
			default:
				_ = conn.Close()
			}
		}
	})
}

// serveLogTap answers one request: it runs `log` and sends what it prints until either side ends.
func serveLogTap(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReaderSize(io.LimitReader(conn, 8192), 8192).ReadBytes('\n')
	if err != nil {
		logging.LogError(fmt.Errorf("log helper: read the request: %w", err))
		return
	}
	var request logTapRequest
	if err := json.Unmarshal(line, &request); err != nil {
		logging.LogError(fmt.Errorf("log helper: the request is not understood: %w", err))
		return
	}
	args, err := request.args(time.Now())
	if err != nil {
		logging.LogError(fmt.Errorf("log helper: refused a request: %w", err))
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		// The core ends the request by closing the connection.
		defer logging.Recover("log helper watch")
		_, _ = io.Copy(io.Discard, conn)
		cancel()
	}()
	var stderr strings.Builder
	command := exec.CommandContext(runCtx, "/usr/bin/log", args...)
	command.Stdout = conn
	command.Stderr = &limitedWriter{b: &stderr}
	if err := command.Run(); err != nil && runCtx.Err() == nil {
		logging.LogError(fmt.Errorf("log helper: log %s: %w: %s", request.Op, err, strings.TrimSpace(stderr.String())))
	}
}

// openLogTap asks the helper for a stream or a show and returns what it prints.
func openLogTap(ctx context.Context, request logTapRequest) (io.ReadCloser, error) {
	var dialer net.Dialer
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(dialCtx, "unix", LogTapSocket)
	if err != nil {
		return nil, fmt.Errorf("the log helper is not reachable: %w", err)
	}
	payload, err := json.Marshal(request)
	if err == nil {
		_, err = conn.Write(append(payload, '\n'))
	}
	if err != nil {
		_ = conn.Close()
		return nil, errors.Join(errors.New("ask the log helper"), err)
	}
	go func() {
		defer logging.Recover("log helper client close")
		<-ctx.Done()
		_ = conn.Close()
	}()
	return conn, nil
}
