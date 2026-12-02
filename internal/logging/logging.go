// Package logging is the agent's one place for logging: it builds the slog logger the rest of the
// agent receives, and logs errors and panics at the boundaries (main, goroutines, the service).
// Inner code returns errors with context instead of logging them itself.
package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime/debug"
	"sync/atomic"
	"time"
)

var current atomic.Pointer[slog.Logger]

func init() { current.Store(New(os.Stderr)) }

// New builds the agent's logger: JSON lines at info level and above, written to w.
func New(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// SetOutput makes the central logger write to w (the console, or the service's log file) and
// returns it. Until it is called, the logger writes to standard error.
func SetOutput(w io.Writer) *slog.Logger {
	logger := New(w)
	current.Store(logger)
	return logger
}

// Logger is the central logger.
func Logger() *slog.Logger { return current.Load() }

// LogError logs err with optional key/value attributes.
func LogError(err error, attrs ...any) {
	if err == nil {
		return
	}
	Logger().Error(err.Error(), append([]any{"err", err}, attrs...)...)
}

// Recover logs a panic with its stack instead of letting it end the process silently. Use it as
// the first deferred call of a goroutine: defer logging.Recover("name").
func Recover(name string) {
	if r := recover(); r != nil {
		logPanic(name, r)
	}
}

// RecoverExit logs a panic like Recover and then exits with code, so a service manager sees a
// failure and restarts the agent. For main: defer logging.RecoverExit("main", 1).
func RecoverExit(name string, code int) {
	if r := recover(); r != nil {
		logPanic(name, r)
		os.Exit(code)
	}
}

// Catch runs fn and turns a panic in it into a returned error (logged with its stack), for
// goroutines whose result someone waits for.
func Catch(name string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(name, r)
			err = fmt.Errorf("%s: panic: %v", name, r)
		}
	}()
	return fn()
}

// Supervise runs a long-lived loop. When fn panics, the panic is logged and fn starts again after
// restartDelay (doubling up to a minute); it returns when fn returns or ctx ends.
func Supervise(ctx context.Context, name string, restartDelay time.Duration, fn func(ctx context.Context)) {
	delay := restartDelay
	for {
		if !panicked(name, ctx, fn) {
			return
		}
		Logger().Warn("restarting after panic", "goroutine", name, "in", delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, time.Minute)
	}
}

func panicked(name string, ctx context.Context, fn func(ctx context.Context)) (didPanic bool) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(name, r)
			didPanic = true
		}
	}()
	fn(ctx)
	return false
}

func logPanic(name string, r any) {
	Logger().Error("panic", "goroutine", name, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
}
