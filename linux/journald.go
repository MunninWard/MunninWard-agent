//go:build linux

package linux

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/logs"
)

// journaldSource follows the systemd journal through journalctl (no cgo, works with every
// journal format the host's journalctl understands). The cursor of the last stored entry is
// kept, so a restart continues where it stopped.
type journaldSource struct {
	unit        string
	minSeverity string
	directory   string // a mounted host journal (container mode)
	state       *logs.StateStore
}

func (j *journaldSource) Name() string {
	if j.unit != "" {
		return "journald:" + j.unit
	}
	return "journald"
}

func (j *journaldSource) key() string { return "journald:" + j.unit }

func (j *journaldSource) Run(ctx context.Context, emit func(logs.Event)) error {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return errors.New("journalctl was not found (the system journal is not available)")
	}
	var cursor string
	j.state.Get(j.key(), &cursor)
	cmd := exec.CommandContext(ctx, sysTool("journalctl"), journalctlArgs(cursor, j.unit, j.minSeverity, j.directory)...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("journalctl output: %w", err)
	}
	var stderr limitedBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start journalctl: %w", err)
	}

	save := time.NewTicker(2 * time.Second)
	defer save.Stop()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	lines := make(chan []byte)
	go func() {
		defer logging.Recover("journalctl reader")
		defer close(lines)
		for scanner.Scan() {
			line := append([]byte(nil), scanner.Bytes()...)
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			j.savePosition()
			_ = cmd.Wait() // killed by the context: its error says nothing
			return nil
		case <-save.C:
			j.savePosition()
		case line, ok := <-lines:
			if !ok {
				j.savePosition()
				err := cmd.Wait()
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("journalctl stopped: %v %s", err, stderr.String())
			}
			entry, valid := parseJournalLine(line)
			if !valid {
				continue
			}
			origin := entry.Unit
			if origin == "" {
				origin = entry.Identifier
			}
			fields := map[string]any{}
			if entry.Unit != "" {
				fields["unit"] = entry.Unit
			}
			if entry.Identifier != "" {
				fields["identifier"] = entry.Identifier
			}
			if entry.PID != "" {
				fields["pid"] = entry.PID
			}
			if sender := entry.sender(); len(sender) > 0 {
				fields["journal"] = sender
			}
			cursor := entry.Cursor
			emit(logs.Event{
				Time:     entry.Time,
				Severity: journalSeverity(entry.Priority),
				Category: "system",
				Message:  entry.Message,
				Origin:   "journald:" + origin,
				Fields:   fields,
				Commit:   func() { j.state.Set(j.key(), cursor) },
			})
		}
	}
}

// limitedBuffer keeps the first bytes of journalctl's error output for the failure message.
type limitedBuffer struct{ data []byte }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := 512 - len(b.data); room > 0 {
		b.data = append(b.data, p[:min(len(p), room)]...)
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return string(b.data) }

// journalDirectory is the host's persistent journal when the agent runs in a container.
func (p *Platform) journalDirectory() string {
	if p.root == "" {
		return ""
	}
	for _, dir := range []string{p.root + "/var/log/journal", p.root + "/run/log/journal"} {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
	}
	return ""
}

// savePosition stores the journal cursor; a failure means lines may be read again after a restart.
func (j *journaldSource) savePosition() {
	if err := j.state.Save(); err != nil {
		logging.LogError(fmt.Errorf("save journald position: %w", err), "unit", j.unit)
	}
}
