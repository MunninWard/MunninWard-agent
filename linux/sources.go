//go:build linux

package linux

import (
	"errors"
	"os"

	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/internal/config"
	"github.com/MunninWard/MuninnWard/apps/munninWard-agent/internal/logs"
)

// errNotSupported mirrors platform.ErrNotSupported (the platform package imports this one's
// interface, not the other way around).
var errNotSupported = errors.New("log source not supported on Linux")

// LogSource builds journald, syslog and file sources. Paths are read under MUNINNWARD_HOST_ROOT
// when the agent runs in a container.
func (p *Platform) LogSource(spec config.LogSource, minSeverity string, state *logs.StateStore) (logs.Source, error) {
	switch spec.Type {
	case "journald":
		return &journaldSource{unit: spec.Target, minSeverity: minSeverity, directory: p.journalDirectory(), state: state}, nil
	case "syslog":
		path := spec.Target
		if path == "" {
			for _, candidate := range []string{"/var/log/syslog", "/var/log/messages"} {
				if _, err := os.Stat(p.root + candidate); err == nil {
					path = candidate
					break
				}
			}
		}
		if path == "" {
			return nil, errors.New("no syslog file found (/var/log/syslog or /var/log/messages)")
		}
		return &logs.FileSource{Pattern: p.root + path, Origin: "syslog:" + path, State: state}, nil
	case "file":
		if spec.Target == "" {
			return nil, errors.New("a file source needs a path")
		}
		return &logs.FileSource{Pattern: p.root + spec.Target, Origin: "file:" + spec.Target, State: state}, nil
	default:
		return nil, errNotSupported
	}
}
