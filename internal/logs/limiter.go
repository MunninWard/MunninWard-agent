package logs

import (
	"fmt"
	"sync"
	"time"
)

// Limiter caps the events of one source per second (a token bucket). Lines over the limit are
// counted, and Summary turns the count into one event so the platform sees that lines were
// skipped instead of silently missing them.
type Limiter struct {
	mu         sync.Mutex
	perSecond  float64
	burst      float64
	tokens     float64
	last       time.Time
	suppressed int
}

func NewLimiter(perSecond, burst int) *Limiter {
	return &Limiter{perSecond: float64(perSecond), burst: float64(burst), tokens: float64(burst)}
}

// Allow takes one token; false means the line is suppressed.
func (l *Limiter) Allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() {
		l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.perSecond)
	}
	l.last = now
	if l.tokens >= 1 {
		l.tokens--
		return true
	}
	l.suppressed++
	return false
}

// Summary returns an event for lines suppressed since the last call, if any.
func (l *Limiter) Summary(source string, now time.Time) (Event, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.suppressed == 0 {
		return Event{}, false
	}
	count := l.suppressed
	l.suppressed = 0
	return Event{
		Time:     now,
		Severity: "warning",
		Category: "agent",
		Action:   "agent.logs.suppressed",
		Message:  fmt.Sprintf("%d log lines from %s were not sent: more than %.0f lines per second", count, source, l.perSecond),
		Fields:   map[string]any{"source": source, "suppressed": count},
	}, true
}
