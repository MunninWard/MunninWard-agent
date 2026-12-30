// Package ratelimit keeps the server-set rate limits of the agent. The server is the authority: the agent paces
// its event batches by the limit so that the gateway rarely refuses one, and it refreshes the limits at start,
// after a rate-limit refusal and once a day while it is active. A failed refresh keeps the last good limits; an
// agent that has none sends without pacing after ReadyTimeout, as it did before this package existed.
package ratelimit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

const (
	// Path is served on the gateway host, next to /v1/connect, under the same prefix.
	Path = "/v1/rate-limit"
	// EventsPolicyKey is the policy that limits the events one agent may deliver per minute.
	EventsPolicyKey = "agent.events.per_minute"
	// DefaultReadyTimeout is how long a send waits for the limits before it goes out without them.
	DefaultReadyTimeout = 10 * time.Second
	// DefaultRefreshAfter refreshes the limits this long after the last successful fetch, while active.
	DefaultRefreshAfter = 24 * time.Hour

	fetchTimeout = 10 * time.Second
	maxBodyBytes = 64 << 10
	// notReadyWait is how long a flush waits before it looks again, while the limits are still loading.
	notReadyWait = 100 * time.Millisecond
)

// Policy is one limit as the server serves it.
type Policy struct {
	Key           string `json:"key"`
	Scope         string `json:"scope"`
	Dimension     string `json:"dimension"`
	Max           int    `json:"max"`
	WindowSeconds int    `json:"windowSeconds"`
}

// Config is the body of GET /rate-limit.
type Config struct {
	GeneratedAt string   `json:"generatedAt"`
	Revision    int      `json:"revision"`
	Policies    []Policy `json:"policies"`
}

// Parse reads a configuration. Any value out of range refuses the whole answer, so a bad answer cannot set a limit.
func Parse(data []byte) (Config, error) {
	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return Config{}, fmt.Errorf("read the rate limit configuration: %w", err)
	}
	for _, policy := range config.Policies {
		if policy.Key == "" || policy.Max < 1 || policy.WindowSeconds < 1 || policy.WindowSeconds > 86_400 {
			return Config{}, fmt.Errorf("rate limit %q is out of range", policy.Key)
		}
	}
	return config, nil
}

// EndpointFor returns the address of GET /rate-limit for a gateway address (wss://host/prefix/v1/connect). Only
// encrypted addresses are accepted: the limits are not fetched over plain HTTP.
func EndpointFor(gateway string) (string, error) {
	parsed, err := url.Parse(strings.TrimRight(gateway, "/"))
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid gateway URL %q", gateway)
	}
	switch parsed.Scheme {
	case "wss", "https":
		parsed.Scheme = "https"
	default:
		return "", fmt.Errorf("gateway URL must start with wss:// or https://, got %q", gateway)
	}
	base := strings.TrimSuffix(parsed.Path, protocol.ConnectPath)
	parsed.Path = strings.TrimRight(base, "/") + Path
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String(), nil
}

// Options configure a Client. Zero values use the defaults.
type Options struct {
	HTTP         *http.Client
	Now          func() time.Time
	ReadyTimeout time.Duration
	RefreshAfter time.Duration
	// Report receives a problem with the limits. It is called once per failure streak.
	Report func(error)
}

// Client holds the current limits and paces against them. A nil *Client is valid and imposes no limits.
type Client struct {
	endpoint     string
	http         *http.Client
	now          func() time.Time
	readyTimeout time.Duration
	refreshAfter time.Duration
	report       func(error)

	mu          sync.Mutex
	config      *Config
	etag        string
	fetchedAt   time.Time
	startedAt   time.Time
	unsupported bool
	warned      bool
	inflight    chan struct{}
	buckets     map[string]*bucket
	ready       chan struct{}
	readyOnce   sync.Once
}

// NewClient returns a client for a gateway address. An address that cannot be used returns an error; the caller
// then runs without limits.
func NewClient(gateway string, options Options) (*Client, error) {
	endpoint, err := EndpointFor(gateway)
	if err != nil {
		return nil, err
	}
	client := &Client{
		endpoint:     endpoint,
		http:         options.HTTP,
		now:          options.Now,
		readyTimeout: options.ReadyTimeout,
		refreshAfter: options.RefreshAfter,
		report:       options.Report,
		buckets:      map[string]*bucket{},
		ready:        make(chan struct{}),
	}
	if client.http == nil {
		client.http = &http.Client{Timeout: fetchTimeout}
	}
	if client.now == nil {
		client.now = time.Now
	}
	if client.readyTimeout <= 0 {
		client.readyTimeout = DefaultReadyTimeout
	}
	if client.refreshAfter <= 0 {
		client.refreshAfter = DefaultRefreshAfter
	}
	if client.report == nil {
		client.report = func(error) {}
	}
	return client, nil
}

// Start begins the first fetch in the background. It returns at once.
func (c *Client) Start(ctx context.Context) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.startedAt.IsZero() {
		c.startedAt = c.now()
	}
	c.mu.Unlock()
	go func() { _ = c.Refresh(ctx) }()
}

// Refresh fetches the limits. Concurrent calls share one request. A failure keeps the last good limits.
func (c *Client) Refresh(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.inflight != nil {
		wait := c.inflight
		c.mu.Unlock()
		select {
		case <-wait:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	done := make(chan struct{})
	c.inflight = done
	c.mu.Unlock()

	err := c.fetch(ctx)

	c.mu.Lock()
	c.inflight = nil
	c.mu.Unlock()
	close(done)
	return err
}

// Trigger refreshes in the background, after a refusal that says the limits may have changed.
func (c *Client) Trigger(ctx context.Context) {
	if c == nil {
		return
	}
	c.mu.Lock()
	skip := c.unsupported
	c.mu.Unlock()
	if !skip {
		go func() { _ = c.Refresh(ctx) }()
	}
}

// Touch is called on activity: it refreshes when the limits are a day old.
func (c *Client) Touch(ctx context.Context) {
	if c == nil {
		return
	}
	c.mu.Lock()
	due := c.config != nil && !c.unsupported && c.inflight == nil && c.now().Sub(c.fetchedAt) >= c.refreshAfter
	c.mu.Unlock()
	if due {
		go func() { _ = c.Refresh(ctx) }()
	}
}

// Reserve takes units from the policy's budget if they fit and returns 0. Otherwise it takes nothing and returns
// how long to wait. It never blocks: the caller keeps the events buffered and tries again later. While the limits
// are still loading it asks for a short wait, and after ReadyTimeout it stops waiting.
func (c *Client) Reserve(key string, units int) time.Duration {
	if c == nil || units <= 0 {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.config == nil {
		if c.unsupported || c.startedAt.IsZero() || now.Sub(c.startedAt) >= c.readyTimeout {
			return 0
		}
		return notReadyWait
	}
	policy, ok := c.policy(key)
	if !ok {
		return 0
	}
	b, ok := c.buckets[key]
	if !ok {
		b = newBucket(policy, now)
		c.buckets[key] = b
	}
	return b.take(units, now)
}

// Current returns the limits in use, or nil when none are known. For diagnostics and tests.
func (c *Client) Current() []Policy {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.config == nil {
		return nil
	}
	return append([]Policy(nil), c.config.Policies...)
}

func (c *Client) policy(key string) (Policy, bool) {
	for _, policy := range c.config.Policies {
		if policy.Key == key {
			return policy, true
		}
	}
	return Policy{}, false
}

func (c *Client) fetch(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint, nil)
	if err != nil {
		c.fail(fmt.Errorf("build the rate limit request: %w", err))
		return err
	}
	request.Header.Set("Accept", "application/json")
	c.mu.Lock()
	etag := c.etag
	c.mu.Unlock()
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}
	response, err := c.http.Do(request)
	if err != nil {
		c.fail(fmt.Errorf("could not load the rate limit configuration: %w", err))
		return err
	}
	defer func() { _ = response.Body.Close() }()

	switch {
	case response.StatusCode == http.StatusNotModified:
		c.succeed(nil, "")
		return nil
	case response.StatusCode == http.StatusNotFound:
		// An older gateway without the endpoint: send unpaced, and do not ask again until restarted.
		c.mu.Lock()
		c.unsupported = true
		c.mu.Unlock()
		c.markReady()
		return nil
	case response.StatusCode < 200 || response.StatusCode > 299:
		err := fmt.Errorf("the gateway answered %d for the rate limit configuration", response.StatusCode)
		c.fail(err)
		return err
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes))
	if err != nil {
		c.fail(fmt.Errorf("read the rate limit configuration: %w", err))
		return err
	}
	config, err := Parse(body)
	if err != nil {
		// An answer that is not a configuration: this address has no endpoint behind it.
		c.mu.Lock()
		c.unsupported = true
		c.mu.Unlock()
		c.markReady()
		c.report(fmt.Errorf("the rate limit configuration could not be read; sending without pacing: %w", err))
		return nil
	}
	c.succeed(&config, response.Header.Get("ETag"))
	return nil
}

// succeed stores a new configuration. A nil configuration (304) keeps the current one.
func (c *Client) succeed(config *Config, etag string) {
	c.mu.Lock()
	if config != nil {
		c.config = config
		c.etag = etag
		c.buckets = map[string]*bucket{}
	}
	c.fetchedAt = c.now()
	c.warned = false
	c.mu.Unlock()
	c.markReady()
}

func (c *Client) markReady() {
	c.readyOnce.Do(func() { close(c.ready) })
}

// fail keeps the last good limits and reports the problem once per failure streak.
func (c *Client) fail(err error) {
	c.mu.Lock()
	first := !c.warned
	c.warned = true
	c.mu.Unlock()
	if first {
		c.report(fmt.Errorf("%w; the last known limits are kept", err))
	}
}

// bucket is a token bucket for one policy: max units per window, refilled evenly.
type bucket struct {
	max     float64
	perSec  float64
	tokens  float64
	updated time.Time
}

func newBucket(policy Policy, now time.Time) *bucket {
	return &bucket{
		max:     float64(policy.Max),
		perSec:  float64(policy.Max) / float64(policy.WindowSeconds),
		tokens:  float64(policy.Max),
		updated: now,
	}
}

// take consumes units if they are available and returns 0; otherwise it consumes nothing and returns the wait.
func (b *bucket) take(units int, now time.Time) time.Duration {
	b.tokens = math.Min(b.max, b.tokens+now.Sub(b.updated).Seconds()*b.perSec)
	b.updated = now
	need := math.Min(float64(units), b.max) // a batch larger than the window is sent once the window is full
	if b.tokens >= need {
		b.tokens -= need
		return 0
	}
	wait := (need - b.tokens) / b.perSec
	return time.Duration(math.Ceil(wait*1000)) * time.Millisecond
}
