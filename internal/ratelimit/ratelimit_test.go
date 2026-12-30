package ratelimit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEndpointFor(t *testing.T) {
	cases := map[string]string{
		"wss://log.example.com/v1/connect":       "https://log.example.com/v1/rate-limit",
		"wss://example.com/siem/v1/connect":      "https://example.com/siem/v1/rate-limit",
		"wss://log.example.com/v1/connect/":      "https://log.example.com/v1/rate-limit",
		"https://log.example.com/v1/connect?x=1": "https://log.example.com/v1/rate-limit",
	}
	for in, want := range cases {
		got, err := EndpointFor(in)
		if err != nil {
			t.Fatalf("EndpointFor(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("EndpointFor(%q) = %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"ws://log.example.com/v1/connect", "http://log.example.com", "not a url", ""} {
		if _, err := EndpointFor(bad); err == nil {
			t.Fatalf("EndpointFor(%q) accepted an address it must refuse", bad)
		}
	}
}

func TestParseRefusesOutOfRange(t *testing.T) {
	if _, err := Parse([]byte(`{"policies":[{"key":"a","max":0,"windowSeconds":60}]}`)); err == nil {
		t.Fatal("max 0 was accepted")
	}
	if _, err := Parse([]byte(`{"policies":[{"key":"a","max":1,"windowSeconds":0}]}`)); err == nil {
		t.Fatal("window 0 was accepted")
	}
	if _, err := Parse([]byte(`not json`)); err == nil {
		t.Fatal("invalid JSON was accepted")
	}
	config, err := Parse([]byte(`{"revision":3,"policies":[{"key":"agent.events.per_minute","scope":"agent","dimension":"events","max":6000,"windowSeconds":60}]}`))
	if err != nil || len(config.Policies) != 1 || config.Policies[0].Max != 6000 {
		t.Fatalf("valid configuration: %+v, %v", config, err)
	}
}

func TestBucketTakesWithinBudgetAndDoesNotConsumeWhenRefused(t *testing.T) {
	now := time.Unix(1000, 0)
	b := newBucket(Policy{Key: "k", Max: 10, WindowSeconds: 10}, now) // one unit per second
	if wait := b.take(10, now); wait != 0 {
		t.Fatalf("full budget refused: wait %v", wait)
	}
	if wait := b.take(5, now); wait != 5*time.Second {
		t.Fatalf("wait = %v, want 5s", wait)
	}
	// Refused calls consume nothing: after 5 s the 5 units are there.
	if wait := b.take(5, now.Add(5*time.Second)); wait != 0 {
		t.Fatalf("after waiting, wait = %v, want 0", wait)
	}
}

func TestBucketSendsOversizedBatchOnceFull(t *testing.T) {
	now := time.Unix(0, 0)
	b := newBucket(Policy{Key: "k", Max: 10, WindowSeconds: 10}, now)
	if wait := b.take(500, now); wait != 0 {
		t.Fatalf("oversized batch on a full bucket waited %v", wait)
	}
}

// fakeGateway serves GET /v1/rate-limit with a counter of requests.
func fakeGateway(t *testing.T, handle func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v1/rate-limit" {
			http.NotFound(w, r)
			return
		}
		handle(w, r)
	}))
	t.Cleanup(server.Close)
	return server, &hits
}

const configBody = `{"revision":1,"policies":[{"key":"agent.events.per_minute","scope":"agent","dimension":"events","max":60,"windowSeconds":60}]}`

func gatewayURL(server *httptest.Server) string {
	return "wss://" + strings.TrimPrefix(server.URL, "https://") + "/v1/connect"
}

func TestRefreshLoadsLimitsAndKeepsThemOn304(t *testing.T) {
	server, hits := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte(configBody))
	})
	client, err := NewClient(gatewayURL(server), Options{HTTP: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := client.Current(); len(got) != 1 || got[0].Max != 60 {
		t.Fatalf("limits = %+v", got)
	}
	if err := client.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if client.Current() == nil {
		t.Fatal("a 304 dropped the limits")
	}
	if hits.Load() != 2 {
		t.Fatalf("hits = %d, want 2", hits.Load())
	}
}

func TestConcurrentRefreshesShareOneRequest(t *testing.T) {
	release := make(chan struct{})
	server, hits := fakeGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = w.Write([]byte(configBody))
	})
	client, _ := NewClient(gatewayURL(server), Options{HTTP: server.Client()})
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = client.Refresh(context.Background())
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}

func TestFailureKeepsLastGoodLimitsAndReportsOnce(t *testing.T) {
	fail := atomic.Bool{}
	server, _ := fakeGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(configBody))
	})
	var reports []error
	client, _ := NewClient(gatewayURL(server), Options{HTTP: server.Client(), Report: func(err error) { reports = append(reports, err) }})
	ctx := context.Background()
	_ = client.Refresh(ctx)
	fail.Store(true)
	_ = client.Refresh(ctx)
	_ = client.Refresh(ctx)
	if client.Current() == nil {
		t.Fatal("a failed refresh dropped the limits")
	}
	if len(reports) != 1 {
		t.Fatalf("reports = %d, want 1", len(reports))
	}
}

func TestOlderGatewayWithoutEndpointSendsUnpaced(t *testing.T) {
	server, _ := fakeGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no", http.StatusNotFound)
	})
	client, _ := NewClient(gatewayURL(server), Options{HTTP: server.Client(), ReadyTimeout: time.Hour})
	client.Start(context.Background())
	// The 404 is answered at once, so a flush does not wait for limits that never come.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if client.Reserve(EventsPolicyKey, 1) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("a gateway without the endpoint still holds back events")
}

func TestReserveWaitsWhileLoadingAndStopsAfterTimeout(t *testing.T) {
	now := time.Unix(5000, 0)
	client, _ := NewClient("wss://log.example.com/v1/connect", Options{
		Now:          func() time.Time { return now },
		ReadyTimeout: 10 * time.Second,
	})
	client.mu.Lock()
	client.startedAt = now
	client.mu.Unlock()
	if wait := client.Reserve(EventsPolicyKey, 1); wait != notReadyWait {
		t.Fatalf("while loading, wait = %v, want %v", wait, notReadyWait)
	}
	now = now.Add(11 * time.Second)
	if wait := client.Reserve(EventsPolicyKey, 1); wait != 0 {
		t.Fatalf("after the timeout, wait = %v, want 0", wait)
	}
}

func TestReserveRefusesAboveTheLimitAndRecovers(t *testing.T) {
	server, _ := fakeGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(configBody)) // 60 events per minute
	})
	now := time.Unix(10_000, 0)
	client, _ := NewClient(gatewayURL(server), Options{HTTP: server.Client(), Now: func() time.Time { return now }})
	if err := client.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if wait := client.Reserve(EventsPolicyKey, 60); wait != 0 {
		t.Fatalf("within budget, wait = %v", wait)
	}
	if wait := client.Reserve(EventsPolicyKey, 30); wait != 30*time.Second {
		t.Fatalf("over budget, wait = %v, want 30s", wait)
	}
	now = now.Add(30 * time.Second)
	if wait := client.Reserve(EventsPolicyKey, 30); wait != 0 {
		t.Fatalf("after 30 s, wait = %v", wait)
	}
}

func TestNilClientImposesNoLimits(t *testing.T) {
	var client *Client
	if wait := client.Reserve(EventsPolicyKey, 100); wait != 0 {
		t.Fatalf("nil client waited %v", wait)
	}
	client.Start(context.Background())
	client.Trigger(context.Background())
	client.Touch(context.Background())
	if err := client.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
}
