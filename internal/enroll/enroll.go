// Package enroll talks to the gateway's HTTPS endpoints: enrolment with a single-use install
// token, and pairing ("Add existing agent") with a code shown on the machine.
package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

// ErrRejected is returned for a token or pairing the gateway did not accept.
var ErrRejected = errors.New("the platform rejected the request (token unknown, used or expired)")

// ErrPairingExpired means nobody entered the code in time.
var ErrPairingExpired = errors.New("the pairing code expired before it was entered")

// Client calls the gateway over HTTPS.
type Client struct {
	BaseURL string // https://agent.example.com (derived from the WSS URL)
	HTTP    *http.Client
}

// NewClient derives the HTTPS base from the gateway URL the user passed (wss:// or https://).
// Unencrypted addresses, and redirects to them, are refused outside dev mode.
func NewClient(gateway, mode string) (*Client, error) {
	parsed, err := url.Parse(strings.TrimRight(gateway, "/"))
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("invalid gateway URL %q", gateway)
	}
	switch parsed.Scheme {
	case "wss", "https":
		parsed.Scheme = "https"
	case "ws", "http":
		parsed.Scheme = "http" // dev mode only, checked below
	default:
		return nil, fmt.Errorf("gateway URL must start with wss:// or https://, got %q", gateway)
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, protocol.ConnectPath)
	if err := identity.CheckURL(mode, parsed.String()); err != nil {
		return nil, err
	}
	return &Client{
		BaseURL: parsed.String(),
		HTTP:    &http.Client{Timeout: 30 * time.Second, CheckRedirect: identity.CheckRedirect(mode)},
	}, nil
}

type envelope[T any] struct {
	Data T `json:"data"`
}

func (c *Client) do(ctx context.Context, method, path, bearer string, body any, out any) (int, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, fmt.Errorf("encode request to %s: %w", path, err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return 0, fmt.Errorf("build request to %s: %w", path, err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return 0, fmt.Errorf("reach gateway: %w", err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return res.StatusCode, fmt.Errorf("read gateway response: %w", err)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil && res.StatusCode < 300 {
			return res.StatusCode, fmt.Errorf("decode gateway response: %w", err)
		}
	}
	return res.StatusCode, nil
}

// Enroll exchanges the install token for an identity bound to the agent's public key.
func (c *Client) Enroll(ctx context.Context, req protocol.EnrollRequest) (protocol.Identity, error) {
	var out envelope[protocol.Identity]
	status, err := c.do(ctx, http.MethodPost, protocol.EnrollPath, "", req, &out)
	if err != nil {
		return protocol.Identity{}, err
	}
	switch {
	case status == http.StatusCreated:
		return out.Data, nil
	case status == http.StatusUnauthorized || status == http.StatusBadRequest:
		return protocol.Identity{}, ErrRejected
	default:
		return protocol.Identity{}, fmt.Errorf("enrolment failed with HTTP %d", status)
	}
}

// StartPairing asks for a code to show on the machine.
func (c *Client) StartPairing(ctx context.Context, req protocol.PairRequest) (protocol.PairResponse, error) {
	var out envelope[protocol.PairResponse]
	status, err := c.do(ctx, http.MethodPost, protocol.PairPath, "", req, &out)
	if err != nil {
		return protocol.PairResponse{}, err
	}
	if status != http.StatusCreated {
		return protocol.PairResponse{}, fmt.Errorf("pairing failed with HTTP %d", status)
	}
	return out.Data, nil
}

// WaitForPairing polls until a member entered the code (identity returned) or it expired.
func (c *Client) WaitForPairing(ctx context.Context, pairing protocol.PairResponse) (protocol.Identity, error) {
	interval := time.Duration(max(pairing.PollIntervalSec, 2)) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		var out envelope[protocol.PairStatus]
		status, err := c.do(ctx, http.MethodGet, protocol.PairPath+"/"+url.PathEscape(pairing.PairingID), pairing.PollSecret, nil, &out)
		switch {
		case err != nil:
			// Network trouble: keep polling until the context ends.
		case status == http.StatusGone || out.Data.Status == "expired":
			return protocol.Identity{}, ErrPairingExpired
		case status == http.StatusOK && out.Data.Status == "paired":
			return out.Data.Identity, nil
		case status == http.StatusNotFound:
			return protocol.Identity{}, ErrRejected
		}
		select {
		case <-ctx.Done():
			return protocol.Identity{}, ctx.Err()
		case <-ticker.C:
		}
	}
}
