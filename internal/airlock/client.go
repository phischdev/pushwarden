// Package airlock talks to Airlock's management API (v0.4.1).
package airlock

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
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

var (
	// ErrGone: the request or grant no longer exists, for example because it expired or was decided elsewhere.
	ErrGone = errors.New("airlock: no longer exists")
	// ErrUnavailable: Airlock does not answer, or answers with an error. After Approve it is open whether the
	// approval arrived; the caller must then look at Pending and never send again.
	ErrUnavailable = errors.New("airlock: unavailable")
	// ErrNoSession: the request has no session that a session_only grant could be bound to.
	ErrNoSession = errors.New("airlock: request without a session")
	// ErrScopeUnsupported: Airlock rejects the grant scope (0.4.1 does not know "call", issue 222).
	ErrScopeUnsupported = errors.New("airlock: grant scope not supported")
)

// Variables instead of constants, so tests need neither 5 s nor 16 MiB.
var (
	requestTimeout = 5 * time.Second
	maxBody        = int64(16 << 20)
	// The list of open requests may be larger than all other answers.
	maxPendingBody = int64(64 << 20)
)

type Client struct {
	base   string
	secret string
	hc     *http.Client

	// receipts: Airlock's audit log says what a login covered (covered_by).
	receipts atomic.Bool
	// chains: Airlock's audit log has the call chain (caused_by, trace_id).
	chains atomic.Bool

	policyMu    sync.Mutex // never held during a call to Airlock
	policyAt    time.Time
	policyTried time.Time
	policy      Policy
	policyFetch chan struct{} // closed when the running fetch ends; nil if none is running
}

// errTooLarge is also ErrUnavailable; only the audit log asks again for less.
var errTooLarge = fmt.Errorf("%w: answer too large", ErrUnavailable)

func New(baseURL, secret string, hc *http.Client) *Client {
	var cp http.Client
	if hc != nil {
		cp = *hc
	}
	// A redirect would take the bearer header along.
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{base: strings.TrimRight(baseURL, "/"), secret: secret, hc: &cp}
}

// do sends exactly one request. Error texts contain neither the URL nor the secret.
func (c *Client) do(ctx context.Context, method, path string, body []byte, limit int64) (int, []byte, error) {
	rctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(rctx, method, c.base+path, rd)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: invalid address", ErrUnavailable)
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return 0, nil, fmt.Errorf("%w: timeout", ErrUnavailable)
		}
		return 0, nil, fmt.Errorf("%w: connection failed", ErrUnavailable)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		return 0, nil, fmt.Errorf("%w: answer incomplete", ErrUnavailable)
	}
	if int64(len(data)) > limit {
		return 0, nil, errTooLarge
	}
	return resp.StatusCode, data, nil
}

// check maps status codes to errors; nil for 2xx.
func (c *Client) check(status int, data []byte, goneOn404 bool) error {
	switch {
	case status >= 200 && status < 300:
		return nil
	case goneOn404 && (status == 404 || status == 409 || status == 410):
		return ErrGone
	case status == 400:
		return fmt.Errorf("airlock: request rejected: %s", c.message(data))
	default:
		return fmt.Errorf("%w: HTTP %d", ErrUnavailable, status)
	}
}

// get returns the body of a 2xx answer.
func (c *Client) get(ctx context.Context, path string, limit int64) ([]byte, error) {
	status, data, err := c.do(ctx, http.MethodGet, path, nil, limit)
	if err != nil {
		return nil, err
	}
	if err := c.check(status, data, false); err != nil {
		return nil, err
	}
	return data, nil
}

func (c *Client) getJSON(ctx context.Context, path string, limit int64, out any) error {
	data, err := c.get(ctx, path, limit)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: answer not readable", ErrUnavailable)
	}
	return nil
}

// send makes one change whose answer does not matter. If ctx has already ended, nothing goes out and the plain
// context error says so; after that point the error is always ErrUnavailable, see unsure.
func (c *Client) send(ctx context.Context, method, path string, body []byte, goneOn404 bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	status, data, err := c.do(ctx, method, path, body, maxBody)
	if err != nil {
		return unsure(ctx, err)
	}
	return c.check(status, data, goneOn404)
}

// message reads Airlock's error text, shortened and without the secret.
func (c *Client) message(data []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	msg := string(data)
	if json.Unmarshal(data, &e) == nil && e.Error != "" {
		msg = e.Error
	}
	if c.secret != "" {
		msg = strings.ReplaceAll(msg, c.secret, "***")
	}
	if utf8.RuneCountInString(msg) > 200 {
		msg = string([]rune(msg)[:200]) + "…"
	}
	return fmt.Sprintf("%q", msg)
}

// unsure: if the caller gives up, the decision may already be on its way. That counts like a connection error
// (ErrUnavailable); the context error stays visible too.
func unsure(ctx context.Context, err error) error {
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) && !errors.Is(err, ErrUnavailable) {
		return fmt.Errorf("%w: cancelled: %w", ErrUnavailable, err)
	}
	return err
}

func escID(id string) (string, error) {
	if id == "" {
		return "", errors.New("airlock: empty ID")
	}
	return url.PathEscape(id), nil
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}
