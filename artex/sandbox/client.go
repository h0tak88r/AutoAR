package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is the panel-side HTTP client for artex-runner.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// NewClient constructs a runner client. Ambient HTTP_PROXY is explicitly disabled
// (Proxy: nil) so panel->runner calls on runner-net are never proxied.
// Keep-alives are off: every call gets a fresh connection, so no response
// state can carry into a later exec call. Exec calls run for seconds to
// minutes, so the extra dial on the local runner network is negligible
// (issue 1191 saw worker output inside a later response status line).
func NewClient(baseURL, token string) *Client {
	tr := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 0, // exec calls can run up to MaxTimeoutMS
	}
	return &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:   strings.TrimSpace(token),
		http: &http.Client{
			Transport: tr,
			// Never follow a redirect: it could carry the bearer token or task payload elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Runner failures that a second attempt can fix: the panel and the runner share
// a Docker network, so a runner restart makes its name unresolvable for a
// moment, and a 5xx on a read is worth retrying once the runner is back.
const (
	runnerRetries   = 2
	runnerRetryBase = 300 * time.Millisecond
)

// runnerStatusError carries a non-2xx runner response so the retry decision can
// read the status code without parsing the message.
type runnerStatusError struct {
	code int
	msg  string
}

func (e *runnerStatusError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.code, e.msg) }

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, out any) error {
	if c == nil || c.baseURL == "" {
		return fmt.Errorf("%w: runner URL is empty", ErrRunnerUnavailable)
	}
	var raw []byte
	if reqBody != nil {
		var err error
		raw, err = json.Marshal(reqBody)
		if err != nil {
			return err
		}
	}
	var lastErr error
	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return fmt.Errorf("%w: %w", ErrRunnerCanceled, ctx.Err())
			case <-time.After(time.Duration(attempt) * runnerRetryBase):
			}
		}
		lastErr = c.doOnce(ctx, method, path, raw, out)
		if lastErr == nil {
			return nil
		}
		if attempt >= runnerRetries || !retryableRunnerFailure(lastErr, method) {
			return lastErr
		}
	}
}

// retryableRunnerFailure reports whether a failed call can be attempted again.
// A dial failure never reached the runner, so retrying it cannot repeat a
// command; a 5xx is retried only for a read.
func retryableRunnerFailure(err error, method string) bool {
	if errors.Is(err, ErrBadRequest) || errors.Is(err, ErrUnauthorized) ||
		errors.Is(err, ErrNotFound) || errors.Is(err, ErrDockerUnavailable) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	var status *runnerStatusError
	if errors.As(err, &status) {
		return method == http.MethodGet && status.code >= 500
	}
	return false
}

func (c *Client) doOnce(ctx context.Context, method, path string, raw []byte, out any) error {
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %w", ErrRunnerCanceled, ctx.Err())
		}
		return fmt.Errorf("%w: %w", ErrRunnerUnavailable, err)
	}
	defer resp.Body.Close()

	// Cap error/JSON reads to 4 MiB (ExecResponse carries <= 2 MiB of stdout+stderr + JSON overhead).
	respRaw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %w", ErrRunnerCanceled, ctx.Err())
		}
		return fmt.Errorf("%w: read response: %v", ErrRunnerUnavailable, err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%w: %w", ErrRunnerUnavailable, &runnerStatusError{code: resp.StatusCode, msg: "redirects are not followed"})
	}
	if resp.StatusCode >= 400 {
		msg := strings.TrimSpace(string(respRaw))
		switch resp.StatusCode {
		case http.StatusBadRequest:
			return fmt.Errorf("%w: %s", ErrBadRequest, msg)
		case http.StatusUnauthorized:
			return fmt.Errorf("%w: %s", ErrUnauthorized, msg)
		case http.StatusNotFound:
			return fmt.Errorf("%w: %s", ErrNotFound, msg)
		case http.StatusConflict:
			return fmt.Errorf("%w: %s", ErrDockerUnavailable, msg)
		case http.StatusGone:
			return fmt.Errorf("%w: %s", ErrWorkerReplaced, msg)
		default:
			return fmt.Errorf("%w: %w", ErrRunnerUnavailable, &runnerStatusError{code: resp.StatusCode, msg: msg})
		}
	}
	if out != nil && len(respRaw) > 0 {
		if err := json.Unmarshal(respRaw, out); err != nil {
			return fmt.Errorf("decode runner response: %w", err)
		}
	}
	return nil
}

// Health calls GET /v1/health.
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	var out HealthResponse
	err := c.doJSON(ctx, http.MethodGet, "/v1/health", nil, &out)
	// Older runners may return a full health report on 409. Keep it out of user-facing errors.
	if errors.Is(err, ErrDockerUnavailable) {
		return out, ErrDockerUnavailable
	}
	return out, err
}

// Exec calls POST /v1/tasks/{id}/exec.
func (c *Client) Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return ExecResponse{}, err
	}
	profile, err := NormalizeWorkerMemoryProfile(string(req.WorkerMemoryProfile))
	if err != nil {
		return ExecResponse{}, err
	}
	req.WorkerMemoryProfile = WireWorkerMemoryProfile(profile)
	var out ExecResponse
	endpoint := "/exec"
	if req.WorkerMemoryProfile == WorkerMemoryProfileHeavy {
		endpoint = "/exec-heavy"
	}
	err = c.doJSON(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+endpoint, req, &out)
	return out, err
}

// CancelExec calls POST /v1/tasks/{id}/exec/{exec_id}/cancel.
func (c *Client) CancelExec(ctx context.Context, taskID, execID string) error {
	if err := ValidateTaskID(taskID); err != nil {
		return err
	}
	if err := ValidateExecID(execID); err != nil {
		return err
	}
	var out CancelExecResponse
	return c.doJSON(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+"/exec/"+url.PathEscape(execID)+"/cancel", nil, &out)
}

// Kill calls POST /v1/tasks/{id}/kill.
func (c *Client) Kill(ctx context.Context, taskID string) (KillResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return KillResponse{}, err
	}
	var out KillResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+"/kill", nil, &out)
	return out, err
}

// Delete calls DELETE /v1/tasks/{id}.
func (c *Client) Delete(ctx context.Context, taskID string) (DeleteResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return DeleteResponse{}, err
	}
	var out DeleteResponse
	err := c.doJSON(ctx, http.MethodDelete, "/v1/tasks/"+url.PathEscape(taskID), nil, &out)
	return out, err
}

// DeleteIfCurrent removes only the sandbox observed in the runner inventory.
func (c *Client) DeleteIfCurrent(ctx context.Context, taskID, generation string) (DeleteResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return DeleteResponse{}, err
	}
	if generation == "" {
		return DeleteResponse{}, ErrBadRequest
	}
	var out DeleteResponse
	err := c.doJSON(ctx, http.MethodDelete, "/v1/tasks/"+url.PathEscape(taskID)+"/idle?generation="+url.QueryEscape(generation), nil, &out)
	return out, err
}

// EnsureEgressDial calls POST /v1/tasks/{id}/egress-dial to ensure the task's
// egress proxy is running with the latest scope, deny rules, and capture state,
// returning its panel-dial listener address and per-task authentication token.
func (c *Client) EnsureEgressDial(ctx context.Context, taskID string, req EgressDialRequest) (EgressDialResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return EgressDialResponse{}, err
	}
	var out EgressDialResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+"/egress-dial", req, &out)
	return out, err
}
