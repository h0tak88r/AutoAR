package captchasolver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Backend identifies a solver service.
type Backend string

const (
	Backend2Captcha    Backend = "2captcha"
	BackendAntiCaptcha Backend = "anticaptcha"
	BackendCapSolver   Backend = "capsolver"
)

// ChallengeType is the kind of CAPTCHA to solve.
type ChallengeType string

const (
	TypeRecaptchaV2  ChallengeType = "recaptcha_v2"
	TypeRecaptchaV3  ChallengeType = "recaptcha_v3"
	TypeHCaptcha     ChallengeType = "hcaptcha"
	TypeTurnstile    ChallengeType = "turnstile"
	TypeImageCaptcha ChallengeType = "image"
)

// Request describes a CAPTCHA to be solved.
type Request struct {
	Type      ChallengeType `json:"type"`
	SiteKey   string        `json:"site_key"`
	PageURL   string        `json:"page_url"`
	ImageB64  string        `json:"image_b64,omitempty"`
	Action    string        `json:"action,omitempty"`
	MinScore  float64       `json:"min_score,omitempty"`
	Invisible bool          `json:"invisible,omitempty"`
}

// Result is a solved CAPTCHA token/answer.
type Result struct {
	Token   string        `json:"token"`
	Backend Backend       `json:"backend"`
	Elapsed time.Duration `json:"elapsed_ms"`
	Cost    float64       `json:"cost,omitempty"`
}

// Solver sends challenges to a third-party solving service and returns tokens.
type Solver struct {
	Backend Backend
	APIKey  string
	Client  *http.Client
	Timeout time.Duration
}

// New creates a solver for the given backend.
func New(backend Backend, apiKey string) *Solver {
	return &Solver{
		Backend: backend,
		APIKey:  apiKey,
		Client:  &http.Client{Timeout: 30 * time.Second},
		Timeout: 120 * time.Second,
	}
}

// Solve submits the CAPTCHA and polls until it is solved or the timeout fires.
func (s *Solver) Solve(ctx context.Context, req Request) (*Result, error) {
	switch s.Backend {
	case Backend2Captcha:
		return s.solve2Captcha(ctx, req)
	case BackendAntiCaptcha:
		return s.solveAntiCaptcha(ctx, req)
	case BackendCapSolver:
		return s.solveCapSolver(ctx, req)
	default:
		return nil, fmt.Errorf("unknown solver backend %q", s.Backend)
	}
}

// ── 2captcha ─────────────────────────────────────────────────────────────────

func (s *Solver) solve2Captcha(ctx context.Context, req Request) (*Result, error) {
	start := time.Now()
	taskID, err := s.twoCaptchaSubmit(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("2captcha submit: %w", err)
	}
	token, err := s.twoCaptchaPoll(ctx, taskID)
	if err != nil {
		return nil, fmt.Errorf("2captcha poll: %w", err)
	}
	return &Result{Token: token, Backend: Backend2Captcha, Elapsed: time.Since(start)}, nil
}

func (s *Solver) twoCaptchaSubmit(ctx context.Context, req Request) (string, error) {
	params := url.Values{
		"key":    {s.APIKey},
		"json":   {"1"},
		"method": {twoCaptchaMethod(req.Type)},
	}
	switch req.Type {
	case TypeRecaptchaV2, TypeRecaptchaV3:
		params.Set("googlekey", req.SiteKey)
		params.Set("pageurl", req.PageURL)
		if req.Type == TypeRecaptchaV3 {
			params.Set("version", "v3")
			if req.Action != "" {
				params.Set("action", req.Action)
			}
			if req.MinScore > 0 {
				params.Set("min_score", fmt.Sprintf("%.1f", req.MinScore))
			}
		}
		if req.Invisible {
			params.Set("invisible", "1")
		}
	case TypeHCaptcha:
		params.Set("sitekey", req.SiteKey)
		params.Set("pageurl", req.PageURL)
	case TypeTurnstile:
		params.Set("sitekey", req.SiteKey)
		params.Set("pageurl", req.PageURL)
	case TypeImageCaptcha:
		params.Set("method", "base64")
		params.Set("body", req.ImageB64)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", "https://2captcha.com/in.php", strings.NewReader(params.Encode()))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.Client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var r struct {
		Status  int    `json:"status"`
		Request string `json:"request"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", fmt.Errorf("parse response: %s", string(body))
	}
	if r.Status != 1 {
		return "", fmt.Errorf("rejected: %s", r.Request)
	}
	return r.Request, nil
}

func (s *Solver) twoCaptchaPoll(ctx context.Context, taskID string) (string, error) {
	deadline := time.Now().Add(s.Timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(5 * time.Second):
		}

		u := fmt.Sprintf("https://2captcha.com/res.php?key=%s&action=get&id=%s&json=1", url.QueryEscape(s.APIKey), url.QueryEscape(taskID))
		httpReq, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return "", err
		}
		resp, err := s.Client.Do(httpReq)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		var r struct {
			Status  int    `json:"status"`
			Request string `json:"request"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			continue
		}
		if r.Request == "CAPCHA_NOT_READY" {
			continue
		}
		if r.Status != 1 {
			return "", fmt.Errorf("failed: %s", r.Request)
		}
		return r.Request, nil
	}
	return "", fmt.Errorf("timeout after %s", s.Timeout)
}

func twoCaptchaMethod(t ChallengeType) string {
	switch t {
	case TypeRecaptchaV2, TypeRecaptchaV3:
		return "userrecaptcha"
	case TypeHCaptcha:
		return "hcaptcha"
	case TypeTurnstile:
		return "turnstile"
	default:
		return "base64"
	}
}

// ── anti-captcha ─────────────────────────────────────────────────────────────

func (s *Solver) solveAntiCaptcha(ctx context.Context, req Request) (*Result, error) {
	start := time.Now()
	taskID, err := s.antiCaptchaCreate(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("anticaptcha create: %w", err)
	}
	token, err := s.antiCaptchaPoll(ctx, taskID)
	if err != nil {
		return nil, fmt.Errorf("anticaptcha poll: %w", err)
	}
	return &Result{Token: token, Backend: BackendAntiCaptcha, Elapsed: time.Since(start)}, nil
}

func (s *Solver) antiCaptchaCreate(ctx context.Context, req Request) (int64, error) {
	task := map[string]any{"websiteURL": req.PageURL, "websiteKey": req.SiteKey}
	switch req.Type {
	case TypeRecaptchaV2:
		task["type"] = "RecaptchaV2TaskProxyless"
		if req.Invisible {
			task["isInvisible"] = true
		}
	case TypeRecaptchaV3:
		task["type"] = "RecaptchaV3TaskProxyless"
		if req.MinScore > 0 {
			task["minScore"] = req.MinScore
		}
		if req.Action != "" {
			task["pageAction"] = req.Action
		}
	case TypeHCaptcha:
		task["type"] = "HCaptchaTaskProxyless"
	case TypeTurnstile:
		task["type"] = "TurnstileTaskProxyless"
	case TypeImageCaptcha:
		task["type"] = "ImageToTextTask"
		task["body"] = req.ImageB64
	}

	payload, _ := json.Marshal(map[string]any{"clientKey": s.APIKey, "task": task})
	httpReq, err := http.NewRequestWithContext(ctx, "POST", "https://api.anti-captcha.com/createTask", strings.NewReader(string(payload)))
	if err != nil {
		return 0, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := s.Client.Do(httpReq)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var r struct {
		ErrorID   int    `json:"errorId"`
		ErrorCode string `json:"errorCode"`
		TaskID    int64  `json:"taskId"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return 0, fmt.Errorf("parse: %s", string(body))
	}
	if r.ErrorID != 0 {
		return 0, fmt.Errorf("%s", r.ErrorCode)
	}
	return r.TaskID, nil
}

func (s *Solver) antiCaptchaPoll(ctx context.Context, taskID int64) (string, error) {
	deadline := time.Now().Add(s.Timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(5 * time.Second):
		}

		payload, _ := json.Marshal(map[string]any{"clientKey": s.APIKey, "taskId": taskID})
		httpReq, err := http.NewRequestWithContext(ctx, "POST", "https://api.anti-captcha.com/getTaskResult", strings.NewReader(string(payload)))
		if err != nil {
			return "", err
		}
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := s.Client.Do(httpReq)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		var r struct {
			ErrorID  int    `json:"errorId"`
			Status   string `json:"status"`
			Solution struct {
				Token string `json:"gRecaptchaResponse"`
				Text  string `json:"text"`
			} `json:"solution"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			continue
		}
		if r.Status == "processing" {
			continue
		}
		if r.ErrorID != 0 {
			return "", fmt.Errorf("task failed")
		}
		token := r.Solution.Token
		if token == "" {
			token = r.Solution.Text
		}
		return token, nil
	}
	return "", fmt.Errorf("timeout after %s", s.Timeout)
}

// ── capsolver ────────────────────────────────────────────────────────────────

func (s *Solver) solveCapSolver(ctx context.Context, req Request) (*Result, error) {
	start := time.Now()
	taskID, err := s.capSolverCreate(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("capsolver create: %w", err)
	}
	token, err := s.capSolverPoll(ctx, taskID)
	if err != nil {
		return nil, fmt.Errorf("capsolver poll: %w", err)
	}
	return &Result{Token: token, Backend: BackendCapSolver, Elapsed: time.Since(start)}, nil
}

func (s *Solver) capSolverCreate(ctx context.Context, req Request) (string, error) {
	task := map[string]any{"websiteURL": req.PageURL, "websiteKey": req.SiteKey}
	switch req.Type {
	case TypeRecaptchaV2:
		task["type"] = "ReCaptchaV2TaskProxyLess"
		if req.Invisible {
			task["isInvisible"] = true
		}
	case TypeRecaptchaV3:
		task["type"] = "ReCaptchaV3TaskProxyLess"
		if req.MinScore > 0 {
			task["minScore"] = req.MinScore
		}
		if req.Action != "" {
			task["pageAction"] = req.Action
		}
	case TypeHCaptcha:
		task["type"] = "HCaptchaTaskProxyLess"
	case TypeTurnstile:
		task["type"] = "AntiTurnstileTaskProxyLess"
	case TypeImageCaptcha:
		task["type"] = "ImageToTextTask"
		task["body"] = req.ImageB64
	}

	payload, _ := json.Marshal(map[string]any{"clientKey": s.APIKey, "task": task})
	httpReq, err := http.NewRequestWithContext(ctx, "POST", "https://api.capsolver.com/createTask", strings.NewReader(string(payload)))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := s.Client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var r struct {
		ErrorID   int    `json:"errorId"`
		ErrorCode string `json:"errorCode"`
		TaskID    string `json:"taskId"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", fmt.Errorf("parse: %s", string(body))
	}
	if r.ErrorID != 0 {
		return "", fmt.Errorf("%s", r.ErrorCode)
	}
	return r.TaskID, nil
}

func (s *Solver) capSolverPoll(ctx context.Context, taskID string) (string, error) {
	deadline := time.Now().Add(s.Timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(3 * time.Second):
		}

		payload, _ := json.Marshal(map[string]any{"clientKey": s.APIKey, "taskId": taskID})
		httpReq, err := http.NewRequestWithContext(ctx, "POST", "https://api.capsolver.com/getTaskResult", strings.NewReader(string(payload)))
		if err != nil {
			return "", err
		}
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := s.Client.Do(httpReq)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		var r struct {
			ErrorID  int    `json:"errorId"`
			Status   string `json:"status"`
			Solution struct {
				Token string `json:"gRecaptchaResponse"`
				Text  string `json:"text"`
			} `json:"solution"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			continue
		}
		if r.Status == "processing" || r.Status == "idle" {
			continue
		}
		if r.ErrorID != 0 {
			return "", fmt.Errorf("task failed")
		}
		token := r.Solution.Token
		if token == "" {
			token = r.Solution.Text
		}
		return token, nil
	}
	return "", fmt.Errorf("timeout after %s", s.Timeout)
}
