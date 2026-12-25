package bugcrowd

// Bugcrowd Hacker API (docs.bugcrowd.com/hacker-api): a personal access token
// ("Token <id>:<secret>", made under Bugcrowd ▸ Settings ▸ API tokens) reads
// the engagements a researcher can see and their published scope. No session
// cookie, no sign-in, no WAF: it replaces the cookie scraping when an account
// carries one.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Seams for tests.
var (
	// APIBases are tried in order until one accepts the token: a token works
	// only on the platform (US or EU) where it was made.
	APIBases = []string{"https://hacker-api.bugcrowd.com", "https://hacker-api.eu.bugcrowd.net"}
	// APIPace spaces requests made with one token: Bugcrowd allows 60 reads a
	// minute per token.
	APIPace = 1100 * time.Millisecond
	// APIRetryCap is the longest a 429 Retry-After is honoured before giving up.
	APIRetryCap = time.Minute
)

var apiTokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,}:[A-Za-z0-9_-]{16,}$`)

// apiTokenValue is the "<id>:<secret>" part of a pasted token, with or
// without the leading "Token " Bugcrowd shows next to it.
func apiTokenValue(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 6 && strings.EqualFold(s[:6], "token ") {
		s = strings.TrimSpace(s[6:])
	}
	return s
}

// IsAPIToken reports whether s is a Hacker API token rather than a session
// cookie: "<id>:<secret>", optionally after "Token ". Session cookies never
// carry a colon.
func IsAPIToken(s string) bool { return apiTokenRE.MatchString(apiTokenValue(s)) }

// APIError is a refusal from the Hacker API.
type APIError struct {
	Status int
	Code   string // invalid_token, token_revoked, insufficient_scope, ...
	Detail string
}

func (e *APIError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("Bugcrowd API %d %s: %s", e.Status, e.Code, e.Detail)
	}
	return fmt.Sprintf("Bugcrowd API %d %s", e.Status, e.Code)
}

// APIErrorHint says what to do about a refusal, in the words of Settings.
func APIErrorHint(err error) string {
	var ae *APIError
	if !errors.As(err, &ae) {
		return err.Error()
	}
	switch ae.Code {
	case "invalid_token":
		return "Bugcrowd does not recognise this API token (check it was copied whole, including the part after the colon)"
	case "token_revoked":
		return "this API token was revoked on Bugcrowd — create a new one"
	case "token_expired":
		return "this API token has expired — create a new one"
	case "insufficient_scope":
		return "the token lacks a permission — create it with \"Read engagement list\" (and \"Read submissions\")"
	case "hacker_api_disabled":
		return "the Hacker API is not enabled for this Bugcrowd account"
	case "identity_not_verified":
		return "Bugcrowd requires identity verification before the API can be used"
	case "user_banned":
		return "Bugcrowd refused the token: the account is banned"
	case "rate_limited":
		return "Bugcrowd's rate limit (60 requests a minute) — try again in a minute"
	}
	if ae.Detail != "" {
		return ae.Detail
	}
	return ae.Error()
}

var (
	apiMu   sync.Mutex
	apiBase = map[string]string{}    // sha256(token) → the base URL that accepted it
	apiNext = map[string]time.Time{} // sha256(token) → earliest next request
)

func apiKey(token string) string {
	h := sha256.Sum256([]byte(apiTokenValue(token)))
	return hex.EncodeToString(h[:])
}

// apiWait spaces requests per token (APIPace apart), across goroutines.
func apiWait(key string) {
	apiMu.Lock()
	now := time.Now()
	at := apiNext[key]
	if at.Before(now) {
		at = now
	}
	apiNext[key] = at.Add(APIPace)
	apiMu.Unlock()
	if d := time.Until(at); d > 0 {
		time.Sleep(d)
	}
}

func apiClient() *http.Client { return &http.Client{Timeout: 30 * time.Second, Transport: Transport} }

// apiGet fetches path (with query q) from the base that accepts the token,
// finding it on first use. 429s wait for Retry-After (up to APIRetryCap).
func apiGet(token, path string, q url.Values) ([]byte, error) {
	key := apiKey(token)
	apiMu.Lock()
	base := apiBase[key]
	apiMu.Unlock()
	bases := APIBases
	if base != "" {
		bases = []string{base}
	}
	var lastErr error
	for _, b := range bases {
		body, err := apiDo(key, token, b+path, q)
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized && ae.Code == "invalid_token" && base == "" {
			lastErr = err // made on the other platform? try the next base
			continue
		}
		if err == nil || errors.As(err, &ae) {
			apiMu.Lock()
			apiBase[key] = b
			apiMu.Unlock()
		}
		return body, err
	}
	return nil, lastErr
}

func apiDo(key, token, u string, q url.Values) ([]byte, error) {
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	for attempt := 0; ; attempt++ {
		apiWait(key)
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Token "+apiTokenValue(token))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "AutoAR")
		resp, err := apiClient().Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			wait := APIPace
			if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s > 0 {
				wait = time.Duration(s) * time.Second
			}
			if attempt >= 2 || wait > APIRetryCap {
				return nil, &APIError{Status: 429, Code: "rate_limited", Detail: "rate limited (Retry-After " + resp.Header.Get("Retry-After") + ")"}
			}
			time.Sleep(wait)
			continue
		}
		if resp.StatusCode/100 != 2 {
			return nil, apiErrorFrom(resp.StatusCode, body)
		}
		return body, nil
	}
}

func apiErrorFrom(status int, body []byte) error {
	var e struct {
		Errors []struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	ae := &APIError{Status: status}
	if json.Unmarshal(body, &e) == nil && len(e.Errors) > 0 {
		ae.Code, ae.Detail = e.Errors[0].Code, e.Errors[0].Detail
	}
	if status == http.StatusForbidden && !json.Valid(body) { // the API always explains a refusal in JSON
		ae.Code, ae.Detail = "blocked", "a firewall page answered instead of the Bugcrowd API; try again in a few hours"
	}
	if ae.Code == "" {
		ae.Code = strings.ToLower(strings.ReplaceAll(http.StatusText(status), " ", "_"))
	}
	return ae
}

// Engagement is one engagement (program) the token can see.
type Engagement struct {
	ID            string // uuid, for the scope and brief endpoints
	Code          string // the slug in bugcrowd.com/engagements/<code>
	Name          string
	State         string // in_progress, in_progress_paused, ...
	Type          string // "Bug Bounty", "Pen Test", "Vulnerability Disclosure", ...
	Tagline       string
	Industry      string
	SafeHarbor    string
	IsDemo        bool
	OffersBounty  bool
	BriefURL      string // https://bugcrowd.com/engagements/<code>
	LastUpdatedAt string
}

type apiEngagement struct {
	ID         string `json:"id"`
	Attributes struct {
		Code           string `json:"code"`
		State          string `json:"state"`
		Name           string `json:"name"`
		EngagementType string `json:"engagement_type"`
		Tagline        string `json:"tagline"`
		SafeHarbor     string `json:"safe_harbor_status"`
		Industry       string `json:"industry"`
		IsDemo         bool   `json:"is_demo"`
		UpdatedAt      string `json:"updated_at"`
	} `json:"attributes"`
}

func (e apiEngagement) engagement() Engagement {
	a := e.Attributes
	t := strings.ToLower(a.EngagementType)
	return Engagement{
		ID: e.ID, Code: a.Code, Name: a.Name, State: a.State, Type: a.EngagementType,
		Tagline: a.Tagline, Industry: a.Industry, SafeHarbor: a.SafeHarbor, IsDemo: a.IsDemo,
		OffersBounty:  strings.Contains(t, "bounty"),
		BriefURL:      "https://bugcrowd.com/engagements/" + url.PathEscape(a.Code),
		LastUpdatedAt: a.UpdatedAt,
	}
}

type apiPagination struct {
	Offset     int  `json:"offset"`
	Limit      int  `json:"limit"`
	TotalCount int  `json:"total_count"`
	HasMore    bool `json:"has_more"`
}

// ListEngagements returns every engagement the token can see (the API lists
// only running ones: in_progress and in_progress_paused).
func ListEngagements(token string) ([]Engagement, error) {
	var out []Engagement
	for offset := 0; ; {
		body, err := apiGet(token, "/v1/engagements", url.Values{"limit": {"100"}, "offset": {strconv.Itoa(offset)}})
		if err != nil {
			return out, err
		}
		var page struct {
			Data []apiEngagement `json:"data"`
			Meta struct {
				Pagination apiPagination `json:"pagination"`
			} `json:"meta"`
			Pagination apiPagination `json:"pagination"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return out, fmt.Errorf("decode engagements: %w", err)
		}
		p := page.Pagination
		if p == (apiPagination{}) {
			p = page.Meta.Pagination
		}
		if page.Data == nil || len(page.Data) == 0 && p.HasMore {
			return out, fmt.Errorf("the Bugcrowd API returned no programs after the first %d", offset)
		}
		for _, e := range page.Data {
			if e.ID != "" && e.Attributes.Code != "" {
				out = append(out, e.engagement())
			}
		}
		if !p.HasMore {
			return out, nil
		}
		offset += len(page.Data)
	}
}

// CheckAPIToken asks the API for one engagement: valid, invalid (the token
// is refused — detail says why), blocked (rate limited) or error (network).
func CheckAPIToken(token string) (status, detail string) {
	body, err := apiGet(token, "/v1/engagements", url.Values{"limit": {"1"}})
	if err != nil {
		var ae *APIError
		switch {
		case errors.As(err, &ae) && ae.Status == http.StatusTooManyRequests:
			return "blocked", APIErrorHint(err)
		case errors.As(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden):
			return "invalid", APIErrorHint(err)
		case errors.As(err, &ae):
			return "error", APIErrorHint(err)
		}
		return "error", "could not reach the Bugcrowd API: " + err.Error()
	}
	var page struct {
		Meta struct {
			Pagination apiPagination `json:"pagination"`
		} `json:"meta"`
		Pagination apiPagination `json:"pagination"`
	}
	_ = json.Unmarshal(body, &page)
	n := page.Pagination.TotalCount
	if n == 0 {
		n = page.Meta.Pagination.TotalCount
	}
	return "valid", fmt.Sprintf("Hacker API token works · %d engagement(s) visible", n)
}

// ScopeTarget is one target of an engagement's scope.
type ScopeTarget struct {
	Type        string // website, api, ip_address, android, ...
	Value       string // name or URI ("REDACTED" while the engagement is paused)
	Description string
	Group       string
	Categories  []string
	// Reward range of the target's group, in cents (P1 max is the top).
	RewardMinCents int
	RewardMaxCents int
}

// Scope is an engagement's published scope.
type Scope struct {
	Published   bool // false: the engagement has no published scope
	InScope     []ScopeTarget
	OutOfScope  []ScopeTarget
	LastUpdated string
}

type apiBounds struct {
	Min *int `json:"min_cents"`
	Max *int `json:"max_cents"`
}

// EngagementScope reads the published scope of engagement id.
func EngagementScope(token, id string) (Scope, error) {
	body, err := apiGet(token, "/v1/engagements/"+url.PathEscape(id)+"/scope", nil)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound && ae.Code == "scope_not_published" {
			return Scope{}, nil
		}
		return Scope{}, err
	}
	var raw struct {
		Data *json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(body, &raw)
	if raw.Data != nil {
		body = *raw.Data
	}
	var s struct {
		LastUpdated string `json:"last_updated_at"`
		InScope     []struct {
			Type        string   `json:"type"`
			Value       *string  `json:"value"`
			Description *string  `json:"description"`
			Group       *string  `json:"target_group_name"`
			Categories  []string `json:"categories"`
			Reward      *struct {
				P1, P2, P3, P4, P5 *apiBounds
			} `json:"reward_range"`
		} `json:"in_scope"`
		OutOfScope []struct {
			Type   string  `json:"type"`
			Value  *string `json:"value"`
			Reason *string `json:"reason"`
		} `json:"out_of_scope"`
	}
	if err := json.Unmarshal(body, &s); err != nil {
		return Scope{}, fmt.Errorf("decode scope: %w", err)
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return strings.TrimSpace(*p)
	}
	out := Scope{Published: true, LastUpdated: s.LastUpdated}
	for _, t := range s.InScope {
		st := ScopeTarget{Type: t.Type, Value: str(t.Value), Description: str(t.Description), Group: str(t.Group), Categories: t.Categories}
		if t.Reward != nil {
			for _, b := range []*apiBounds{t.Reward.P1, t.Reward.P2, t.Reward.P3, t.Reward.P4, t.Reward.P5} {
				if b == nil {
					continue
				}
				if b.Max != nil && *b.Max > st.RewardMaxCents {
					st.RewardMaxCents = *b.Max
				}
				if b.Min != nil && *b.Min > 0 && (st.RewardMinCents == 0 || *b.Min < st.RewardMinCents) {
					st.RewardMinCents = *b.Min
				}
			}
		}
		out.InScope = append(out.InScope, st)
	}
	for _, t := range s.OutOfScope {
		out.OutOfScope = append(out.OutOfScope, ScopeTarget{Type: t.Type, Value: str(t.Value), Description: str(t.Reason)})
	}
	return out, nil
}

// EngagementBrief reads the published brief of engagement id as one markdown text, ""
// when none is published. The brief leaves out the scope.
func EngagementBrief(token, id string) (string, error) {
	body, err := apiGet(token, "/v1/engagements/"+url.PathEscape(id)+"/brief", nil)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound && ae.Code == "brief_not_published" {
			return "", nil
		}
		return "", err
	}
	var raw struct {
		Data *json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(body, &raw)
	if raw.Data != nil {
		body = *raw.Data
	}
	var b struct {
		Description string `json:"description"`
		Targets     string `json:"targets_overview"`
		Additional  string `json:"additional_information"`
		SafeHarbor  string `json:"safe_harbor_status"`
		Disclosure  struct {
			Coordinated *bool `json:"coordinated_disclosure"`
		} `json:"disclosure"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		return "", fmt.Errorf("decode brief: %w", err)
	}
	var parts []string
	for _, p := range []struct{ title, text string }{
		{"", b.Description}, {"## Targets\n\n", b.Targets}, {"## Additional information\n\n", b.Additional},
	} {
		if t := strings.TrimSpace(p.text); t != "" {
			parts = append(parts, p.title+t)
		}
	}
	if len(parts) == 0 {
		return "", nil
	}
	if b.SafeHarbor != "" {
		parts = append(parts, "Safe harbor: "+b.SafeHarbor)
	}
	if b.Disclosure.Coordinated != nil && !*b.Disclosure.Coordinated {
		parts = append(parts, "Coordinated disclosure: no")
	}
	return strings.Join(parts, "\n\n"), nil
}

// Submission is one of the hacker's own reports, as GET /v1/submissions
// lists it. The list carries no submit date and no reward.
type Submission struct {
	ID             string
	EngagementID   string
	Title          string
	State          string // new, triaged, unresolved, resolved, informational, not_applicable, out_of_scope, not_reproducible
	Severity       string // p1_critical … p5_informational, "" when unset
	NeedsAction    bool
	LastActivityAt time.Time
	URL            string
}

// ListSubmissions pages through the token owner's submissions. The token needs
// the "Read submissions" scope (insufficient_scope otherwise).
func ListSubmissions(token string) ([]Submission, error) {
	var out []Submission
	for offset := 0; offset < 20000; {
		body, err := apiGet(token, "/v1/submissions", url.Values{"limit": {"100"}, "offset": {strconv.Itoa(offset)}})
		if err != nil {
			return out, err
		}
		var page struct {
			Data []struct {
				ID           string `json:"id"`
				EngagementID string `json:"engagement_id"`
				Title        string `json:"title"`
				State        string `json:"state"`
				Severity     string `json:"severity"`
				NeedsAction  bool   `json:"needs_action"`
				LastActivity string `json:"last_activity_at"`
				Attributes   struct {
					EngagementID string `json:"engagement_id"`
					Title        string `json:"title"`
					State        string `json:"state"`
					Severity     string `json:"severity"`
					NeedsAction  bool   `json:"needs_your_action"`
					LastActivity string `json:"last_activity_at"`
					Draft        bool   `json:"draft"`
				} `json:"attributes"`
			} `json:"data"`
			Pagination apiPagination `json:"pagination"`
			Meta       struct {
				Pagination apiPagination `json:"pagination"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return out, fmt.Errorf("decode submissions: %w", err)
		}
		for _, d := range page.Data {
			a := d.Attributes
			s := Submission{
				ID: d.ID, EngagementID: firstNonEmpty(d.EngagementID, a.EngagementID), Title: firstNonEmpty(d.Title, a.Title),
				State: firstNonEmpty(d.State, a.State), Severity: firstNonEmpty(d.Severity, a.Severity),
				NeedsAction: d.NeedsAction || a.NeedsAction,
			}
			if d.ID == "" || a.Draft {
				continue
			}
			if t, err := time.Parse(time.RFC3339, firstNonEmpty(d.LastActivity, a.LastActivity)); err == nil {
				s.LastActivityAt = t
			}
			s.URL = "https://bugcrowd.com/submissions/" + url.PathEscape(d.ID)
			out = append(out, s)
		}
		p := page.Pagination
		if p == (apiPagination{}) {
			p = page.Meta.Pagination
		}
		if !p.HasMore || len(page.Data) == 0 {
			return out, nil
		}
		offset += len(page.Data)
	}
	return out, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}
