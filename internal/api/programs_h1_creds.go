package api

// HackerOne credential client — authenticated webapp GraphQL (hackerone.com/graphql),
// using a pasted per-account web session (cookie + CSRF). Verified 2026-10-28:
// session cookie + x-csrf-token alone return HTTP 200 JSON (no cf_clearance, works
// off-IP → viable from prod). Operations captured from the live webapp; see the
// query consts below. Scope ids AND credential state come from the web GraphQL
// (structured_scopes) in a single paginated query per program — NOT the REST
// hacker API, which rate-limits aggressively (429). DiscoveryQuery yields the
// program handles.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/tidwall/gjson"
)

const h1GraphQLURL = "https://hackerone.com/graphql"

// h1UA mirrors a real browser UA; H1's edge is friendlier to a browser-like UA.
const h1UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"

// Captured GraphQL operations (trimmed to the fields we use).
const (
	h1DiscoveryQuery = `query DiscoveryQuery($query: OpportunitiesQuery!, $filter: QueryInput!, $from: Int, $size: Int, $sort: [SortInput!], $post_filters: OpportunitiesFilterInput) {
  opportunities_search(query: $query, filter: $filter, from: $from, size: $size, sort: $sort, post_filters: $post_filters) {
    nodes { ... on OpportunityDocument { id handle name state offers_bounties __typename } __typename }
    total_count __typename
  }
}`
	h1CurrentUserQuery = `query CurrentUser { me { id _id username __typename } }`
	h1ScopeCredQuery   = `query ClaimCredentialRowWrapperQuery($handle: String!, $scope: Int!) {
  team(handle: $handle) {
    structured_scopes(id: $scope) {
      nodes { id _id asset_identifier claimed_credential { id credentials __typename } credential_inquiry { id description __typename } __typename }
      __typename
    }
    __typename
  }
}`
	h1ScopeListQuery = `query ClaimCredentialsListQuery($handle: String!, $first: Int, $after: String) {
  team(handle: $handle) {
    structured_scopes(first: $first, after: $after) {
      nodes { id _id asset_identifier claimed_credential { id credentials __typename } credential_inquiry { id description __typename } __typename }
      pageInfo { hasNextPage endCursor __typename }
      __typename
    }
    __typename
  }
}`
	h1ClaimInquiryMutation = `mutation createCredentialInquiryResponse($credential_inquiry_id: ID!, $details: String!, $consented: Boolean!) {
  createCredentialInquiryResponse(input: {credential_inquiry_id: $credential_inquiry_id, details: $details, consented: $consented}) {
    was_successful
    credential_inquiry_response { id __typename }
    errors { nodes { message __typename } __typename }
    __typename
  }
}`
)

type h1CredProgram struct {
	Handle string
	Name   string
	State  string
}

func h1Body(op, query string, vars map[string]any) string {
	b, _ := json.Marshal(map[string]any{"operationName": op, "query": query, "variables": vars})
	return string(b)
}

// h1GQL posts one GraphQL request with the account's web session. Returns the raw
// body + HTTP status. A non-200, or a 200 whose body carries auth errors, means
// the session is stale (caller marks it expired).
func h1GQL(sess *db.H1WebSession, body string) (string, int, error) {
	req, err := http.NewRequest("POST", h1GraphQLURL, strings.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Cookie", "__Host-session="+strings.TrimSpace(sess.SessionCookie))
	req.Header.Set("x-csrf-token", strings.TrimSpace(sess.CSRFToken))
	req.Header.Set("User-Agent", h1UA)
	req.Header.Set("Origin", "https://hackerone.com")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return string(raw), resp.StatusCode, nil
}

// h1SessionDead reports whether a response indicates the session is no longer
// valid (so the engine flags SESSION EXPIRED instead of churning).
func h1SessionDead(raw string, status int) bool {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return true
	}
	if status == http.StatusOK {
		// 200 with no data and an auth-ish error → dead session / bad CSRF.
		if !gjson.Get(raw, "data").Exists() {
			errs := strings.ToLower(gjson.Get(raw, "errors").String())
			if strings.Contains(errs, "auth") || strings.Contains(errs, "csrf") || strings.Contains(errs, "sign in") || strings.Contains(errs, "unauthenticated") {
				return true
			}
		}
	}
	return false
}

// ── H1 credential-sweep rate limiter ────────────────────────────────────────
//
// The daily credential sweep walks EVERY credential-bearing program of every
// session-backed account — a few hundred GraphQL calls in a burst if left
// ungated. H1 tolerates interactive use, not a bot-shaped full pass, so the
// sweep now draws from a token bucket: default 10 requests per 30-minute
// window (owner's ask). Settings, tunable live from Settings ▸ …:
//
//	H1_CRED_RATE_MAX        requests per window (default 10; 0 = unlimited)
//	H1_CRED_RATE_WINDOW_MIN window length in minutes (default 30)
//
// Consequence by design: a full pass now trickles for hours in the background
// instead of finishing in two minutes. Operator-triggered single actions
// (Claim now, program detail) are NOT gated — only the sweep's page loops are.

var (
	h1RateMu     sync.Mutex
	h1RateWindow time.Time
	h1RateUsed   int
)

// h1CredRateConfig resolves the live budget; a var so tests can shrink the
// window without sleeping real minutes.
var h1CredRateConfig = func() (max int, window time.Duration) {
	max = db.GetSettingInt("H1_CRED_RATE_MAX", 10)
	window = time.Duration(db.GetSettingInt("H1_CRED_RATE_WINDOW_MIN", 30)) * time.Minute
	return max, window
}

// h1CredRateGate blocks until one credential-sweep request is within budget.
func h1CredRateGate() {
	const recheckSlack = 100 * time.Millisecond
	for {
		max, window := h1CredRateConfig()
		if max <= 0 || window <= 0 {
			return // unlimited
		}
		h1RateMu.Lock()
		now := time.Now()
		if h1RateWindow.IsZero() || now.Sub(h1RateWindow) >= window {
			h1RateWindow, h1RateUsed = now, 0
		}
		if h1RateUsed < max {
			h1RateUsed++
			h1RateMu.Unlock()
			return
		}
		wait := window - now.Sub(h1RateWindow) + recheckSlack
		h1RateMu.Unlock()
		if wait > 0 {
			time.Sleep(wait)
		}
	}
}

// h1CurrentUsername returns the session's H1 username (for display + a liveness check).
func h1CurrentUsername(sess *db.H1WebSession) (string, error) {
	raw, status, err := h1GQL(sess, h1Body("CurrentUser", h1CurrentUserQuery, map[string]any{}))
	if err != nil {
		return "", err
	}
	if h1SessionDead(raw, status) {
		return "", fmt.Errorf("H1 session invalid (status %d)", status)
	}
	// A live session always resolves a username; an empty one means the cookie no
	// longer authenticates (e.g. returns data.me = null) — treat it as expired.
	uname := gjson.Get(raw, "data.me.username").String()
	if strings.TrimSpace(uname) == "" {
		return "", fmt.Errorf("H1 session invalid (no authenticated user)")
	}
	return uname, nil
}

// h1DiscoverCredPrograms lists the account's programs that have credentials set up.
func h1DiscoverCredPrograms(sess *db.H1WebSession) ([]h1CredProgram, error) {
	const pageSize = 50
	const maxPrograms = 400
	filter := map[string]any{
		"bool": map[string]any{"filter": []any{
			map[string]any{"bool": map[string]any{"must_not": map[string]any{"term": map[string]any{"team_type": "Engagements::Assessment"}}}},
			nil,
			map[string]any{"bool": map[string]any{"filter": []any{map[string]any{"term": map[string]any{"credentials_set_up": true}}}}},
		}},
	}
	var out []h1CredProgram
	for from := 0; from < maxPrograms; from += pageSize {
		vars := map[string]any{
			"size": pageSize, "from": from, "query": map[string]any{}, "filter": filter,
			"sort":         []any{map[string]any{"field": "launched_at", "direction": "DESC"}},
			"post_filters": map[string]any{"my_programs": true},
		}
		h1CredRateGate() // sweep budget — see the limiter block above
		raw, status, err := h1GQL(sess, h1Body("DiscoveryQuery", h1DiscoveryQuery, vars))
		if err != nil {
			return out, err
		}
		if h1SessionDead(raw, status) {
			return out, fmt.Errorf("H1 session invalid (status %d)", status)
		}
		nodes := gjson.Get(raw, "data.opportunities_search.nodes")
		if !nodes.Exists() || len(nodes.Array()) == 0 {
			break
		}
		for _, n := range nodes.Array() {
			h := strings.TrimSpace(n.Get("handle").String())
			if h == "" {
				continue
			}
			out = append(out, h1CredProgram{Handle: h, Name: n.Get("name").String(), State: n.Get("state").String()})
		}
		total := int(gjson.Get(raw, "data.opportunities_search.total_count").Int())
		if from+pageSize >= total {
			break
		}
	}
	return out, nil
}

// h1ScopeCred is one structured scope with its credential state, read from the
// web GraphQL in one shot (no REST, no per-scope round-trips).
type h1ScopeCred struct {
	ScopeID     int
	Asset       string
	Credentials string // claimed_credential.credentials — "" when not claimed
	InquiryID   string // credential_inquiry.id — "" when none
	InquiryDesc string // what the program asks for (often names a REQUIRED email domain)
}

// h1ListScopeCreds returns every structured scope of a program together with its
// credential state, via the authenticated web GraphQL (paginated). This replaces
// the REST hacker-API scope-id lookup, which rate-limits aggressively (429).
func h1ListScopeCreds(sess *db.H1WebSession, handle string) ([]h1ScopeCred, error) {
	if !validProgramHandle(handle) {
		return nil, fmt.Errorf("invalid handle")
	}
	var out []h1ScopeCred
	after := ""
	for range 25 { // cap 25×100 scopes — safety bound
		vars := map[string]any{"handle": handle, "first": 100}
		if after != "" {
			vars["after"] = after
		}
		h1CredRateGate() // sweep budget — see the limiter block above
		raw, status, err := h1GQL(sess, h1Body("ClaimCredentialsListQuery", h1ScopeListQuery, vars))
		if err != nil {
			return out, err
		}
		if h1SessionDead(raw, status) {
			return out, fmt.Errorf("H1 session invalid (status %d)", status)
		}
		ss := gjson.Get(raw, "data.team.structured_scopes")
		for _, n := range ss.Get("nodes").Array() {
			sid := int(n.Get("_id").Int())
			if sid == 0 {
				continue
			}
			out = append(out, h1ScopeCred{
				ScopeID:     sid,
				Asset:       n.Get("asset_identifier").String(),
				Credentials: n.Get("claimed_credential.credentials").String(),
				InquiryID:   n.Get("credential_inquiry.id").String(),
				InquiryDesc: n.Get("credential_inquiry.description").String(),
			})
		}
		if !ss.Get("pageInfo.hasNextPage").Bool() {
			break
		}
		if after = ss.Get("pageInfo.endCursor").String(); after == "" {
			break
		}
	}
	return out, nil
}

// h1GetPolicy returns a program's policy/rules markdown via the authenticated web
// GraphQL (same session as the credential path).
func h1GetPolicy(sess *db.H1WebSession, handle string) (string, error) {
	const q = `query ProgramPolicyQuery($handle: String!) { team(handle: $handle) { policy __typename } }`
	raw, status, err := h1GQL(sess, h1Body("ProgramPolicyQuery", q, map[string]any{"handle": handle}))
	if err != nil {
		return "", err
	}
	if h1SessionDead(raw, status) {
		return "", fmt.Errorf("H1 session invalid (status %d)", status)
	}
	return gjson.Get(raw, "data.team.policy").String(), nil
}

// h1FetchScopeCred reads one scope's credential state: the already-claimed secret
// (if any) and/or the credential-inquiry gid (claimable by submitting an email).
func h1FetchScopeCred(sess *db.H1WebSession, handle string, scopeID int) (credentials, inquiryID, asset string, err error) {
	raw, status, e := h1GQL(sess, h1Body("ClaimCredentialRowWrapperQuery", h1ScopeCredQuery, map[string]any{"handle": handle, "scope": scopeID}))
	if e != nil {
		return "", "", "", e
	}
	if h1SessionDead(raw, status) {
		return "", "", "", fmt.Errorf("H1 session invalid (status %d)", status)
	}
	node := gjson.Get(raw, "data.team.structured_scopes.nodes.0")
	return node.Get("claimed_credential.credentials").String(),
		node.Get("credential_inquiry.id").String(),
		node.Get("asset_identifier").String(), nil
}

// h1ClaimInquiry submits an inquiry response (email) to claim credentials.
func h1ClaimInquiry(sess *db.H1WebSession, inquiryID, email string) (bool, string, error) {
	if inquiryID == "" || email == "" {
		return false, "", fmt.Errorf("inquiry id and email required")
	}
	raw, status, err := h1GQL(sess, h1Body("createCredentialInquiryResponse", h1ClaimInquiryMutation,
		map[string]any{"credential_inquiry_id": inquiryID, "details": email, "consented": true}))
	if err != nil {
		return false, raw, err
	}
	if h1SessionDead(raw, status) {
		return false, raw, fmt.Errorf("H1 session invalid (status %d)", status)
	}
	if gjson.Get(raw, "data.createCredentialInquiryResponse.was_successful").Bool() {
		return true, raw, nil
	}
	// was_successful=false carries the reason in errors.nodes[].message — without
	// reading it the UI could only say "not successful", which hid the benign
	// "already submitted" case behind what looked like a hard failure.
	var msgs []string
	for _, m := range gjson.Get(raw, "data.createCredentialInquiryResponse.errors.nodes.#.message").Array() {
		if v := strings.TrimSpace(m.String()); v != "" {
			msgs = append(msgs, v)
		}
	}
	if len(msgs) > 0 {
		return false, raw, fmt.Errorf("%s", strings.Join(msgs, "; "))
	}
	return false, raw, nil
}

// h1InquiryDetails builds the message submitted as the inquiry response. The
// program's prompt is free text and varies: some ask for the email the account
// was registered under, others for the HackerOne username. Sending the email
// unconditionally (as this did) answers the wrong question for the username
// ones, and H1 allows only ONE response, so it can't be corrected afterwards.
// When the prompt is ambiguous we send both, labelled.
func h1InquiryDetails(desc, username, email string) string {
	d := strings.ToLower(desc)
	wantsUser := strings.Contains(d, "username") || strings.Contains(d, "handle")
	wantsEmail := strings.Contains(d, "email") || h1InquiryRequiredDomain(desc) != ""
	username, email = strings.TrimSpace(username), strings.TrimSpace(email)
	switch {
	case wantsUser && !wantsEmail && username != "":
		return username
	case wantsEmail && !wantsUser && email != "":
		return email
	}
	switch {
	case username != "" && email != "":
		return fmt.Sprintf("HackerOne username: %s - Email: %s", username, email)
	case email != "":
		return email
	default:
		return username
	}
}

// h1InquiryRequiredDomain extracts an email domain a credential inquiry demands
// ("must be a @wearehackerone.com email domain"). H1 accepts ONE response per
// inquiry and exposes no way to amend it, so submitting an address that doesn't
// satisfy the program burns the claim permanently — we refuse instead of guessing.
var h1ReqDomainRe = regexp.MustCompile(`@([a-z0-9][a-z0-9.-]*\.[a-z]{2,})`)

func h1InquiryRequiredDomain(desc string) string {
	m := h1ReqDomainRe.FindStringSubmatch(strings.ToLower(desc))
	if len(m) > 1 {
		return m[1]
	}
	return ""
}
