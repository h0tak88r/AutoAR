package api

// YesWeHack program test-credential client.
//
// Discovery/read uses the REAL, user-scoped GET /user/credentials endpoint
// (ywhGetUserCredentials below), VERIFIED 2026-10-31 against the live API —
// credentials are per-hunter, paginated, grouped by credential_pool→program.
//
// WARNING: the per-program path constants below (ywhCredsListPathFmt /
// ywhCredsClaimPathFmt) are the ORIGINAL GUESS and are NOT how the engine reads
// credentials anymore; the list path returns a generic 404. They survive only
// behind the legacy ywhGetCredentials/ywhClaimCredential helpers (claim-now
// path) and remain UNVERIFIED — the real claim/request endpoint has not been
// captured yet. Every response's raw body is persisted (raw_json) for ground
// truth.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	ywhAPIBase = "https://api.yeswehack.com"
	// GET — list credential pools (and any already-assigned set) for a program.
	ywhCredsListPathFmt = "/programs/%s/credentials"
	// POST — claim/request a set from a specific pool.
	ywhCredsClaimPathFmt = "/programs/%s/credentials/%s/request"
)

// ywhCredPool is one credential pool as parsed from a YWH response (tolerant of
// unknown field names — see parseYWHCredPools).
type ywhCredPool struct {
	ID        string
	Name      string
	Assigned  bool   // this account already holds a set from this pool
	Available int    // remaining sets in the pool (0 when unknown/empty)
	Login     string // populated only when assigned
	Secret    string // populated only when assigned
	Raw       string // the pool's own JSON object
}

func ywhCredHTTPClient() *http.Client { return &http.Client{Timeout: 30 * time.Second} }

// ── /user/credentials — the REAL, user-scoped credential endpoint ──────────
// VERIFIED 2026-10-31 against the live API: YWH exposes a hunter's credentials
// per USER (every program at once, paginated), NOT per program. The guessed
// /programs/{slug}/credentials path above returns a generic 404 and is unused by
// the engine now. Response shape:
//
//	{ pagination:{page,nb_pages,results_per_page,nb_results},
//	  items:[ { id, login, password, status,            // status "A"=assigned
//	            credential_pool:{ title, slug, type,    // type classic|email
//	                              program:{ title, slug } } } ] }
const ywhUserCredsPathFmt = "/user/credentials?page=%d"

// ywhUserCred is one entry from GET /user/credentials.
type ywhUserCred struct {
	ID          int
	Login       string // set when assigned (status "A", classic pools)
	Secret      string
	Status      string // raw YWH status: "A" assigned, "R"/"REQ" requested/pending
	PoolSlug    string
	PoolName    string
	PoolType    string // "classic" (login/pass) or "email" (alias-based)
	ProgramSlug string
	ProgramName string
	Raw         string // the item's own JSON (ground truth for reveal)
}

// ywhGetUserCredentials pages through GET /user/credentials for one account token
// and returns every credential entry. Returns the first page's HTTP status so the
// caller can detect 401 (reauth) exactly as the program path did.
func ywhGetUserCredentials(token string) (creds []ywhUserCred, status int, err error) {
	client := ywhCredHTTPClient()
	const maxPages = 50 // hard page cap (safety)
	page, nbPages := 1, 1
	for page <= nbPages && page <= maxPages {
		req, e := http.NewRequest("GET", ywhAPIBase+fmt.Sprintf(ywhUserCredsPathFmt, page), nil)
		if e != nil {
			return creds, status, e
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Origin", "https://yeswehack.com")
		req.Header.Set("User-Agent", "AutoAR-Credentials/1.0")
		resp, e := client.Do(req)
		if e != nil {
			return creds, status, e
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if page == 1 {
			status = resp.StatusCode
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return creds, resp.StatusCode, fmt.Errorf("YWH user credentials (401): the token expired")
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return creds, resp.StatusCode, fmt.Errorf("YWH user credentials returned %d", resp.StatusCode)
		}
		parsed, np := parseYWHUserCreds(body)
		creds = append(creds, parsed...)
		if np > 0 {
			nbPages = np
		}
		page++
		if page <= nbPages {
			time.Sleep(credCallDelay)
		}
	}
	// Hitting the cap with pages still to go means this list is incomplete.
	// Report it instead of returning a partial one: callers treat a successful
	// return as authoritative for what the account holds, and would read the
	// missing entries as revoked credentials.
	if nbPages > maxPages {
		return creds, status, fmt.Errorf("YWH user credentials: %d pages exceeds the %d-page cap — list truncated", nbPages, maxPages)
	}
	return creds, status, nil
}

// parseYWHUserCreds extracts credential entries and the page count from a
// /user/credentials body. Each item's raw JSON is preserved; items with no
// resolvable program slug are skipped (can't attribute them to a program).
func parseYWHUserCreds(body []byte) ([]ywhUserCred, int) {
	var payload struct {
		Items      []json.RawMessage `json:"items"`
		Pagination struct {
			NbPages int `json:"nb_pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, 0
	}
	out := make([]ywhUserCred, 0, len(payload.Items))
	for _, raw := range payload.Items {
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		c := ywhUserCred{
			ID:     pickInt(m, "id"),
			Login:  pickStr(m, "login", "username", "user"),
			Secret: pickStr(m, "password", "secret", "value", "token"),
			Status: pickStr(m, "status", "state"),
			Raw:    string(raw),
		}
		if cp, ok := m["credential_pool"].(map[string]any); ok {
			c.PoolSlug = pickStr(cp, "slug", "id", "uuid")
			c.PoolName = pickStr(cp, "title", "name", "label")
			c.PoolType = pickStr(cp, "type")
			if pr, ok := cp["program"].(map[string]any); ok {
				c.ProgramSlug = pickStr(pr, "slug", "id")
				c.ProgramName = pickStr(pr, "title", "name")
			}
		}
		if c.ProgramSlug == "" {
			continue
		}
		out = append(out, c)
	}
	return out, payload.Pagination.NbPages
}

// ywhGetProgramRules returns a program's policy/rules text from the YWH program
// detail (prefers the markdown `rules` over `rules_html`).
func ywhGetProgramRules(token, slug string) (string, error) {
	req, e := http.NewRequest("GET", ywhAPIBase+"/programs/"+pathEscapeSlug(slug), nil)
	if e != nil {
		return "", e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", "https://yeswehack.com")
	req.Header.Set("User-Agent", "AutoAR-Credentials/1.0")
	resp, e := ywhCredHTTPClient().Do(req)
	if e != nil {
		return "", e
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("YWH program %q returned %d", slug, resp.StatusCode)
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return "", fmt.Errorf("YWH program %q: bad JSON", slug)
	}
	return pickStr(m, "rules", "rules_html"), nil
}

// ywhGetCredentials fetches the credential pools for a program. It returns the
// raw response body (always, even on non-2xx) plus the parsed pools and the
// HTTP status so the caller can distinguish 401 (reauth), 403 (blocked), 404
// (no credential feature) and 200.
func ywhGetCredentials(token, slug string) (raw string, pools []ywhCredPool, status int, err error) {
	url := ywhAPIBase + fmt.Sprintf(ywhCredsListPathFmt, pathEscapeSlug(slug))
	req, e := http.NewRequest("GET", url, nil)
	if e != nil {
		return "", nil, 0, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AutoAR-Credentials/1.0")
	resp, e := ywhCredHTTPClient().Do(req)
	if e != nil {
		return "", nil, 0, e
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	raw = string(body)
	status = resp.StatusCode
	if status == http.StatusUnauthorized {
		return raw, nil, status, fmt.Errorf("YWH credentials (401): the token expired")
	}
	if status < 200 || status >= 300 {
		return raw, nil, status, fmt.Errorf("YWH credentials for %q returned %d", slug, status)
	}
	return raw, parseYWHCredPools(body), status, nil
}

// ywhClaimCredential requests a set from a pool. Returns the raw body, the
// extracted login/secret (best effort), and the HTTP status.
func ywhClaimCredential(token, slug, poolID string) (raw string, login, secret string, status int, err error) {
	url := ywhAPIBase + fmt.Sprintf(ywhCredsClaimPathFmt, pathEscapeSlug(slug), pathEscapeSlug(poolID))
	req, e := http.NewRequest("POST", url, strings.NewReader("{}"))
	if e != nil {
		return "", "", "", 0, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "AutoAR-Credentials/1.0")
	resp, e := ywhCredHTTPClient().Do(req)
	if e != nil {
		return "", "", "", 0, e
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	raw = string(body)
	status = resp.StatusCode
	if status == http.StatusUnauthorized {
		return raw, "", "", status, fmt.Errorf("YWH claim (401): the token expired")
	}
	if status < 200 || status >= 300 {
		return raw, "", "", status, fmt.Errorf("YWH claim for %q pool %q returned %d", slug, poolID, status)
	}
	// The claim response typically echoes the assigned set — reuse the pool
	// parser and take the first entry that carries a login/secret.
	for _, p := range parseYWHCredPools(body) {
		if p.Login != "" || p.Secret != "" {
			return raw, p.Login, p.Secret, status, nil
		}
	}
	// Fall back to top-level fields.
	var top map[string]any
	if json.Unmarshal(body, &top) == nil {
		login = pickStr(top, "login", "username", "email", "user", "identifier")
		secret = pickStr(top, "password", "secret", "value", "token", "pass")
	}
	return raw, login, secret, status, nil
}

func pathEscapeSlug(s string) string {
	// Slugs/pool ids are already URL-safe tokens; guard against path breakout.
	return strings.ReplaceAll(strings.TrimSpace(s), "/", "")
}

// parseYWHCredPools tolerantly extracts pools from an unknown JSON shape: a
// top-level array, or an object holding the list under a common key. Field
// names are matched across the usual spellings so a wrong guess degrades to an
// empty/partial parse rather than a crash (raw_json still has the truth).
func parseYWHCredPools(raw []byte) []ywhCredPool {
	var top any
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil
	}
	var out []ywhCredPool
	for _, it := range coerceList(top) {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		p := ywhCredPool{
			ID:     pickStr(m, "id", "pool_id", "poolId", "uuid", "slug", "identifier"),
			Name:   pickStr(m, "name", "title", "label", "description"),
			Login:  pickStr(m, "login", "username", "email", "user", "identifier"),
			Secret: pickStr(m, "password", "secret", "value", "token", "pass"),
		}
		if p.Login == "" || p.Secret == "" {
			for _, nk := range []string{"credential", "credentials", "assigned", "data", "account"} {
				if nested, ok := m[nk].(map[string]any); ok {
					if p.Login == "" {
						p.Login = pickStr(nested, "login", "username", "email", "user")
					}
					if p.Secret == "" {
						p.Secret = pickStr(nested, "password", "secret", "value", "token")
					}
				}
			}
		}
		p.Available = pickInt(m, "available", "remaining", "count", "quantity", "available_count", "stock", "free")
		p.Assigned = p.Login != "" || p.Secret != "" ||
			pickBool(m, "assigned", "claimed", "mine", "is_assigned", "is_mine") ||
			strings.EqualFold(pickStr(m, "status", "state"), "assigned") ||
			strings.EqualFold(pickStr(m, "status", "state"), "claimed")
		if b, e := json.Marshal(m); e == nil {
			p.Raw = string(b)
		}
		// Drop empty husks (no id, no name, nothing assigned, no stock info).
		if p.ID == "" && p.Name == "" && !p.Assigned && p.Available == 0 && p.Login == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// coerceList turns an array, or an object wrapping the list under a common key,
// or a single pool object, into a slice of items.
func coerceList(top any) []any {
	switch v := top.(type) {
	case []any:
		return v
	case map[string]any:
		for _, k := range []string{"pools", "credential_pools", "credentials", "items", "results", "data", "credential", "list"} {
			if lst, ok := v[k].([]any); ok {
				return lst
			}
		}
		// A single pool object.
		if v["id"] != nil || v["login"] != nil || v["pool_id"] != nil {
			return []any{v}
		}
	}
	return nil
}

func pickStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		case json.Number:
			return v.String()
		}
	}
	return ""
}

func pickInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		switch v := m[k].(type) {
		case float64:
			return int(v)
		case json.Number:
			if n, err := v.Int64(); err == nil {
				return int(n)
			}
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n
			}
		}
	}
	return 0
}

func pickBool(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		switch v := m[k].(type) {
		case bool:
			if v {
				return true
			}
		case string:
			if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil && b {
				return true
			}
		}
	}
	return false
}
