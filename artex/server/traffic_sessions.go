package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/traffic"
)

const maxSessionUpsertBodySize = 512 << 10 // 512 KiB

// listTrafficSessions returns metadata summaries of live RAM-only browser
// sessions. Cookie and token values are never returned.
func (s *Server) listTrafficSessions(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": tr.Sessions().List()})
}

// upsertTrafficSession validates and stores a RAM-only live browser session
// jar. Requests targeting the ARTEX panel host or carrying the caller's own
// ARTEX bearer token are rejected with 400.
func (s *Server) upsertTrafficSession(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSessionUpsertBodySize)
	dec := json.NewDecoder(r.Body)
	var req traffic.SessionUpsert
	if err := dec.Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "bad json: unexpected trailing data")
		return
	}

	panelHost, _, _ := splitPanelHostPort(r.Host, r.TLS != nil)
	panelHost = canonicalPanelHost(panelHost)
	if panelHost != "" {
		for _, rawSite := range req.Sites {
			norm, err := traffic.NormalizeSessionSite(rawSite)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if sessionSiteCoversPanelHost(norm, panelHost) {
				writeErr(w, http.StatusBadRequest, "session sites must not equal or cover the ARTEX panel host")
				return
			}
		}
		for _, tok := range req.Tokens {
			normHost, err := traffic.NormalizeSessionHost(tok.Host)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if sessionSiteCoversPanelHost(normHost, panelHost) {
				writeErr(w, http.StatusBadRequest, "session token host must not target the ARTEX panel host")
				return
			}
		}
	}

	callerTokens := extractCallerSessionTokens(r)
	if len(callerTokens) > 0 && sessionUpsertCarriesToken(req, callerTokens) {
		writeErr(w, http.StatusBadRequest, "session must not include caller panel credentials")
		return
	}

	summary, err := tr.Sessions().Upsert(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": summary})
}

// deleteTrafficSession removes a single live session from RAM by label.
func (s *Server) deleteTrafficSession(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	deleted := tr.Sessions().Delete(r.PathValue("label"))
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

// clearTrafficSessions removes all live sessions from RAM.
func (s *Server) clearTrafficSessions(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	deleted := tr.Sessions().Clear()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func canonicalPanelHost(host string) string {
	h := normalizeIngestHost(host)
	if h == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String()
	}
	return h
}

func sessionSiteCoversPanelHost(normSite, panelHost string) bool {
	if normSite == "" || panelHost == "" {
		return false
	}
	if strings.HasPrefix(normSite, "*.") {
		base := normSite[2:]
		return panelHost == base || traffic.HostMatchesSite(panelHost, normSite)
	}
	return normSite == panelHost || (isLoopbackIngestHost(normSite) && isLoopbackIngestHost(panelHost))
}

const (
	maxCallerTokenWorkSteps = 4096
	maxCallerTokenWorkBytes = 1 << 20 // 1 MiB total candidate bytes per request (2x max body size)
)

// callerTokenChecker performs a single non-recursive, request-wide BFS over
// decoded/unwrapped cookie and token candidates with a shared visited set and
// bounded step and byte budgets. If either budget is exceeded while unresolved
// input remains, it fails closed (returns true -> HTTP 400).
type callerTokenChecker struct {
	callerTokens []string
	visited      map[string]struct{}
	queue        []string
	steps        int
	workBytes    int
}

func newCallerTokenChecker(callerTokens []string) *callerTokenChecker {
	return &callerTokenChecker{
		callerTokens: callerTokens,
		visited:      make(map[string]struct{}, 32),
		queue:        make([]string, 0, 32),
	}
}

// enqueue registers cand in the request-wide BFS worklist if unseen. Returns
// true (fail closed) if the request-wide step or byte budget is exceeded.
func (c *callerTokenChecker) enqueue(cand string) bool {
	cand = strings.TrimSpace(cand)
	if cand == "" {
		return false
	}
	if _, seen := c.visited[cand]; seen {
		return false
	}
	if len(c.visited) >= maxCallerTokenWorkSteps {
		return true
	}
	c.workBytes += len(cand)
	if c.workBytes > maxCallerTokenWorkBytes {
		return true
	}
	c.visited[cand] = struct{}{}
	c.queue = append(c.queue, cand)
	return false
}

func (c *callerTokenChecker) enqueueSub(parent, cand string) bool {
	cand = strings.TrimSpace(cand)
	if cand == "" || len(cand) >= len(parent) {
		return false
	}
	return c.enqueue(cand)
}

func (c *callerTokenChecker) directMatch(s string) bool {
	if constantTimeTokenMatch(s, c.callerTokens) {
		return true
	}
	trimmedQuotes := strings.Trim(s, "\"")
	if constantTimeTokenMatch(trimmedQuotes, c.callerTokens) {
		return true
	}
	if tok := extractIngestBearerToken(s); constantTimeTokenMatch(tok, c.callerTokens) {
		return true
	}
	if tok := extractIngestBearerToken(trimmedQuotes); constantTimeTokenMatch(tok, c.callerTokens) {
		return true
	}
	return false
}

func (c *callerTokenChecker) run() bool {
	for head := 0; head < len(c.queue); head++ {
		s := c.queue[head]
		c.steps++
		if c.steps > maxCallerTokenWorkSteps {
			return true // fail closed
		}
		if c.directMatch(s) {
			return true
		}

		// URL-decoding layers (both path and query forms; QueryUnescape only differs
		// from PathUnescape when '+' is present).
		hasPct := strings.IndexByte(s, '%') >= 0
		if hasPct {
			if unesc, err := url.PathUnescape(s); err == nil && unesc != s {
				if c.enqueue(unesc) {
					return true
				}
			}
		}
		if strings.IndexByte(s, '+') >= 0 {
			if unesc, err := url.QueryUnescape(s); err == nil && unesc != s {
				if c.enqueue(unesc) {
					return true
				}
			}
		}

		// JSON string or container unwrapping.
		if len(s) >= 2 {
			switch s[0] {
			case '"':
				var unwrapped string
				if err := json.Unmarshal([]byte(s), &unwrapped); err == nil {
					if c.enqueueSub(s, unwrapped) {
						return true
					}
				}
				if s[len(s)-1] == '"' {
					if c.enqueueSub(s, s[1:len(s)-1]) {
						return true
					}
				}
			case '{', '[':
				var decoded any
				if err := json.Unmarshal([]byte(s), &decoded); err != nil {
					if strings.Contains(err.Error(), "max depth") {
						return true // fail closed on pathological JSON nesting
					}
				} else {
					stack := []any{decoded}
					for len(stack) > 0 {
						c.steps++
						if c.steps > maxCallerTokenWorkSteps {
							return true // fail closed
						}
						n := len(stack) - 1
						node := stack[n]
						stack = stack[:n]
						switch x := node.(type) {
						case string:
							if c.enqueueSub(s, x) {
								return true
							}
						case []any:
							for _, elem := range x {
								stack = append(stack, elem)
							}
						case map[string]any:
							for k, val := range x {
								if c.enqueueSub(s, k) {
									return true
								}
								stack = append(stack, val)
							}
						}
					}
				}
			}
		}

		// Delimiter splits preserving spaces inside ';'- / '&'-delimited values
		// (e.g. a=1;data={"token": "Bearer <jwt>"}) and comma-separated auth lists.
		if strings.ContainsAny(s, ";&=") {
			for _, part := range strings.FieldsFunc(s, func(r rune) bool {
				return r == ';' || r == '&'
			}) {
				if c.enqueueSub(s, part) {
					return true
				}
				if _, rhs, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
					if c.enqueueSub(s, rhs) {
						return true
					}
				}
			}
		}
		if strings.IndexByte(s, ',') >= 0 {
			for _, part := range strings.Split(s, ",") {
				if c.enqueueSub(s, part) {
					return true
				}
			}
		}

		// Field/whitespace splits and k=v RHS extraction (only needed when s
		// contains whitespace, commas, or quotes not already split by ';' / '&').
		if strings.IndexFunc(s, func(r rune) bool {
			return unicode.IsSpace(r) || r == ',' || r == '"'
		}) >= 0 {
			for _, field := range strings.FieldsFunc(s, func(r rune) bool {
				return unicode.IsSpace(r) || r == ';' || r == ',' || r == '&'
			}) {
				if c.enqueueSub(s, strings.Trim(field, "\",;")) {
					return true
				}
				if _, rhs, ok := strings.Cut(strings.Trim(field, ",;"), "="); ok {
					if c.enqueueSub(s, rhs) {
						return true
					}
				}
			}
		}
	}
	return false
}

func sessionUpsertCarriesToken(req traffic.SessionUpsert, callerTokens []string) bool {
	checker := newCallerTokenChecker(callerTokens)
	for _, c := range req.Cookies {
		if checker.enqueue(c.Value) {
			return true
		}
	}
	for _, tok := range req.Tokens {
		if checker.enqueue(tok.Value) {
			return true
		}
	}
	return checker.run()
}
