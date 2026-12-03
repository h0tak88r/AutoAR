package api

// Security Lab reference data, read server-side.
//
// The Security Lab (/ui/securitylab/) is a browser-only tool: its payload
// libraries ship as JS files that the page loads with <script> tags and reads
// off `window`. Nothing server-side ever looked at them, so none of it was
// reachable from the API or MCP — an AI assistant could run scans but could not
// see the 345 SSRF payloads, 432 XSS payloads or the dork database sitting in
// the same binary.
//
// This file parses those assets out of the embedded UI (embeddedUI, the same
// FS that serves the page) so MCP tools can search them. The browser keeps
// loading the identical files; there is no second copy of the data to drift.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// ── shapes ────────────────────────────────────────────────────────────────────

// SSRFPayload is one entry from window.SSRF_PAYLOADS[].payloads.
type SSRFPayload struct {
	Payload     string   `json:"payload"`
	Prefix      string   `json:"prefix,omitempty"`
	Suffix      string   `json:"suffix,omitempty"`
	Description string   `json:"description,omitempty"`
	Filters     []string `json:"filters,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	ID          string   `json:"id,omitempty"`
}

// SSRFCategory groups SSRF payloads as the Security Lab presents them.
type SSRFCategory struct {
	Name     string        `json:"name"`
	Payloads []SSRFPayload `json:"payloads"`
}

// XSSPayload is one entry from window.XSS_PAYLOADS. UserInteraction is a bool
// in the source data: true for the 376 payloads that need a click/hover/focus,
// false for the 56 that fire on their own — which is the field worth filtering
// on when you need a payload that works with no victim action.
type XSSPayload struct {
	Code            string `json:"code"`
	Description     string `json:"description,omitempty"`
	Event           string `json:"event,omitempty"`
	Tag             string `json:"tag,omitempty"`
	Link            string `json:"link,omitempty"`
	UserInteraction bool   `json:"userInteraction"`
}

// Dork is one entry from window.DORKS_DB[<severity>].
//
// B64Query is set for platforms that take their query base64'd inside the URL
// (FOFA): Query is then the URL prefix and B64Query the decoded query, both
// carrying {T} for the target. DorkURL assembles them.
type Dork struct {
	Title     string   `json:"title"`
	Icon      string   `json:"icon,omitempty"`
	Platforms []string `json:"platforms,omitempty"`
	Query     string   `json:"query"`
	B64Query  string   `json:"b64query,omitempty"`
	Severity  string   `json:"severity,omitempty"`
}

// DorkQuery returns the dork's query with {T} replaced by target — the text you
// would read or paste. For a base64 platform this is the decoded query.
func (d Dork) DorkQuery(target string) string {
	q := d.Query
	if d.B64Query != "" {
		q = d.B64Query
	}
	return strings.ReplaceAll(q, "{T}", target)
}

// DorkURL returns the link to open for target, mirroring the Security Lab's
// buildUrl: google dorks become a Google search, base64 platforms get their
// query encoded, everything else already carries a full URL.
func (d Dork) DorkURL(target string) string {
	if d.B64Query != "" {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(d.B64Query, "{T}", target)))
		return d.Query + url.QueryEscape(enc)
	}
	q := strings.ReplaceAll(d.Query, "{T}", target)
	if !strings.HasPrefix(strings.ToLower(q), "http://") && !strings.HasPrefix(strings.ToLower(q), "https://") {
		for _, p := range d.Platforms {
			if p == "google" {
				return "https://www.google.com/search?q=" + url.QueryEscape(q)
			}
		}
	}
	return q
}

// SubdomainTakeoverEntry is one row of web/static/data/subdomain-takeover.json.
type SubdomainTakeoverEntry struct {
	Engine        string `json:"engine"`
	Fingerprint   string `json:"fingerprint"`
	Status        string `json:"status,omitempty"`
	Verified      any    `json:"verified,omitempty"`
	Documentation string `json:"documentation,omitempty"`
	Discussion    string `json:"discussion,omitempty"`
}

// DNSTakeoverEntry is one row of web/static/data/dns-takeover.json.
type DNSTakeoverEntry struct {
	Provider     string `json:"provider"`
	Fingerprint  string `json:"fingerprint"`
	Status       string `json:"status,omitempty"`
	Instructions string `json:"instructions,omitempty"`
}

// ── loading (parsed once; the data is embedded and never changes at runtime) ──

var (
	ssrfOnce sync.Once
	ssrfData []SSRFCategory
	ssrfErr  error

	xssOnce sync.Once
	xssData []XSSPayload
	xssErr  error

	dorkOnce sync.Once
	dorkData []Dork
	dorkErr  error
)

// securityLabAsset reads one file out of the embedded Security Lab directory.
func securityLabAsset(name string) ([]byte, error) {
	b, err := fs.ReadFile(embeddedUI, "ui/securitylab/"+name)
	if err != nil {
		return nil, fmt.Errorf("security lab asset %q: %w", name, err)
	}
	return b, nil
}

// stripWindowAssign turns `window.NAME = <json>;` into just `<json>`. The SSRF
// and XSS libraries are emitted that way, so the value is plain JSON once the
// assignment is removed.
func stripWindowAssign(src, varName string) (string, error) {
	prefix := "window." + varName
	i := strings.Index(src, prefix)
	if i < 0 {
		return "", fmt.Errorf("%s: assignment not found", prefix)
	}
	rest := src[i+len(prefix):]
	eq := strings.IndexByte(rest, '=')
	if eq < 0 {
		return "", fmt.Errorf("%s: no '=' after the name", prefix)
	}
	return strings.TrimSuffix(strings.TrimSpace(rest[eq+1:]), ";"), nil
}

// SSRFPayloadCategories returns the SSRF payload library, grouped as the
// Security Lab groups it.
func SSRFPayloadCategories() ([]SSRFCategory, error) {
	ssrfOnce.Do(func() {
		raw, err := securityLabAsset("ssrf-payloads.js")
		if err != nil {
			ssrfErr = err
			return
		}
		body, err := stripWindowAssign(string(raw), "SSRF_PAYLOADS")
		if err != nil {
			ssrfErr = err
			return
		}
		if err := json.Unmarshal([]byte(body), &ssrfData); err != nil {
			ssrfErr = fmt.Errorf("ssrf-payloads.js: %w", err)
		}
	})
	return ssrfData, ssrfErr
}

// XSSPayloads returns the XSS payload library.
func XSSPayloads() ([]XSSPayload, error) {
	xssOnce.Do(func() {
		raw, err := securityLabAsset("xss-payloads.js")
		if err != nil {
			xssErr = err
			return
		}
		body, err := stripWindowAssign(string(raw), "XSS_PAYLOADS")
		if err != nil {
			xssErr = err
			return
		}
		if err := json.Unmarshal([]byte(body), &xssData); err != nil {
			xssErr = fmt.Errorf("xss-payloads.js: %w", err)
		}
	})
	return xssData, xssErr
}

// ReconDorks returns the dork database, flattened with each dork's severity
// tier attached.
//
// Unlike the payload libraries, dorks.js is a hand-maintained JavaScript object
// literal — bare keys, single-quoted strings, comments and trailing commas — so
// it is converted to JSON first (see jsObjectLiteralToJSON). It is parsed here
// rather than mirrored into a .json file so the browser and the server keep
// reading the same single source of truth.
func ReconDorks() ([]Dork, error) {
	dorkOnce.Do(func() {
		raw, err := securityLabAsset("dorks.js")
		if err != nil {
			dorkErr = err
			return
		}
		body, err := stripWindowAssign(string(raw), "DORKS_DB")
		if err != nil {
			dorkErr = err
			return
		}
		converted, err := jsObjectLiteralToJSON(body)
		if err != nil {
			dorkErr = fmt.Errorf("dorks.js: %w", err)
			return
		}
		var byTier map[string][]Dork
		if err := json.Unmarshal([]byte(converted), &byTier); err != nil {
			dorkErr = fmt.Errorf("dorks.js: %w", err)
			return
		}
		// Stable order: worst first, so a truncated result is the useful half.
		for _, tier := range []string{"critical", "high", "medium", "low", "info"} {
			for _, d := range byTier[tier] {
				d.Severity = tier
				dorkData = append(dorkData, d)
			}
			delete(byTier, tier)
		}
		// Any tier the file grows later still comes through.
		for tier, ds := range byTier {
			for _, d := range ds {
				d.Severity = tier
				dorkData = append(dorkData, d)
			}
		}
	})
	return dorkData, dorkErr
}

// ── takeover fingerprint grid (plain JSON, on disk next to the binary) ────────

// staticDataPath resolves a file under web/static/data the same way
// serveStaticData does: relative to the working directory, else to the
// executable. Those files are shipped beside the binary rather than embedded.
func staticDataPath(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, `/\`) || name == ".." {
		return "", fmt.Errorf("invalid static data file %q", name)
	}
	var bases []string
	if cwd, err := os.Getwd(); err == nil {
		bases = append(bases, cwd)
	}
	if exe, err := os.Executable(); err == nil {
		if dir := filepath.Dir(exe); dir != "." {
			bases = append(bases, dir)
		}
	}
	for _, base := range bases {
		p := filepath.Join(base, "web", "static", "data", name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("web/static/data/%s not found (looked in %s)", name, strings.Join(bases, ", "))
}

// SubdomainTakeoverFingerprints returns the can-i-take-over-xyz subdomain grid.
func SubdomainTakeoverFingerprints() ([]SubdomainTakeoverEntry, error) {
	var out []SubdomainTakeoverEntry
	if err := readStaticJSON("subdomain-takeover.json", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DNSTakeoverFingerprints returns the can-i-take-over-xyz DNS/NS grid.
func DNSTakeoverFingerprints() ([]DNSTakeoverEntry, error) {
	var out []DNSTakeoverEntry
	if err := readStaticJSON("dns-takeover.json", &out); err != nil {
		return nil, err
	}
	return out, nil
}

func readStaticJSON(name string, out any) error {
	p, err := staticDataPath(name)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(p) // #nosec G304 -- name is validated above and fixed by the caller
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// ── JS object literal -> JSON ─────────────────────────────────────────────────

// jsObjectLiteralToJSON converts the restricted JavaScript object-literal
// dialect dorks.js is written in into JSON: it quotes bare keys, rewrites
// single-quoted strings as JSON strings, drops // and /* */ comments, and
// removes trailing commas.
//
// It is deliberately strict about what it accepts — an unterminated string or
// comment is an error rather than a silent truncation, so a malformed edit
// surfaces as a failed parse (and a failed test) instead of a half-loaded
// database.
func jsObjectLiteralToJSON(src string) (string, error) {
	var b strings.Builder
	b.Grow(len(src))

	for i := 0; i < len(src); {
		c := src[i]
		switch {
		// line comment
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			j := strings.IndexByte(src[i:], '\n')
			if j < 0 {
				i = len(src)
			} else {
				i += j // keep the newline itself
			}

		// block comment
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return "", fmt.Errorf("unterminated /* comment at offset %d", i)
			}
			i += 2 + j + 2

		// single-quoted string -> JSON string
		case c == '\'':
			s, n, err := readJSSingleQuoted(src[i:])
			if err != nil {
				return "", fmt.Errorf("at offset %d: %w", i, err)
			}
			enc, err := json.Marshal(s)
			if err != nil {
				return "", err
			}
			b.Write(enc)
			i += n

		// double-quoted string: already JSON, copy verbatim
		case c == '"':
			n, err := scanJSONString(src[i:])
			if err != nil {
				return "", fmt.Errorf("at offset %d: %w", i, err)
			}
			b.WriteString(src[i : i+n])
			i += n

		// bare key -> "key"
		case isIdentStart(c):
			j := i + 1
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			word := src[i:j]
			k := j
			for k < len(src) && isJSSpace(src[k]) {
				k++
			}
			if k < len(src) && src[k] == ':' {
				b.WriteByte('"')
				b.WriteString(word)
				b.WriteByte('"')
				i = j
				continue
			}
			// A bare word that is not a key: only JSON's own literals are legal.
			switch word {
			case "true", "false", "null":
				b.WriteString(word)
				i = j
			default:
				return "", fmt.Errorf("unexpected identifier %q at offset %d", word, i)
			}

		// trailing comma before a closer
		case c == ',':
			if next, ok := nextSignificant(src[i+1:]); ok && (next == ']' || next == '}') {
				i++ // drop it
				continue
			}
			b.WriteByte(c)
			i++

		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), nil
}

// readJSSingleQuoted decodes a single-quoted JS string starting at s[0] == '\”
// and returns its value plus the number of bytes consumed.
func readJSSingleQuoted(s string) (string, int, error) {
	var out strings.Builder
	for i := 1; i < len(s); {
		switch s[i] {
		case '\'':
			return out.String(), i + 1, nil
		case '\\':
			if i+1 >= len(s) {
				return "", 0, fmt.Errorf("trailing backslash in string")
			}
			switch s[i+1] {
			case 'n':
				out.WriteByte('\n')
			case 't':
				out.WriteByte('\t')
			case 'r':
				out.WriteByte('\r')
			default:
				out.WriteByte(s[i+1]) // covers \' \\ \" and anything else literal
			}
			i += 2
		default:
			r, size := utf8.DecodeRuneInString(s[i:])
			out.WriteRune(r)
			i += size
		}
	}
	return "", 0, fmt.Errorf("unterminated single-quoted string")
}

// scanJSONString returns the byte length of the JSON string starting at s[0] == '"'.
func scanJSONString(s string) (int, error) {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1, nil
		}
	}
	return 0, fmt.Errorf("unterminated double-quoted string")
}

// nextSignificant reports the next character that is not whitespace or a comment.
func nextSignificant(s string) (byte, bool) {
	for i := 0; i < len(s); {
		switch {
		case isJSSpace(s[i]):
			i++
		case s[i] == '/' && i+1 < len(s) && s[i+1] == '/':
			j := strings.IndexByte(s[i:], '\n')
			if j < 0 {
				return 0, false
			}
			i += j + 1
		case s[i] == '/' && i+1 < len(s) && s[i+1] == '*':
			j := strings.Index(s[i+2:], "*/")
			if j < 0 {
				return 0, false
			}
			i += 2 + j + 2
		default:
			return s[i], true
		}
	}
	return 0, false
}

func isJSSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || unicode.IsLetter(rune(c))
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}
