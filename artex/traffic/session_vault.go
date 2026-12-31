package traffic

import (
	"bytes"
	"container/list"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	maxVaultSessions                = 16
	maxVaultSitesPerSession         = 64
	maxVaultCookiesPerSession       = 256
	maxVaultTokensPerSession        = 64
	maxVaultRedactionValues         = 5000
	minVaultSecretLen               = 8
	minTokenSafeSecretLen           = 4
	vaultRedactedPlaceholder        = "[hidden]"
	vaultEncodedRedactedPlaceholder = "%5Bhidden%5D"
	vaultTokenSafePlaceholder       = "hidden"
	maxVaultHostLen                 = 253
)

var (
	// ErrSessionNotFound is returned when no live browser session matches the label.
	ErrSessionNotFound = errors.New("session not found")
	// ErrSessionScopeMismatch is returned when a target URL host is not covered by the session's allowed sites.
	ErrSessionScopeMismatch = errors.New("url host is outside session scope")
	// ErrSessionEmpty is returned when a session has no matching cookies or token headers for the target URL.
	ErrSessionEmpty = errors.New("no session credentials matched url")

	vaultLabelRe      = regexp.MustCompile(`^[a-z0-9_-]{1,24}$`)
	vaultHeaderNameRe = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
	vaultSecretNameRe = regexp.MustCompile(`(?i)sess|sid|token|auth|jwt|csrf|xsrf|secret|remember|refresh|sso|passwd|password|api[-_]?key`)
)

// SessionCookie is one browser cookie stored in RAM for blind AuthMatrix replay.
type SessionCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Secure   bool    `json:"secure"`
	HTTPOnly bool    `json:"httpOnly"`
	HostOnly bool    `json:"hostOnly"`
	Expires  float64 `json:"expires"`
}

// SessionToken is one host-scoped credential header captured from a browser jar.
type SessionToken struct {
	Host  string `json:"host"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// SessionUpsert is the request payload used to create or replace a RAM-only session jar.
type SessionUpsert struct {
	Label   string          `json:"label"`
	Jar     string          `json:"jar"`
	Sites   []string        `json:"sites"`
	Cookies []SessionCookie `json:"cookies"`
	Tokens  []SessionToken  `json:"tokens"`
}

// SessionSummary describes a live browser session without exposing any secret values.
type SessionSummary struct {
	Label        string    `json:"label"`
	Jar          string    `json:"jar"`
	Sites        []string  `json:"sites"`
	CookieCount  int       `json:"cookie_count"`
	TokenHeaders []string  `json:"token_headers"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type storedSession struct {
	label          string
	jar            string
	sites          []string
	cookies        []SessionCookie
	tokens         []SessionToken
	tokenHeaders   []string
	secretVariants []string
	former         []formerCredential // credentials that an update replaced, newest last
	updatedAt      time.Time
}

func (s *storedSession) summary() SessionSummary {
	sites := make([]string, len(s.sites))
	copy(sites, s.sites)
	tokenHeaders := make([]string, len(s.tokenHeaders))
	copy(tokenHeaders, s.tokenHeaders)
	return SessionSummary{
		Label:        s.label,
		Jar:          s.jar,
		Sites:        sites,
		CookieCount:  len(s.cookies),
		TokenHeaders: tokenHeaders,
		UpdatedAt:    s.updatedAt,
	}
}

// SessionVault holds live multi-account browser session jars exclusively in RAM
// and maintains a two-layer redaction dictionary so blind replay exchanges never
// persist live cookies or token values to disk:
//   - activeSecrets: every secret variant from currently live sessions (never evicted)
//   - historicalSecrets: bounded LRU ring of rotated/deleted session secrets
type SessionVault struct {
	mu                   sync.RWMutex
	sessions             map[string]*storedSession
	activeSecrets        map[string]int
	historicalSecrets    map[string]*list.Element
	historicalLRU        *list.List
	knownTokenHeaders    map[string]struct{}
	sortedSecrets        []string
	replacer             *strings.Replacer
	multiReplacer        *strings.Replacer
	pathReplacer         *strings.Replacer
	queryReplacer        *strings.Replacer
	queryDecodedReplacer *strings.Replacer
	tokenSafeReplacer    *strings.Replacer
	shortTokenSecrets    map[string]struct{}
	replacerDirty        bool
	clock                func() time.Time
	gen                  atomic.Uint64
}

// Generation returns a monotonically increasing counter bumped whenever the
// vault's live sessions or redaction set change (Upsert, Delete, Clear, or
// active/historical secret pin/release mutations).
func (v *SessionVault) Generation() uint64 {
	if v == nil {
		return 0
	}
	return v.gen.Load()
}

type vaultRedactors struct {
	repl             *strings.Replacer
	multiRepl        *strings.Replacer
	pathRepl         *strings.Replacer
	queryRepl        *strings.Replacer
	queryDecodedRepl *strings.Replacer
	tokenSafeRepl    *strings.Replacer
	shortTokenSecret map[string]struct{}
	sortedSecrets    []string
	knownTokens      map[string]struct{}
}

// NewSessionVault constructs an empty RAM-only session vault.
func NewSessionVault() *SessionVault {
	return &SessionVault{
		sessions:          make(map[string]*storedSession),
		activeSecrets:     make(map[string]int),
		historicalSecrets: make(map[string]*list.Element),
		historicalLRU:     list.New(),
		knownTokenHeaders: make(map[string]struct{}),
		clock:             time.Now,
	}
}

func (v *SessionVault) now() time.Time {
	if v != nil && v.clock != nil {
		return v.clock()
	}
	return time.Now()
}

// NormalizeSessionSite validates and normalizes one allowed site pattern
// (exact hostname/IP or leading wildcard *.domain.tld with at least one dot
// after *.). Rejects ports, paths, userinfo, whitespace, and invalid wildcards.
func NormalizeSessionSite(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", errors.New("empty site")
	}
	if hasForbiddenHostChars(s) {
		return "", fmt.Errorf("invalid site %q", raw)
	}
	if strings.HasPrefix(s, "*.") {
		rest := s[2:]
		if strings.Contains(rest, "*") || strings.Contains(rest, ":") || strings.ContainsAny(rest, "[]") {
			return "", fmt.Errorf("invalid wildcard site %q", raw)
		}
		base, err := normalizeDNSName(rest)
		if err != nil || !strings.Contains(base, ".") {
			return "", fmt.Errorf("wildcard site %q requires a multi-label domain after '*.'", raw)
		}
		if _, err := netip.ParseAddr(base); err == nil {
			return "", fmt.Errorf("wildcard site %q cannot match an IP address", raw)
		}
		return "*." + base, nil
	}
	if strings.Contains(s, "*") {
		return "", fmt.Errorf("wildcard is only allowed as a leading '*.' prefix in %q", raw)
	}
	host, err := NormalizeSessionHost(s)
	if err != nil {
		return "", fmt.Errorf("invalid site %q: %w", raw, err)
	}
	return host, nil
}

// NormalizeSessionHost validates and normalizes an exact hostname or IP literal
// (without port, path, userinfo, or wildcard).
func NormalizeSessionHost(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || hasForbiddenHostChars(s) || strings.Contains(s, "*") {
		return "", fmt.Errorf("invalid host %q", raw)
	}
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return "", fmt.Errorf("invalid bracketed host %q", raw)
		}
		inner := s[1 : len(s)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", fmt.Errorf("invalid IPv6 host %q", raw)
		}
		return addr.Unmap().String(), nil
	}
	if strings.ContainsAny(s, "[]") {
		return "", fmt.Errorf("invalid host %q", raw)
	}
	if strings.Contains(s, ":") {
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", fmt.Errorf("host %q must not include a port", raw)
		}
		return addr.Unmap().String(), nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("invalid IP host %q", raw)
		}
		return addr.Unmap().String(), nil
	}
	return normalizeDNSName(s)
}

func hasForbiddenHostChars(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return true
		}
		switch r {
		case '/', '\\', '@', '?', '#', '%', ',', ';':
			return true
		}
	}
	return false
}

func normalizeDNSName(s string) (string, error) {
	if strings.HasSuffix(s, ".") {
		s = s[:len(s)-1]
	}
	if s == "" || len(s) > maxVaultHostLen || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return "", errors.New("malformed hostname")
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid hostname label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid hostname label boundary")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", errors.New("invalid hostname character")
			}
		}
	}
	return s, nil
}

// HostMatchesSite reports whether normalized host matches one normalized site
// pattern (exact match, or subdomain match for *.domain.tld).
func HostMatchesSite(host, site string) bool {
	h, err := NormalizeSessionHost(host)
	if err != nil || site == "" {
		return false
	}
	if strings.HasPrefix(site, "*.") {
		if isVaultIP(h) {
			return false
		}
		suffix := site[1:] // ".domain.tld"
		return len(h) > len(suffix) && strings.HasSuffix(h, suffix)
	}
	return h == site
}

// HostMatchesSites reports whether host is covered by any pattern in sites.
func HostMatchesSites(host string, sites []string) bool {
	h, err := NormalizeSessionHost(host)
	if err != nil {
		return false
	}
	for _, site := range sites {
		if HostMatchesSite(h, site) {
			return true
		}
	}
	return false
}

func isVaultIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

func cookieDomainCompatibleWithSites(bareDomain string, hostOnly bool, sites []string) bool {
	if hostOnly {
		return HostMatchesSites(bareDomain, sites)
	}
	if HostMatchesSites(bareDomain, sites) {
		return true
	}
	if isVaultIP(bareDomain) {
		return false
	}
	// A domain cookie for a parent domain (e.g. .example.com) applies to sites
	// under that suffix (e.g. app.example.com or *.api.example.com), provided
	// the parent domain is not a bare TLD without a dot.
	if !strings.Contains(bareDomain, ".") {
		return false
	}
	suffix := "." + bareDomain
	for _, site := range sites {
		if strings.HasPrefix(site, "*.") {
			base := site[2:]
			if base == bareDomain || strings.HasSuffix(base, suffix) {
				return true
			}
			continue
		}
		if !isVaultIP(site) && (site == bareDomain || strings.HasSuffix(site, suffix)) {
			return true
		}
	}
	return false
}

func validateSessionLabel(raw string) (string, error) {
	label := strings.ToLower(strings.TrimSpace(raw))
	if !vaultLabelRe.MatchString(label) {
		return "", errors.New("label must match ^[a-z0-9_-]{1,24}$")
	}
	switch label {
	case "anon", "signed_out", "signed-out":
		return "", fmt.Errorf("label %q is reserved", label)
	}
	return label, nil
}

func validateCookieName(name string) error {
	if name == "" {
		return errors.New("cookie name must not be empty")
	}
	for _, r := range name {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f || r == ';' || r == '=' || r == '\r' || r == '\n' || r == 0 {
			return fmt.Errorf("invalid cookie name %q", name)
		}
	}
	return nil
}

// Upsert validates and stores a live browser session in RAM, updating the
// bounded redaction dictionary with any secret cookie or token values.
func (v *SessionVault) Upsert(in SessionUpsert) (SessionSummary, error) {
	if v == nil {
		return SessionSummary{}, errors.New("session vault unavailable")
	}
	label, err := validateSessionLabel(in.Label)
	if err != nil {
		return SessionSummary{}, err
	}
	jar := strings.ToLower(strings.TrimSpace(in.Jar))
	if jar != "normal" && jar != "incognito" {
		return SessionSummary{}, errors.New(`jar must be "normal" or "incognito"`)
	}
	if len(in.Sites) == 0 || len(in.Sites) > maxVaultSitesPerSession {
		return SessionSummary{}, fmt.Errorf("sites must contain 1 to %d entries", maxVaultSitesPerSession)
	}
	sites := make([]string, 0, len(in.Sites))
	seenSites := make(map[string]struct{}, len(in.Sites))
	for _, rawSite := range in.Sites {
		norm, err := NormalizeSessionSite(rawSite)
		if err != nil {
			return SessionSummary{}, err
		}
		if _, dup := seenSites[norm]; !dup {
			seenSites[norm] = struct{}{}
			sites = append(sites, norm)
		}
	}
	if len(sites) == 0 || len(sites) > maxVaultSitesPerSession {
		return SessionSummary{}, fmt.Errorf("sites must contain 1 to %d entries", maxVaultSitesPerSession)
	}

	if len(in.Cookies) > maxVaultCookiesPerSession {
		return SessionSummary{}, fmt.Errorf("too many cookies: max %d", maxVaultCookiesPerSession)
	}
	type cookieKey struct {
		name, domain, path string
		hostOnly           bool
	}
	cookieIndex := make(map[cookieKey]int, len(in.Cookies))
	cookies := make([]SessionCookie, 0, len(in.Cookies))
	for _, c := range in.Cookies {
		if err := validateCookieName(c.Name); err != nil {
			return SessionSummary{}, err
		}
		if strings.ContainsAny(c.Value, "\r\n\x00") {
			return SessionSummary{}, fmt.Errorf("cookie %q has invalid value", c.Name)
		}
		if math.IsNaN(c.Expires) || math.IsInf(c.Expires, 0) || c.Expires < 0 {
			return SessionSummary{}, fmt.Errorf("cookie %q has invalid expires", c.Name)
		}
		rawDomain := strings.TrimSpace(c.Domain)
		bareRaw := strings.TrimPrefix(rawDomain, ".")
		bareDomain, err := NormalizeSessionHost(bareRaw)
		if err != nil {
			return SessionSummary{}, fmt.Errorf("cookie %q has invalid domain %q", c.Name, c.Domain)
		}
		if !cookieDomainCompatibleWithSites(bareDomain, c.HostOnly, sites) {
			return SessionSummary{}, fmt.Errorf("cookie %q domain %q is outside session sites", c.Name, c.Domain)
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\r\n\x00") {
			return SessionSummary{}, fmt.Errorf("cookie %q has invalid path %q", c.Name, c.Path)
		}
		storedDomain := bareDomain
		if !c.HostOnly {
			storedDomain = "." + bareDomain
		}
		normCookie := SessionCookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   storedDomain,
			Path:     path,
			Secure:   c.Secure,
			HTTPOnly: c.HTTPOnly,
			HostOnly: c.HostOnly,
			Expires:  c.Expires,
		}
		key := cookieKey{name: normCookie.Name, domain: normCookie.Domain, path: normCookie.Path, hostOnly: normCookie.HostOnly}
		if idx, exists := cookieIndex[key]; exists {
			cookies[idx] = normCookie
		} else {
			cookieIndex[key] = len(cookies)
			cookies = append(cookies, normCookie)
		}
	}

	if len(in.Tokens) > maxVaultTokensPerSession {
		return SessionSummary{}, fmt.Errorf("too many tokens: max %d", maxVaultTokensPerSession)
	}
	type tokenKey struct {
		host, lowerName string
	}
	tokenIndex := make(map[tokenKey]int, len(in.Tokens))
	tokens := make([]SessionToken, 0, len(in.Tokens))
	tokenHeaderSet := make(map[string]struct{}, len(in.Tokens))
	for _, tok := range in.Tokens {
		host, err := NormalizeSessionHost(tok.Host)
		if err != nil {
			return SessionSummary{}, fmt.Errorf("token has invalid host %q", tok.Host)
		}
		if !HostMatchesSites(host, sites) {
			return SessionSummary{}, fmt.Errorf("token host %q is outside session sites", tok.Host)
		}
		name := strings.TrimSpace(tok.Name)
		if !vaultHeaderNameRe.MatchString(name) {
			return SessionSummary{}, fmt.Errorf("token has invalid header name %q", tok.Name)
		}
		lowerName := strings.ToLower(name)
		if lowerName == "cookie" || lowerName == "set-cookie" {
			return SessionSummary{}, fmt.Errorf("token header %q is not allowed; use cookies instead", name)
		}
		if strings.TrimSpace(tok.Value) == "" || strings.ContainsAny(tok.Value, "\r\n\x00") {
			return SessionSummary{}, fmt.Errorf("token header %q has invalid value", name)
		}
		creds, _ := SplitAccessHeaders([]HARHeader{{Name: name, Value: tok.Value}})
		if len(creds) != 1 {
			return SessionSummary{}, fmt.Errorf("token header %q is not a credential header", name)
		}
		normTok := SessionToken{Host: host, Name: name, Value: tok.Value}
		key := tokenKey{host: host, lowerName: lowerName}
		if idx, exists := tokenIndex[key]; exists {
			tokens[idx] = normTok
		} else {
			tokenIndex[key] = len(tokens)
			tokens = append(tokens, normTok)
		}
		tokenHeaderSet[lowerName] = struct{}{}
	}
	tokenHeaders := make([]string, 0, len(tokenHeaderSet))
	for h := range tokenHeaderSet {
		tokenHeaders = append(tokenHeaders, h)
	}
	slices.Sort(tokenHeaders)

	now := v.now().UTC().Truncate(time.Second)
	variants := collectSessionSecretVariants(cookies, tokens)

	v.mu.Lock()
	defer v.mu.Unlock()
	oldSess, exists := v.sessions[label]
	if !exists && len(v.sessions) >= maxVaultSessions {
		return SessionSummary{}, fmt.Errorf("session vault is full (max %d sessions)", maxVaultSessions)
	}

	sess := &storedSession{
		label:          label,
		jar:            jar,
		sites:          sites,
		cookies:        cookies,
		tokens:         tokens,
		tokenHeaders:   tokenHeaders,
		secretVariants: variants,
		updatedAt:      now,
	}
	sess.former = formerCredentials(oldSess, sess)
	v.sessions[label] = sess

	for _, tok := range tokens {
		v.knownTokenHeaders[strings.ToLower(tok.Name)] = struct{}{}
	}

	// Register live session secrets in activeSecrets FIRST so rotated-out values
	// from oldSess move into historicalSecrets only when no live session holds
	// them, and active secrets can never be evicted by historical LRU churn.
	changed := false
	for _, s := range sess.secretVariants {
		if v.addActiveSecretLocked(s) {
			changed = true
		}
	}
	if oldSess != nil {
		for _, s := range oldSess.secretVariants {
			if v.releaseActiveSecretLocked(s) {
				changed = true
			}
		}
	}
	if changed {
		v.replacerDirty = true
	}
	v.gen.Add(1)

	return sess.summary(), nil
}

// List returns metadata summaries of all live sessions, sorted by label.
// It never returns cookie or token values.
func (v *SessionVault) List() []SessionSummary {
	if v == nil {
		return []SessionSummary{}
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := make([]SessionSummary, 0, len(v.sessions))
	for _, s := range v.sessions {
		out = append(out, s.summary())
	}
	slices.SortFunc(out, func(a, b SessionSummary) int {
		return strings.Compare(a.Label, b.Label)
	})
	return out
}

// Delete removes one live session by label from RAM. Its secrets move into the
// bounded historical redaction LRU so already-recorded exchanges stay scrubbed
// until process restart.
func (v *SessionVault) Delete(label string) bool {
	if v == nil {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(label))
	if key == "" {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	oldSess, ok := v.sessions[key]
	if !ok {
		return false
	}
	delete(v.sessions, key)
	changed := false
	for _, s := range oldSess.secretVariants {
		if v.releaseActiveSecretLocked(s) {
			changed = true
		}
	}
	if changed {
		v.replacerDirty = true
	}
	v.gen.Add(1)
	return true
}

// Clear removes all live sessions from RAM and returns how many were deleted.
// Their secrets move into the bounded historical redaction LRU so recorded
// exchanges stay scrubbed until process restart.
func (v *SessionVault) Clear() int {
	if v == nil {
		return 0
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	n := len(v.sessions)
	if n == 0 {
		return 0
	}
	labels := make([]string, 0, n)
	for label := range v.sessions {
		labels = append(labels, label)
	}
	slices.Sort(labels)
	changed := false
	for _, label := range labels {
		oldSess := v.sessions[label]
		delete(v.sessions, label)
		for _, s := range oldSess.secretVariants {
			if v.releaseActiveSecretLocked(s) {
				changed = true
			}
		}
	}
	if changed {
		v.replacerDirty = true
	}
	v.gen.Add(1)
	return n
}

// CredentialsForURL resolves RFC 6265 matching cookies and host-matched token
// headers for the given session label and absolute http(s) URL.
func (v *SessionVault) CredentialsForURL(label, rawURL string) ([]HARHeader, error) {
	if v == nil {
		return nil, ErrSessionNotFound
	}
	key := strings.ToLower(strings.TrimSpace(label))

	v.mu.RLock()
	sess, ok := v.sessions[key]
	if !ok {
		v.mu.RUnlock()
		return nil, ErrSessionNotFound
	}
	// Snapshot the immutable slices stored on sess so we can release the lock quickly.
	sites := sess.sites
	cookies := sess.cookies
	tokens := sess.tokens
	now := v.now()
	v.mu.RUnlock()

	return matchSessionCredentialsForURL(sites, cookies, tokens, now, rawURL)
}

// HasCredentialsForURL reports whether the live session identified by label has
// at least one non-expired cookie (matching scheme, domain, and path) or
// host-exact token header usable for rawURL. It never returns secret values.
func (v *SessionVault) HasCredentialsForURL(label, rawURL string) bool {
	creds, err := v.CredentialsForURL(label, rawURL)
	return err == nil && len(creds) > 0
}

// ResolveSessionCredentials resolves RFC 6265 matching cookies and host-matched
// token headers for label across rawURLs from a single consistent snapshot of
// the session while atomically pinning all secret variants of that snapshot in
// activeSecrets until the returned release function is called.
// On error, any acquired pin is released before returning.
func (v *SessionVault) ResolveSessionCredentials(label string, rawURLs []string) (map[string][]HARHeader, func(), error) {
	if v == nil {
		return nil, func() {}, ErrSessionNotFound
	}
	key := strings.ToLower(strings.TrimSpace(label))

	v.mu.Lock()
	sess, ok := v.sessions[key]
	if !ok {
		v.mu.Unlock()
		return nil, func() {}, ErrSessionNotFound
	}
	sites := sess.sites
	cookies := sess.cookies
	tokens := sess.tokens
	variants := sess.secretVariants
	now := v.now()
	changed := false
	for _, s := range variants {
		if v.addActiveSecretLocked(s) {
			changed = true
		}
	}
	if changed {
		v.replacerDirty = true
		v.gen.Add(1)
	}
	v.mu.Unlock()

	release := v.releasePinnedFunc(variants)
	credsByURL := make(map[string][]HARHeader, len(rawURLs))
	matchedAny := false
	for _, rawURL := range rawURLs {
		if _, already := credsByURL[rawURL]; already {
			continue
		}
		creds, err := matchSessionCredentialsForURL(sites, cookies, tokens, now, rawURL)
		if err != nil {
			if errors.Is(err, ErrSessionEmpty) {
				credsByURL[rawURL] = nil
				continue
			}
			release()
			return nil, func() {}, err
		}
		matchedAny = true
		credsByURL[rawURL] = creds
	}
	if !matchedAny {
		release()
		return nil, func() {}, ErrSessionEmpty
	}
	return credsByURL, release, nil
}

// PinSessionSecrets increments activeSecrets ref-counts for every secret
// variant of the currently live sessions matching labels and returns an
// idempotent release function that decrements them (moving a variant to the
// bounded historicalSecrets LRU only when its ref-count drops to 0).
func (v *SessionVault) PinSessionSecrets(labels ...string) func() {
	if v == nil || len(labels) == 0 {
		return func() {}
	}
	v.mu.Lock()
	seen := make(map[string]struct{})
	var pinned []string
	changed := false
	for _, rawLabel := range labels {
		key := strings.ToLower(strings.TrimSpace(rawLabel))
		if key == "" {
			continue
		}
		sess, ok := v.sessions[key]
		if !ok {
			continue
		}
		for _, s := range sess.secretVariants {
			if _, dup := seen[s]; dup {
				continue
			}
			seen[s] = struct{}{}
			pinned = append(pinned, s)
			if v.addActiveSecretLocked(s) {
				changed = true
			}
		}
	}
	if changed {
		v.replacerDirty = true
		v.gen.Add(1)
	}
	v.mu.Unlock()
	return v.releasePinnedFunc(pinned)
}

// PinCredentials increments activeSecrets ref-counts for every secret variant
// derived from resolved credential headers (Cookie and token headers) and
// returns an idempotent release function that decrements them.
func (v *SessionVault) PinCredentials(creds []HARHeader) func() {
	if v == nil || len(creds) == 0 {
		return func() {}
	}
	return v.pinVariants(collectHeaderSecretVariants(creds))
}

func (v *SessionVault) pinVariants(variants []string) func() {
	if v == nil || len(variants) == 0 {
		return func() {}
	}
	seen := make(map[string]struct{}, len(variants))
	pinned := make([]string, 0, len(variants))
	for _, s := range variants {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		pinned = append(pinned, s)
	}
	if len(pinned) == 0 {
		return func() {}
	}
	v.mu.Lock()
	changed := false
	for _, s := range pinned {
		if v.addActiveSecretLocked(s) {
			changed = true
		}
	}
	if changed {
		v.replacerDirty = true
		v.gen.Add(1)
	}
	v.mu.Unlock()
	return v.releasePinnedFunc(pinned)
}

func (v *SessionVault) releasePinnedFunc(pinned []string) func() {
	if v == nil || len(pinned) == 0 {
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			v.mu.Lock()
			changed := false
			for _, s := range pinned {
				if v.releaseActiveSecretLocked(s) {
					changed = true
				}
			}
			if changed {
				v.replacerDirty = true
				v.gen.Add(1)
			}
			v.mu.Unlock()
		})
	}
}

func matchSessionCredentialsForURL(sites []string, cookies []SessionCookie, tokens []SessionToken, now time.Time, rawURL string) ([]HARHeader, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, ErrSessionScopeMismatch
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, ErrSessionScopeMismatch
	}
	reqHost, err := NormalizeSessionHost(u.Hostname())
	if err != nil {
		return nil, ErrSessionScopeMismatch
	}
	if !HostMatchesSites(reqHost, sites) {
		return nil, ErrSessionScopeMismatch
	}
	reqPath := u.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}

	var matchedCookies []SessionCookie
	for _, c := range cookies {
		if sessionCookieExpired(c.Expires, now) {
			continue
		}
		if c.Secure && scheme != "https" {
			continue
		}
		if !cookieDomainMatchesHost(c.Domain, c.HostOnly, reqHost) {
			continue
		}
		if !cookiePathMatches(reqPath, c.Path) {
			continue
		}
		matchedCookies = append(matchedCookies, c)
	}
	slices.SortFunc(matchedCookies, func(a, b SessionCookie) int {
		if len(a.Path) != len(b.Path) {
			if len(a.Path) > len(b.Path) {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if len(a.Domain) != len(b.Domain) {
			if len(a.Domain) > len(b.Domain) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Value, b.Value)
	})

	var headers []HARHeader
	if len(matchedCookies) > 0 {
		parts := make([]string, 0, len(matchedCookies))
		for _, c := range matchedCookies {
			parts = append(parts, c.Name+"="+c.Value)
		}
		headers = append(headers, HARHeader{
			Name:  "Cookie",
			Value: strings.Join(parts, "; "),
		})
	}

	// Host-exact tokens, lowercase-deduped and sorted by header name for determinism.
	matchedTokens := make(map[string]SessionToken)
	for _, tok := range tokens {
		if tok.Host == reqHost {
			matchedTokens[strings.ToLower(tok.Name)] = tok
		}
	}
	if len(matchedTokens) > 0 {
		names := make([]string, 0, len(matchedTokens))
		for lowerName := range matchedTokens {
			names = append(names, lowerName)
		}
		slices.Sort(names)
		for _, lowerName := range names {
			tok := matchedTokens[lowerName]
			headers = append(headers, HARHeader{Name: tok.Name, Value: tok.Value})
		}
	}

	if len(headers) == 0 {
		return nil, ErrSessionEmpty
	}
	return headers, nil
}

func sessionCookieExpired(expires float64, now time.Time) bool {
	if expires <= 0 {
		return false
	}
	if expires > 253402300799 { // year 9999; avoid int64 overflow
		return false
	}
	sec, frac := math.Modf(expires)
	return time.Unix(int64(sec), int64(frac*1e9)).Before(now)
}

func cookieDomainMatchesHost(cookieDomain string, hostOnly bool, reqHost string) bool {
	bare := strings.TrimPrefix(strings.ToLower(cookieDomain), ".")
	if bare == "" {
		return false
	}
	if hostOnly || isVaultIP(reqHost) {
		return reqHost == bare
	}
	return reqHost == bare || strings.HasSuffix(reqHost, "."+bare)
}

// cookiePathMatches implements RFC 6265 section 5.1.4 path-match.
func cookiePathMatches(reqPath, cookiePath string) bool {
	if cookiePath == "" {
		cookiePath = "/"
	}
	if reqPath == cookiePath {
		return true
	}
	if !strings.HasPrefix(reqPath, cookiePath) {
		return false
	}
	if strings.HasSuffix(cookiePath, "/") {
		return true
	}
	return len(reqPath) > len(cookiePath) && reqPath[len(cookiePath)] == '/'
}

func isAllDecimalDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isMixedAlnum(s string) bool {
	hasLetter, hasDigit := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			hasLetter = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
		if hasLetter && hasDigit {
			return true
		}
	}
	return false
}

// eligibleKnownCredential applies to known credentials (token headers,
// credential-named cookies, and HttpOnly cookies): redact any non-empty
// credential regardless of length, pure-digit, or "@" heuristics.
func eligibleKnownCredential(s string) bool {
	return strings.TrimSpace(s) != ""
}

// eligibleHeuristicSecret applies to generic non-credential, non-HttpOnly
// cookies so numeric IDs, short preferences, and email addresses remain
// visible for IDOR detection.
func eligibleHeuristicSecret(s string) bool {
	if len(s) < minVaultSecretLen {
		return false
	}
	if isAllDecimalDigits(s) {
		return false
	}
	if strings.Contains(s, "@") {
		return false
	}
	return true
}

// cookieSecret classifies whether a cookie value should be registered for
// redaction and whether it is a known credential (bypassing length, pure-digit,
// and "@" exclusions) or a heuristic secret.
func cookieSecret(c SessionCookie) (val string, known bool, ok bool) {
	v := strings.TrimSpace(c.Value)
	if v == "" {
		return "", false, false
	}
	if c.HTTPOnly || vaultSecretNameRe.MatchString(c.Name) {
		return v, true, true
	}
	if eligibleHeuristicSecret(v) && len(v) >= 24 && isMixedAlnum(v) {
		return v, false, true
	}
	return "", false, false
}

func secretTokenCandidates(raw string) []string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil
	}
	var out []string
	if eligibleKnownCredential(v) {
		out = append(out, v)
	}
	fields := strings.Fields(v)
	if len(fields) == 2 && (strings.EqualFold(fields[0], "bearer") || strings.EqualFold(fields[0], "token") || strings.EqualFold(fields[0], "basic")) {
		if eligibleKnownCredential(fields[1]) {
			out = append(out, fields[1])
		}
	}
	return out
}

func secretVariants(raw string, known bool) []string {
	eligible := eligibleHeuristicSecret
	if known {
		eligible = eligibleKnownCredential
	}
	v := strings.TrimSpace(raw)
	if !eligible(v) {
		return nil
	}
	seen := make(map[string]struct{}, 7)
	out := make([]string, 0, 7)
	add := func(cand string) {
		if !eligible(cand) {
			return
		}
		if _, ok := seen[cand]; ok {
			return
		}
		seen[cand] = struct{}{}
		out = append(out, cand)
	}
	add(v)
	add(url.QueryEscape(v))
	if unescaped, err := url.QueryUnescape(v); err == nil {
		add(unescaped)
	}
	add(url.PathEscape(v))
	if unescaped, err := url.PathUnescape(v); err == nil {
		add(unescaped)
	}
	if jb, err := json.Marshal(v); err == nil && len(jb) >= 2 {
		add(string(jb[1 : len(jb)-1]))
	}
	var noHTML bytes.Buffer
	enc := json.NewEncoder(&noHTML)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err == nil {
		jb := bytes.TrimSpace(noHTML.Bytes())
		if len(jb) >= 2 {
			add(string(jb[1 : len(jb)-1]))
		}
	}
	return out
}

func collectSessionSecretVariants(cookies []SessionCookie, tokens []SessionToken) []string {
	seen := make(map[string]struct{})
	var out []string
	addAll := func(variants []string) {
		for _, s := range variants {
			if _, dup := seen[s]; dup {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, c := range cookies {
		if val, known, ok := cookieSecret(c); ok {
			addAll(secretVariants(val, known))
		}
	}
	for _, tok := range tokens {
		for _, cand := range secretTokenCandidates(tok.Value) {
			addAll(secretVariants(cand, true))
		}
	}
	return out
}

func collectHeaderSecretVariants(creds []HARHeader) []string {
	var cookies []SessionCookie
	var tokens []SessionToken
	for _, h := range creds {
		name := strings.TrimSpace(h.Name)
		if name == "" {
			continue
		}
		if strings.EqualFold(name, "cookie") {
			for _, part := range strings.Split(h.Value, ";") {
				k, v, ok := strings.Cut(part, "=")
				if !ok {
					continue
				}
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				if k == "" || v == "" {
					continue
				}
				cookies = append(cookies, SessionCookie{Name: k, Value: v})
			}
			continue
		}
		if strings.TrimSpace(h.Value) != "" {
			tokens = append(tokens, SessionToken{Name: name, Value: h.Value})
		}
	}
	return collectSessionSecretVariants(cookies, tokens)
}

// addActiveSecretLocked increments the live-session reference count for s,
// removing it from historicalSecrets if present. Returns true iff s was newly
// added to the redaction union (active ∪ historical).
func (v *SessionVault) addActiveSecretLocked(s string) bool {
	if count := v.activeSecrets[s]; count > 0 {
		v.activeSecrets[s] = count + 1
		return false
	}
	v.activeSecrets[s] = 1
	if el, ok := v.historicalSecrets[s]; ok {
		v.historicalLRU.Remove(el)
		delete(v.historicalSecrets, s)
		return false
	}
	return true
}

// releaseActiveSecretLocked decrements the live-session reference count for s.
// When no live session still holds s, it moves into the bounded historical LRU.
// Returns true iff the redaction union changed (because an older historical
// entry was evicted).
func (v *SessionVault) releaseActiveSecretLocked(s string) bool {
	count := v.activeSecrets[s]
	if count <= 0 {
		return false
	}
	if count > 1 {
		v.activeSecrets[s] = count - 1
		return false
	}
	delete(v.activeSecrets, s)
	_, evicted := v.rememberHistoricalLocked(s)
	return evicted
}

// rememberHistoricalLocked inserts s into the bounded historical LRU (unless it
// is currently live in activeSecrets). Returns whether s was newly added to
// historicalSecrets and whether an older historical entry was evicted.
func (v *SessionVault) rememberHistoricalLocked(s string) (added bool, evicted bool) {
	if v.activeSecrets[s] > 0 {
		return false, false
	}
	if el, ok := v.historicalSecrets[s]; ok {
		v.historicalLRU.MoveToFront(el)
		return false, false
	}
	for v.historicalLRU.Len() >= maxVaultRedactionValues {
		oldest := v.historicalLRU.Back()
		if oldest == nil {
			break
		}
		delete(v.historicalSecrets, oldest.Value.(string))
		v.historicalLRU.Remove(oldest)
		evicted = true
	}
	el := v.historicalLRU.PushFront(s)
	v.historicalSecrets[s] = el
	return true, evicted
}

func (v *SessionVault) rebuildReplacerLocked() {
	total := len(v.activeSecrets) + len(v.historicalSecrets)
	if total == 0 {
		v.sortedSecrets = nil
		v.replacer = nil
		v.multiReplacer = nil
		v.pathReplacer = nil
		v.queryReplacer = nil
		v.queryDecodedReplacer = nil
		v.tokenSafeReplacer = nil
		v.shortTokenSecrets = nil
		v.replacerDirty = false
		return
	}
	keys := make([]string, 0, total)
	for k := range v.activeSecrets {
		keys = append(keys, k)
	}
	for k := range v.historicalSecrets {
		keys = append(keys, k)
	}
	// Longest-first so composite values (e.g. "Bearer <tok>") are scrubbed as one
	// unit before shorter substrings ("<tok>").
	slices.SortFunc(keys, func(a, b string) int {
		if len(a) != len(b) {
			if len(a) > len(b) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	pairs := make([]string, 0, len(keys)*2)
	hasSingleByte := false
	for _, k := range keys {
		pairs = append(pairs, k, vaultRedactedPlaceholder)
		if isSingleByteSecretVariant(k) {
			hasSingleByte = true
		}
	}
	v.sortedSecrets = keys
	v.replacer = strings.NewReplacer(pairs...)

	if hasSingleByte {
		multiPairs := make([]string, 0, len(pairs))
		for _, k := range keys {
			if isSingleByteSecretVariant(k) {
				continue
			}
			multiPairs = append(multiPairs, k, vaultRedactedPlaceholder)
		}
		if len(multiPairs) == 0 {
			v.multiReplacer = nil
		} else {
			v.multiReplacer = strings.NewReplacer(multiPairs...)
		}
	} else {
		v.multiReplacer = v.replacer
	}

	hasKey := func(target string) bool {
		if v.activeSecrets[target] > 0 {
			return true
		}
		_, ok := v.historicalSecrets[target]
		return ok
	}
	if hasKey("/") {
		pathPairs := make([]string, 0, len(pairs))
		for _, k := range keys {
			if k == "/" {
				continue
			}
			pathPairs = append(pathPairs, k, vaultRedactedPlaceholder)
		}
		if len(pathPairs) == 0 {
			v.pathReplacer = nil
		} else {
			v.pathReplacer = strings.NewReplacer(pathPairs...)
		}
	} else {
		v.pathReplacer = v.replacer
	}
	if hasKey("&") || hasKey("=") {
		queryPairs := make([]string, 0, len(pairs))
		for _, k := range keys {
			if k == "&" || k == "=" {
				continue
			}
			queryPairs = append(queryPairs, k, vaultRedactedPlaceholder)
		}
		if len(queryPairs) == 0 {
			v.queryReplacer = nil
		} else {
			v.queryReplacer = strings.NewReplacer(queryPairs...)
		}
	} else {
		v.queryReplacer = v.replacer
	}

	queryDecodedPairs := make([]string, 0, len(pairs))
	tokenSafePairs := make([]string, 0, len(pairs))
	seenTokenLower := make(map[string]struct{}, len(keys))
	var shortTokens map[string]struct{}
	for _, k := range keys {
		if isQueryDecodedCheckSecret(k) {
			// Mapping every >=2-byte secret to "" guarantees Replace(s) strictly
			// shortens s iff any secret matched, even if a secret equals "[hidden]".
			queryDecodedPairs = append(queryDecodedPairs, k, "")
		}
		if len(k) >= minTokenSafeSecretLen {
			if !isExcludedTokenSafeSecret(k) {
				lk := strings.ToLower(k)
				if lk != vaultTokenSafePlaceholder {
					if _, dup := seenTokenLower[lk]; !dup {
						seenTokenLower[lk] = struct{}{}
						tokenSafePairs = append(tokenSafePairs, lk, vaultTokenSafePlaceholder)
					}
				}
			}
		} else if len(k) >= 2 && !isExcludedTokenSafeSecret(k) {
			if shortTokens == nil {
				shortTokens = make(map[string]struct{})
			}
			shortTokens[strings.ToLower(k)] = struct{}{}
		}
	}
	if len(queryDecodedPairs) == 0 {
		v.queryDecodedReplacer = nil
	} else {
		v.queryDecodedReplacer = strings.NewReplacer(queryDecodedPairs...)
	}
	if len(tokenSafePairs) == 0 {
		v.tokenSafeReplacer = nil
	} else {
		v.tokenSafeReplacer = strings.NewReplacer(tokenSafePairs...)
	}
	v.shortTokenSecrets = shortTokens
	v.replacerDirty = false
}

func (v *SessionVault) getReplacer() *strings.Replacer {
	v.mu.RLock()
	if !v.replacerDirty {
		repl := v.replacer
		v.mu.RUnlock()
		return repl
	}
	v.mu.RUnlock()

	v.mu.Lock()
	if v.replacerDirty {
		v.rebuildReplacerLocked()
	}
	repl := v.replacer
	v.mu.Unlock()
	return repl
}

func (v *SessionVault) getRedactors() vaultRedactors {
	if v == nil {
		return vaultRedactors{}
	}
	snapshot := func() vaultRedactors {
		var knownTokens map[string]struct{}
		if len(v.knownTokenHeaders) > 0 {
			knownTokens = make(map[string]struct{}, len(v.knownTokenHeaders))
			for k := range v.knownTokenHeaders {
				knownTokens[k] = struct{}{}
			}
		}
		return vaultRedactors{
			repl:             v.replacer,
			multiRepl:        v.multiReplacer,
			pathRepl:         v.pathReplacer,
			queryRepl:        v.queryReplacer,
			queryDecodedRepl: v.queryDecodedReplacer,
			tokenSafeRepl:    v.tokenSafeReplacer,
			shortTokenSecret: v.shortTokenSecrets,
			sortedSecrets:    v.sortedSecrets,
			knownTokens:      knownTokens,
		}
	}
	v.mu.RLock()
	if !v.replacerDirty {
		r := snapshot()
		v.mu.RUnlock()
		return r
	}
	v.mu.RUnlock()

	v.mu.Lock()
	if v.replacerDirty {
		v.rebuildReplacerLocked()
	}
	r := snapshot()
	v.mu.Unlock()
	return r
}

func isSingleByteSecretVariant(s string) bool {
	if len(s) <= 1 {
		return true
	}
	return len(s) == 3 && s[0] == '%' && isHexDigit(s[1]) && isHexDigit(s[2])
}

func isQueryDecodedCheckSecret(s string) bool {
	if isSingleByteSecretVariant(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '=', '&', '?', '+', '%':
			continue
		default:
			return true
		}
	}
	return false
}

func isExcludedTokenSafeSecret(s string) bool {
	if s == "" {
		return true
	}
	allDigitsDotsColons := true
	hasDotOrColon := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			continue
		}
		if c == '.' || c == ':' {
			hasDotOrColon = true
			continue
		}
		allDigitsDotsColons = false
		break
	}
	if !allDigitsDotsColons {
		return false
	}
	return hasDotOrColon || len(s) < minVaultSecretLen
}

// redactTokenSafe replaces any registered vault secret of length >= minLen
// (excluding short numeric/IP-shaped fragments so literal IPs and ports are
// never broken) or JWT inside s with a syntax-safe token replacement such as
// "hidden" for DNS hostnames and MIME media types.
func (v *SessionVault) redactTokenSafe(s string, minLen int, replacement string) (string, bool) {
	r := v.getRedactors()
	return redactTokenSafeWith(s, minLen, replacement, r.tokenSafeRepl, r.sortedSecrets)
}

func redactTokenSafeWith(s string, minLen int, replacement string, prebuilt *strings.Replacer, sortedSecrets []string) (string, bool) {
	if s == "" {
		return "", false
	}
	if minLen < 1 {
		minLen = 1
	}
	cur := s
	changed := false
	if jwts := accessJWTs(cur); len(jwts) > 0 {
		for _, tok := range jwts {
			cur = strings.ReplaceAll(cur, tok, replacement)
		}
		changed = true
	}
	if minLen == minTokenSafeSecretLen && replacement == vaultTokenSafePlaceholder {
		if prebuilt != nil {
			lower := strings.ToLower(cur)
			if red := prebuilt.Replace(lower); red != lower {
				return red, true
			}
		}
		return cur, changed
	}
	if len(sortedSecrets) == 0 {
		return cur, changed
	}
	seenLower := make(map[string]struct{}, len(sortedSecrets))
	pairs := make([]string, 0, len(sortedSecrets)*2)
	replLower := strings.ToLower(replacement)
	for _, k := range sortedSecrets {
		if len(k) < minLen || isExcludedTokenSafeSecret(k) {
			continue
		}
		lk := strings.ToLower(k)
		if lk == replLower {
			continue
		}
		if _, dup := seenLower[lk]; dup {
			continue
		}
		seenLower[lk] = struct{}{}
		pairs = append(pairs, lk, replacement)
	}
	if len(pairs) == 0 {
		return cur, changed
	}
	lower := strings.ToLower(cur)
	if red := strings.NewReplacer(pairs...).Replace(lower); red != lower {
		return red, true
	}
	return cur, changed
}

func redactPlainTextWith(s string, repl *strings.Replacer) string {
	if s == "" {
		return ""
	}
	if repl != nil {
		s = repl.Replace(s)
	}
	return redactHeadNonCredentialLine(s)
}

// RedactBytes replaces all active and remembered historical secret values
// (longest-first) with "[hidden]".
func (v *SessionVault) RedactBytes(raw []byte) []byte {
	if len(raw) == 0 {
		return append([]byte(nil), raw...)
	}
	if v == nil {
		return append([]byte(nil), raw...)
	}
	repl := v.getReplacer()
	if repl == nil {
		return append([]byte(nil), raw...)
	}
	return []byte(repl.Replace(string(raw)))
}

// RedactURL scrubs remembered vault secrets (including multi-segment path
// secrets and cross-delimiter query secrets) and JWTs from URL userinfo, path,
// query, and fragment while preserving Scheme, Host, and valid URL syntax.
func (v *SessionVault) RedactURL(rawURL string) string {
	return redactURLWithRedactors(rawURL, v.getRedactors())
}

func redactURLWithRedactors(rawURL string, r vaultRedactors) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return redactPlainTextWith(redactURLUserinfo(trimmed), r.repl)
	}
	// Non-hierarchical opaque URIs (e.g. "secret:tok" or "mailto:a@b") carry no
	// host to preserve; redact the whole value so secrets spanning ':' are caught.
	if u.Host == "" && u.Opaque != "" {
		return redactPlainTextWith(trimmed, r.repl)
	}
	if u.User != nil {
		u.User = url.User(vaultRedactedPlaceholder)
	}

	redactURLPath(u, r.pathRepl, r.repl)
	if u.RawQuery != "" {
		u.RawQuery = redactURLQuery(u.RawQuery, r)
	}
	redactURLFragment(u, r.repl)

	res := u.String()
	if _, err := url.Parse(res); err != nil {
		u.RawPath = ""
		u.RawQuery = sanitizeURLQuery(u.RawQuery)
		u.RawFragment = ""
		res = u.String()
	}
	return res
}

func applyOutsidePlaceholder(s string, fn func(string) string) string {
	if s == "" {
		return ""
	}
	if !strings.Contains(s, vaultRedactedPlaceholder) {
		return fn(s)
	}
	parts := strings.Split(s, vaultRedactedPlaceholder)
	for i, part := range parts {
		if part != "" {
			parts[i] = fn(part)
		}
	}
	return strings.Join(parts, vaultRedactedPlaceholder)
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func unhexDigit(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	default:
		return b - 'A' + 10
	}
}

func hasValidPercentEscapes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHexDigit(s[i+1]) || !isHexDigit(s[i+2]) {
				return false
			}
			i += 2
		}
	}
	return true
}

func redactURLPath(u *url.URL, pathRepl, fullRepl *strings.Replacer) {
	rawPath := u.EscapedPath()
	if rawPath == "" {
		return
	}
	needLeadingSlash := strings.HasPrefix(rawPath, "/") || u.Host != ""
	restoreLeadingSlash := func(p string) string {
		if needLeadingSlash && p != "" && !strings.HasPrefix(p, "/") {
			return "/" + p
		}
		return p
	}

	p1 := redactPlainTextWith(rawPath, pathRepl)
	if dec1, err1 := url.PathUnescape(p1); err1 == nil {
		// If literal "/" is a vault secret (pathRepl != fullRepl), also scrub
		// percent-encoded "/" (e.g. lowercase %2f) inside individual segments
		// before unescaping the full path.
		segChanged := false
		if pathRepl != fullRepl && strings.Contains(p1, "%") {
			segs := strings.Split(p1, "/")
			for i, seg := range segs {
				if !strings.Contains(seg, "%") {
					continue
				}
				redSeg := applyOutsidePlaceholder(seg, func(chunk string) string {
					if dec, err := url.PathUnescape(chunk); err == nil {
						if r := redactPlainTextWith(dec, fullRepl); r != dec {
							segChanged = true
							return escapePathTokenPreservingPlaceholder(r)
						}
					}
					return chunk
				})
				segs[i] = redSeg
			}
			if segChanged {
				p1 = strings.Join(segs, "/")
				if d, err := url.PathUnescape(p1); err == nil {
					dec1 = d
				}
			}
		}

		dec2 := applyOutsidePlaceholder(dec1, func(chunk string) string {
			return redactPlainTextWith(chunk, pathRepl)
		})
		if p1 == rawPath && !segChanged && dec2 == dec1 {
			return
		}
		if dec2 == dec1 {
			p1 = restoreLeadingSlash(p1)
			dec1 = restoreLeadingSlash(dec1)
			u.Path = dec1
			u.RawPath = sanitizeURLPath(p1)
			return
		}
		dec2 = restoreLeadingSlash(dec2)
		u.Path = dec2
		u.RawPath = ""
		return
	}

	// p1 broke a %XX escape (e.g. 1-char hex secret matching inside "%21");
	// fall back to decoded u.Path without corrupting unrelated %XX sequences.
	dec2 := redactPlainTextWith(u.Path, pathRepl)
	changed := dec2 != u.Path
	if pathRepl != fullRepl && strings.Contains(rawPath, "%") {
		segs := strings.Split(rawPath, "/")
		for i, seg := range segs {
			if !strings.Contains(seg, "%") {
				continue
			}
			if dec, err := url.PathUnescape(seg); err == nil {
				if r := redactPlainTextWith(dec, fullRepl); r != dec {
					segs[i] = escapePathTokenPreservingPlaceholder(r)
					changed = true
				}
			}
		}
		if changed && dec2 == u.Path {
			joined := restoreLeadingSlash(strings.Join(segs, "/"))
			if d, err := url.PathUnescape(joined); err == nil {
				u.Path = d
				u.RawPath = sanitizeURLPath(joined)
				return
			}
		}
	}
	if !changed {
		return
	}
	u.Path = restoreLeadingSlash(dec2)
	u.RawPath = ""
}

func escapePathTokenPreservingPlaceholder(s string) string {
	const encodedPlaceholder = "%5Bhidden%5D"
	if s == vaultRedactedPlaceholder {
		return encodedPlaceholder
	}
	parts := strings.Split(s, vaultRedactedPlaceholder)
	for i, p := range parts {
		if p != "" {
			parts[i] = url.PathEscape(p)
		}
	}
	return strings.Join(parts, encodedPlaceholder)
}

func escapeQueryTokenPreservingPlaceholder(s string) string {
	const encodedPlaceholder = "%5Bhidden%5D"
	if s == vaultRedactedPlaceholder {
		return encodedPlaceholder
	}
	parts := strings.Split(s, vaultRedactedPlaceholder)
	for i, p := range parts {
		if p != "" {
			parts[i] = url.QueryEscape(p)
		}
	}
	return strings.Join(parts, encodedPlaceholder)
}

func sanitizeURLPath(raw string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(raw) + 16)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '%' && i+2 < len(raw) && isHexDigit(raw[i+1]) && isHexDigit(raw[i+2]) {
			b.WriteString(raw[i : i+3])
			i += 2
			continue
		}
		if isSafePathChar(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0f])
	}
	return b.String()
}

func isSafePathChar(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '-', '.', '_', '~', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '/':
		return true
	}
	return false
}

func sanitizeURLQuery(raw string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(raw) + 16)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '%' && i+2 < len(raw) && isHexDigit(raw[i+1]) && isHexDigit(raw[i+2]) {
			b.WriteString(raw[i : i+3])
			i += 2
			continue
		}
		if isSafeQueryChar(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0f])
	}
	return b.String()
}

func isSafeQueryChar(c byte) bool {
	return isSafePathChar(c) || c == '?'
}

// unescapeQueryNonDelimiters decodes %XX (except %26 '&' and %3D '=') and '+'
// so cross-delimiter secrets with arbitrary percent-encoding can be matched on
// the whole query string without splitting unrelated encoded '&' or '=' values.
func unescapeQueryNonDelimiters(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' {
			b.WriteByte(' ')
			continue
		}
		if c == '%' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			decoded := (unhexDigit(s[i+1]) << 4) | unhexDigit(s[i+2])
			if decoded == '&' || decoded == '=' {
				b.WriteString(s[i : i+3])
			} else {
				b.WriteByte(decoded)
			}
			i += 2
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func applyOutsidePlaceholders(s string, fn func(string) string) string {
	if s == "" {
		return ""
	}
	if !strings.Contains(s, vaultEncodedRedactedPlaceholder) {
		return applyOutsidePlaceholder(s, fn)
	}
	parts := strings.Split(s, vaultEncodedRedactedPlaceholder)
	for i, part := range parts {
		if part != "" {
			parts[i] = applyOutsidePlaceholder(part, fn)
		}
	}
	return strings.Join(parts, vaultEncodedRedactedPlaceholder)
}

// unescapeQueryLenient decodes every valid %XX sequence (and '+' -> ' ' when
// plusAsSpace is true) while leaving malformed '%' literals intact so invalid
// escapes earlier in a query cannot defeat decoded secret inspection.
func unescapeQueryLenient(s string, plusAsSpace bool) string {
	if !strings.ContainsRune(s, '%') && (!plusAsSpace || !strings.ContainsRune(s, '+')) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if plusAsSpace && c == '+' {
			b.WriteByte(' ')
			continue
		}
		if c == '%' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			b.WriteByte((unhexDigit(s[i+1]) << 4) | unhexDigit(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func hasDecodedQuerySecretLeak(cur string, queryDecodedRepl *strings.Replacer) bool {
	if cur == "" {
		return false
	}
	checkChunk := func(chunk string) bool {
		if chunk == "" {
			return false
		}
		decPath := unescapeQueryLenient(chunk, false)
		if queryDecodedRepl != nil && len(queryDecodedRepl.Replace(decPath)) < len(decPath) {
			return true
		}
		if len(accessJWTs(decPath)) > 0 {
			return true
		}
		if strings.ContainsRune(chunk, '+') {
			decQuery := unescapeQueryLenient(chunk, true)
			if queryDecodedRepl != nil && len(queryDecodedRepl.Replace(decQuery)) < len(decQuery) {
				return true
			}
			if len(accessJWTs(decQuery)) > 0 {
				return true
			}
		}
		return false
	}
	for _, part := range strings.Split(cur, vaultEncodedRedactedPlaceholder) {
		for _, chunk := range strings.Split(part, vaultRedactedPlaceholder) {
			if checkChunk(chunk) {
				return true
			}
		}
	}
	return false
}

func redactURLQueryPasses(cur string, queryRepl, fullRepl *strings.Replacer) (string, bool) {
	changed := false

	// Pass 1: run whole-query redaction on rawQuery first to catch cross-'=' and
	// cross-'&' secrets (e.g. "alpha=beta-session987", "foo&bar-secret").
	p1Changed := false
	q1 := applyOutsidePlaceholders(cur, func(chunk string) string {
		r := redactPlainTextWith(chunk, queryRepl)
		if r != chunk && hasValidPercentEscapes(r) {
			p1Changed = true
			return r
		}
		return chunk
	})
	if p1Changed {
		cur = q1
		changed = true
	}

	// Pass 2: run whole-query redaction on non-delimiter-unescaped text outside
	// existing placeholders to catch cross-delimiter secrets with arbitrary %XX.
	decChanged := false
	q2 := applyOutsidePlaceholders(cur, func(chunk string) string {
		dec := unescapeQueryNonDelimiters(chunk)
		red := redactPlainTextWith(dec, queryRepl)
		if red != dec {
			decChanged = true
			return red
		}
		return chunk
	})
	if decChanged {
		cur = q2
		changed = true
	}

	// Pass 3: check decoded individual query keys and values with fullRepl so
	// encoded %2F / %26 / %3D / '+' forms match raw secrets (including 1-char
	// '&' or '=' credentials and fallback when Pass 1 broke a %XX escape).
	pairs := strings.Split(cur, "&")
	pairChanged := false
	redactTok := func(tok string) string {
		if tok == "" {
			return ""
		}
		return applyOutsidePlaceholders(tok, func(chunk string) string {
			if dec, err := url.QueryUnescape(chunk); err == nil {
				if red := redactPlainTextWith(dec, fullRepl); red != dec {
					pairChanged = true
					return escapeQueryTokenPreservingPlaceholder(red)
				}
				return chunk
			}
			if red := redactPlainTextWith(chunk, fullRepl); red != chunk {
				pairChanged = true
				return escapeQueryTokenPreservingPlaceholder(red)
			}
			return chunk
		})
	}
	for i, pair := range pairs {
		if pair == "" {
			continue
		}
		k, v, hasEq := strings.Cut(pair, "=")
		rk := redactTok(k)
		if !hasEq {
			pairs[i] = rk
			continue
		}
		rv := redactTok(v)
		pairs[i] = rk + "=" + rv
	}
	if pairChanged {
		cur = strings.Join(pairs, "&")
		changed = true
	}
	return cur, changed
}

func redactURLQuery(rawQuery string, r vaultRedactors) string {
	if rawQuery == "" {
		return ""
	}
	cur := rawQuery
	changed := false

	// Pass 0 (pre-placeholder protection): if the original rawQuery already
	// contains literal "[hidden]" or "%5Bhidden%5D" (for example, a registered
	// credential whose own value embeds "[hidden]", such as
	// "alpha[hidden]beta987"), check complete multi-char credentials on BOTH the
	// unsplit original query and its leniently decoded forms BEFORE any pass
	// inserts replacement markers. Failing closed to "%5Bhidden%5D" guarantees
	// mixed literal+encoded credentials can never survive, while normal queries
	// without literal placeholders skip this branch completely.
	if strings.Contains(cur, vaultRedactedPlaceholder) || strings.Contains(cur, vaultEncodedRedactedPlaceholder) {
		if r.multiRepl != nil && redactPlainTextWith(cur, r.multiRepl) != cur {
			return vaultEncodedRedactedPlaceholder
		}
		if r.queryDecodedRepl != nil {
			decPath := unescapeQueryLenient(cur, false)
			if len(r.queryDecodedRepl.Replace(decPath)) < len(decPath) || len(accessJWTs(decPath)) > 0 {
				return vaultEncodedRedactedPlaceholder
			}
			if strings.ContainsRune(cur, '+') {
				decQuery := unescapeQueryLenient(cur, true)
				if len(r.queryDecodedRepl.Replace(decQuery)) < len(decQuery) || len(accessJWTs(decQuery)) > 0 {
					return vaultEncodedRedactedPlaceholder
				}
			}
		}
	}

	// Run multi-char secrets before 1-char secrets when both exist so a 1-char
	// credential (e.g. HttpOnly seen=1) cannot split a mixed-encoded multi-char
	// secret before the decoded fail-closed check inspects it.
	if r.multiRepl != r.repl {
		var c1 bool
		cur, c1 = redactURLQueryPasses(cur, r.multiRepl, r.multiRepl)
		changed = changed || c1
	} else {
		var c1 bool
		cur, c1 = redactURLQueryPasses(cur, r.queryRepl, r.repl)
		changed = changed || c1
	}

	// Pass 4 (fail-closed): build fully decoded comparison copies (PathUnescape
	// and QueryUnescape semantics) outside already-redacted placeholders. If any
	// multi-char non-delimiter secret (e.g. alpha=beta&session987 encoded as
	// alpha=beta%26session987) or JWT still matches, replace the entire query.
	if hasDecodedQuerySecretLeak(cur, r.queryDecodedRepl) {
		return vaultEncodedRedactedPlaceholder
	}

	if r.multiRepl != r.repl {
		var c2 bool
		cur, c2 = redactURLQueryPasses(cur, r.queryRepl, r.repl)
		changed = changed || c2
	}

	if !changed {
		return rawQuery
	}
	return sanitizeURLQuery(cur)
}

func redactURLFragment(u *url.URL, fullRepl *strings.Replacer) {
	if u.Fragment == "" && u.RawFragment == "" {
		return
	}
	rawFrag := u.EscapedFragment()
	f1 := redactPlainTextWith(rawFrag, fullRepl)
	if dec1, err1 := url.PathUnescape(f1); err1 == nil {
		dec2 := applyOutsidePlaceholder(dec1, func(chunk string) string {
			return redactPlainTextWith(chunk, fullRepl)
		})
		if f1 == rawFrag && dec2 == dec1 {
			return
		}
		u.Fragment = dec2
		u.RawFragment = ""
		return
	}
	if dec2 := redactPlainTextWith(u.Fragment, fullRepl); dec2 != u.Fragment {
		u.Fragment = dec2
		u.RawFragment = ""
	}
}

// RedactHead scrubs Cookie, Authorization, Proxy-Authorization, Set-Cookie,
// and any credential/token header values in an HTTP request or response head to
// "[hidden]", while preserving HTTP start-line framing, header names, and
// strictly validated framing/routing header values (Host, ASCII-digit
// Content-Length, allowlisted Transfer-Encoding/Content-Encoding/Connection,
// and Content-Type media-type/standard-charset) even when short known
// credentials (such as an HttpOnly 1-char cookie) are registered in the vault.
func (v *SessionVault) RedactHead(rawHead []byte) []byte {
	if len(rawHead) == 0 {
		return append([]byte(nil), rawHead...)
	}
	r := v.getRedactors()
	redactValue := func(s string) string {
		return redactPlainTextWith(s, r.repl)
	}
	redactURL := func(raw string) string {
		return redactURLWithRedactors(raw, r)
	}
	redactHost := func(raw string) string {
		return redactHostHeaderValue(raw, redactValue, r)
	}

	s := string(rawHead)
	var out strings.Builder
	out.Grow(len(s))
	lineIdx := 0
	inHeaders := true
	for len(s) > 0 {
		nl := strings.IndexByte(s, '\n')
		var line, eol string
		if nl < 0 {
			line = s
			s = ""
		} else {
			if nl > 0 && s[nl-1] == '\r' {
				line = s[:nl-1]
				eol = "\r\n"
			} else {
				line = s[:nl]
				eol = "\n"
			}
			s = s[nl+1:]
		}
		if lineIdx == 0 {
			out.WriteString(redactHeadStartLine(line, redactValue, redactURL, redactHost))
			out.WriteString(eol)
			lineIdx++
			continue
		}
		if !inHeaders {
			out.WriteString(redactValue(line))
			out.WriteString(eol)
			continue
		}
		if line == "" {
			inHeaders = false
			out.WriteString(eol)
			continue
		}
		name, rest, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			out.WriteString(redactValue(line))
			out.WriteString(eol)
			continue
		}
		if isRedactedHeadHeader(name, r.knownTokens) {
			out.WriteString(name)
			out.WriteString(": ")
			out.WriteString(vaultRedactedPlaceholder)
			out.WriteString(eol)
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(name))
		// Never redact the header name itself; redact only the value portion.
		wsLen := 0
		for wsLen < len(rest) && (rest[wsLen] == ' ' || rest[wsLen] == '\t') {
			wsLen++
		}
		out.WriteString(name)
		out.WriteByte(':')
		out.WriteString(rest[:wsLen])
		val := rest[wsLen:]
		switch lower {
		case "host":
			out.WriteString(redactHost(val))
		case "content-length":
			if isValidContentLengthValue(val) {
				out.WriteString(val)
			} else {
				out.WriteString(redactValue(val))
			}
		case "transfer-encoding", "content-encoding":
			if isAllowedEncodingHeaderValue(val) {
				out.WriteString(val)
			} else {
				out.WriteString(redactValue(val))
			}
		case "connection":
			if isAllowedConnectionHeaderValue(val) {
				out.WriteString(val)
			} else {
				out.WriteString(redactValue(val))
			}
		case "content-type":
			out.WriteString(redactContentTypeValue(val, redactValue, r))
		case "location":
			out.WriteString(redactURL(val))
		default:
			out.WriteString(redactValue(val))
		}
		out.WriteString(eol)
	}
	return []byte(out.String())
}

func isValidContentLengthValue(rawVal string) bool {
	trimmed := strings.TrimSpace(rawVal)
	if trimmed == "" {
		return false
	}
	parts := strings.Split(trimmed, ",")
	first := ""
	for i, part := range parts {
		elem := strings.TrimSpace(part)
		if !isAllDecimalDigits(elem) {
			return false
		}
		if i == 0 {
			first = elem
		} else if elem != first {
			return false
		}
	}
	return true
}

func isValidHostPort(port string) bool {
	if len(port) == 0 || len(port) > 5 || !isAllDecimalDigits(port) {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func redactDotSeparatedJWTs(s, replacement string) (string, bool) {
	if strings.Count(s, ".") < 2 {
		return s, false
	}
	parts := strings.Split(s, ".")
	out := make([]string, 0, len(parts))
	changed := false
	for i := 0; i < len(parts); {
		if i+2 < len(parts) && looksLikeJWTSegment(parts[i]+"."+parts[i+1]+"."+parts[i+2]) {
			out = append(out, replacement)
			changed = true
			i += 3
			continue
		}
		out = append(out, parts[i])
		i++
	}
	if !changed {
		return s, false
	}
	return strings.Join(out, "."), true
}

func redactMediaTokenJWTs(tok, replacement string) (string, bool) {
	if !strings.ContainsRune(tok, '.') {
		return tok, false
	}
	parts := strings.Split(tok, "+")
	changed := false
	for i, part := range parts {
		if red, c := redactDotSeparatedJWTs(part, replacement); c {
			parts[i] = red
			changed = true
		}
	}
	if !changed {
		return tok, false
	}
	return strings.Join(parts, "+"), true
}

func sanitizeDNSHostTokens(rawHost string, r vaultRedactors) (string, bool) {
	cur := rawHost
	changed := false

	// Check 3-label JWT runs before lowercasing (base64url is case-sensitive).
	if red, c := redactDotSeparatedJWTs(cur, vaultTokenSafePlaceholder); c {
		cur = red
		changed = true
	}

	if red, c := redactTokenSafeWith(cur, minTokenSafeSecretLen, vaultTokenSafePlaceholder, r.tokenSafeRepl, r.sortedSecrets); c {
		cur = red
		changed = true
	}

	if len(r.shortTokenSecret) > 0 {
		labels := strings.Split(cur, ".")
		labelChanged := false
		for i, label := range labels {
			if len(label) < 2 || len(label) >= minTokenSafeSecretLen || isAllDecimalDigits(label) {
				continue
			}
			if _, ok := r.shortTokenSecret[strings.ToLower(label)]; ok {
				labels[i] = vaultTokenSafePlaceholder
				labelChanged = true
			}
		}
		if labelChanged {
			cur = strings.Join(labels, ".")
			changed = true
		}
	}

	return cur, changed
}

func redactHostHeaderValue(rawVal string, redactValue func(string) string, r vaultRedactors) string {
	trimmed := strings.TrimSpace(rawVal)
	if trimmed == "" || hasForbiddenHostChars(trimmed) {
		return redactValue(rawVal)
	}
	if strings.HasPrefix(trimmed, "[") {
		end := strings.IndexByte(trimmed, ']')
		if end < 0 {
			return redactValue(rawVal)
		}
		hostBracket := trimmed[:end+1]
		normHost, err := NormalizeSessionHost(hostBracket)
		if err != nil {
			return redactValue(rawVal)
		}
		rest := trimmed[end+1:]
		if rest != "" && (!strings.HasPrefix(rest, ":") || !isValidHostPort(rest[1:])) {
			return redactValue(rawVal)
		}
		if redactValue(trimmed) == vaultRedactedPlaceholder ||
			redactValue(hostBracket) == vaultRedactedPlaceholder ||
			redactValue(normHost) == vaultRedactedPlaceholder {
			return redactValue(rawVal)
		}
		return rawVal
	}
	if strings.ContainsAny(trimmed, "[]") {
		return redactValue(rawVal)
	}
	rawHost, port, hasColon := strings.Cut(trimmed, ":")
	if hasColon && !isValidHostPort(port) {
		return redactValue(rawVal)
	}
	normHost, err := NormalizeSessionHost(rawHost)
	if err != nil {
		return redactValue(rawVal)
	}
	if redactValue(trimmed) == vaultRedactedPlaceholder ||
		redactValue(rawHost) == vaultRedactedPlaceholder ||
		redactValue(normHost) == vaultRedactedPlaceholder {
		return redactValue(rawVal)
	}
	if isVaultIP(normHost) {
		return rawVal
	}
	sanitizedHost, changed := sanitizeDNSHostTokens(rawHost, r)
	if !changed {
		return rawVal
	}
	if hasColon {
		return sanitizedHost + ":" + port
	}
	return sanitizedHost
}

func isAllowedEncodingHeaderValue(rawVal string) bool {
	trimmed := strings.TrimSpace(rawVal)
	if trimmed == "" {
		return false
	}
	for _, part := range strings.Split(trimmed, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "chunked", "gzip", "x-gzip", "deflate", "br", "zstd", "compress", "identity":
		default:
			return false
		}
	}
	return true
}

func isAllowedConnectionHeaderValue(rawVal string) bool {
	trimmed := strings.TrimSpace(rawVal)
	if trimmed == "" {
		return false
	}
	for _, part := range strings.Split(trimmed, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "keep-alive", "close", "upgrade", "te", "http2-settings":
		default:
			return false
		}
	}
	return true
}

func isStandardCharset(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "utf-8", "iso-8859-1", "ascii", "us-ascii":
		return true
	default:
		return false
	}
}

func isSafeMediaTypeToken(s string) bool {
	if s == "" || len(s) > 127 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '&', '^', '_', '.', '+', '-':
			continue
		default:
			return false
		}
	}
	return true
}

func redactContentTypeValue(rawVal string, redactValue func(string) string, r vaultRedactors) string {
	mediaType, params, err := mime.ParseMediaType(rawVal)
	if err != nil {
		return redactValue(rawVal)
	}
	typ, sub, ok := strings.Cut(mediaType, "/")
	if !ok || !isSafeMediaTypeToken(typ) || !isSafeMediaTypeToken(sub) {
		return redactValue(rawVal)
	}

	// Scrub case-sensitive JWTs from raw type/subtype before operating on the
	// lowercased mediaType returned by mime.ParseMediaType.
	rawMT, _, _ := strings.Cut(strings.TrimSpace(rawVal), ";")
	if rawTyp, rawSub, hasSlash := strings.Cut(strings.TrimSpace(rawMT), "/"); hasSlash {
		if redTyp, c := redactMediaTokenJWTs(strings.TrimSpace(rawTyp), vaultTokenSafePlaceholder); c {
			typ = strings.ToLower(redTyp)
		}
		if redSub, c := redactMediaTokenJWTs(strings.TrimSpace(rawSub), vaultTokenSafePlaceholder); c {
			sub = strings.ToLower(redSub)
		}
	}

	sanitizeMediaPart := func(part string) string {
		if red, c := redactTokenSafeWith(part, minTokenSafeSecretLen, vaultTokenSafePlaceholder, r.tokenSafeRepl, r.sortedSecrets); c {
			return red
		}
		if _, ok := r.shortTokenSecret[part]; ok || redactValue(part) == vaultRedactedPlaceholder {
			return vaultTokenSafePlaceholder
		}
		return part
	}
	cleanTyp := sanitizeMediaPart(typ)
	cleanSub := sanitizeMediaPart(sub)
	cleanMediaType := cleanTyp + "/" + cleanSub

	// Also catch secrets spanning the "/" between type and subtype.
	if redWhole, c := redactTokenSafeWith(cleanMediaType, minTokenSafeSecretLen, vaultTokenSafePlaceholder, r.tokenSafeRepl, r.sortedSecrets); c {
		if wt, ws, hasSlash := strings.Cut(redWhole, "/"); hasSlash && isSafeMediaTypeToken(wt) && isSafeMediaTypeToken(ws) {
			cleanMediaType = redWhole
		} else {
			cleanMediaType = vaultTokenSafePlaceholder + "/" + vaultTokenSafePlaceholder
		}
	} else if redactValue(cleanMediaType) == vaultRedactedPlaceholder {
		cleanMediaType = vaultTokenSafePlaceholder + "/" + vaultTokenSafePlaceholder
	}

	if len(params) == 0 {
		if formatted := mime.FormatMediaType(cleanMediaType, nil); formatted != "" {
			return formatted
		}
		return redactValue(rawVal)
	}

	sanitizedParams := make(map[string]string, len(params))
	for k, v := range params {
		if k == "charset" && isStandardCharset(v) {
			sanitizedParams[k] = v
			continue
		}
		rk := k
		if k != "charset" {
			if redK, c := redactTokenSafeWith(k, minTokenSafeSecretLen, vaultTokenSafePlaceholder, r.tokenSafeRepl, r.sortedSecrets); c {
				rk = redK
			} else if _, ok := r.shortTokenSecret[k]; ok {
				rk = vaultTokenSafePlaceholder
			} else if red := redactValue(k); red != k {
				rk = strings.ReplaceAll(red, vaultRedactedPlaceholder, vaultTokenSafePlaceholder)
			}
		}
		sanitizedParams[rk] = redactValue(v)
	}
	if formatted := mime.FormatMediaType(cleanMediaType, sanitizedParams); formatted != "" {
		return formatted
	}
	return redactValue(rawVal)
}

func isHTTPVersion(s string) bool {
	if len(s) < 6 || !strings.HasPrefix(s, "HTTP/") {
		return false
	}
	ver := s[5:]
	hasDigit := false
	for i := 0; i < len(ver); i++ {
		c := ver[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
			continue
		}
		if c == '.' {
			continue
		}
		return false
	}
	return hasDigit
}

func splitHTTPStatusLine(line string) (prefix, codeStr, reasonSep, reason string, ok bool) {
	sp1 := strings.IndexByte(line, ' ')
	if sp1 <= 0 || !isHTTPVersion(line[:sp1]) {
		return "", "", "", "", false
	}
	i := sp1
	for i < len(line) && line[i] == ' ' {
		i++
	}
	codeStart := i
	for i < len(line) && line[i] != ' ' {
		i++
	}
	codeStr = line[codeStart:i]
	if len(codeStr) != 3 || !isAllDecimalDigits(codeStr) {
		return "", "", "", "", false
	}
	prefix = line[:i]
	if i >= len(line) {
		return prefix, codeStr, "", "", true
	}
	sepStart := i
	for i < len(line) && line[i] == ' ' {
		i++
	}
	return prefix, codeStr, line[sepStart:i], line[i:], true
}

func splitHTTPRequestLine(line string) (method, target, version string, ok bool) {
	sp1 := strings.IndexByte(line, ' ')
	sp2 := strings.LastIndexByte(line, ' ')
	if sp1 <= 0 || sp2 <= sp1+1 || sp2 >= len(line)-1 {
		return "", "", "", false
	}
	method = line[:sp1]
	version = line[sp2+1:]
	if !vaultHeaderNameRe.MatchString(method) || !isHTTPVersion(version) {
		return "", "", "", false
	}
	return method, line[sp1+1 : sp2], version, true
}

func redactHeadStartLine(line string, redactValue, redactURL, redactHost func(string) string) string {
	if line == "" {
		return ""
	}
	if prefix, codeStr, reasonSep, reason, ok := splitHTTPStatusLine(line); ok {
		if reason == "" {
			return line
		}
		if code, err := strconv.Atoi(codeStr); err == nil {
			if std := http.StatusText(code); std != "" && strings.EqualFold(strings.TrimSpace(reason), std) {
				return line
			}
		}
		return prefix + reasonSep + redactValue(reason)
	}
	if method, target, version, ok := splitHTTPRequestLine(line); ok {
		if target == "*" {
			return line
		}
		if strings.EqualFold(method, "CONNECT") {
			redTarget := redactHost(target)
			if redTarget == target {
				return line
			}
			return method + " " + redTarget + " " + version
		}
		return method + " " + redactURL(target) + " " + version
	}
	return redactValue(line)
}

func isRedactedHeadHeader(name string, knownTokens map[string]struct{}) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "cookie", "set-cookie", "authorization", "proxy-authorization":
		return true
	}
	if _, ok := knownTokens[lower]; ok {
		return true
	}
	return lower != "user-agent" && !strings.HasPrefix(lower, "sec-") && accessCredentialHeaderRe.MatchString(lower)
}

func redactHeadNonCredentialLine(line string) string {
	jwts := accessJWTs(line)
	if len(jwts) == 0 {
		return line
	}
	for _, tok := range jwts {
		line = strings.ReplaceAll(line, tok, vaultRedactedPlaceholder)
	}
	return line
}

// ResolveSessionCredentials resolves live browser session credentials for label
// across rawURLs from a single consistent snapshot while pinning its secret
// variants in activeSecrets until the returned release function is called.
func (t *Traffic) ResolveSessionCredentials(label string, rawURLs []string) (map[string][]HARHeader, func(), error) {
	if t == nil {
		return nil, func() {}, ErrSessionNotFound
	}
	return t.Sessions().ResolveSessionCredentials(label, rawURLs)
}

// PinSessionSecrets keeps every secret variant of the live sessions matching
// labels pinned in activeSecrets until the returned release function is called.
func (t *Traffic) PinSessionSecrets(labels ...string) func() {
	if t == nil {
		return func() {}
	}
	return t.Sessions().PinSessionSecrets(labels...)
}

// PinSessionCredentials keeps every secret variant derived from creds pinned in
// activeSecrets until the returned release function is called.
func (t *Traffic) PinSessionCredentials(creds []HARHeader) func() {
	if t == nil {
		return func() {}
	}
	return t.Sessions().PinCredentials(creds)
}

// RedactSessionURL scrubs remembered session secrets and JWTs from URL
// userinfo, path, query, and fragment while preserving Scheme, Host, and valid
// URL syntax.
func (t *Traffic) RedactSessionURL(rawURL string) string {
	if t == nil {
		return (*SessionVault)(nil).RedactURL(rawURL)
	}
	return t.Sessions().RedactURL(rawURL)
}
