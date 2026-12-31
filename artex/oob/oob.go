// Package oob provides a lightweight, opt-in, task-scoped out-of-band callback
// allocator and self-hosted HTTP and DNS listeners. It is disabled unless
// explicit HTTP (ARTEX_OOB_HTTP_ADDR + ARTEX_OOB_PUBLIC_BASE_URL) and/or DNS
// (ARTEX_OOB_DNS_ADDR + ARTEX_OOB_DNS_DOMAIN) endpoints are configured, and
// every token is bound to one task so callback events cannot be read across
// task boundaries.
package oob

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	EnvMode          = "ARTEX_OOB_MODE"
	EnvHTTPAddr      = "ARTEX_OOB_HTTP_ADDR"
	EnvPublicBaseURL = "ARTEX_OOB_PUBLIC_BASE_URL"
	EnvDNSAddr       = "ARTEX_OOB_DNS_ADDR"
	EnvDNSDomain     = "ARTEX_OOB_DNS_DOMAIN"
	EnvDNSAnswerIP   = "ARTEX_OOB_DNS_ANSWER_IP"

	tokenPrefix    = "oob_"
	dnsTokenPrefix = "oob-"
	tokenHexLength = 32

	maxProbes       = 1024
	maxTaskProbes   = 128
	maxInteractions = 256

	maxCallbackPathInput   = 2048
	maxCallbackPathBytes   = 256
	maxCallbackMethodBytes = 16
	maxDNSFQDNLength       = 253
	// Leave room for "<dns_token>." (37 chars) so CallbackDomain stays <= 253 chars (255 wire bytes).
	maxDNSDomainLength   = maxDNSFQDNLength - (len(dnsTokenPrefix) + tokenHexLength) - 1
	maxDNSDomainLabelLen = 63
)

var (
	defaultDNSAnswerIPv4 = netip.MustParseAddr("127.0.0.1")
	defaultDNSAnswerIPv6 = netip.MustParseAddr("::1")
)

func limitUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	s = s[:maxBytes]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// Config is the explicit opt-in configuration for the OOB HTTP and/or DNS
// listeners.
type Config struct {
	Addr          string
	PublicBaseURL string
	DNSAddr       string
	DNSDomain     string
	DNSAnswerIPv4 netip.Addr
	DNSAnswerIPv6 netip.Addr
}

// HTTPEnabled reports whether the HTTP callback listener is configured.
func (c Config) HTTPEnabled() bool {
	return strings.TrimSpace(c.Addr) != "" && strings.TrimSpace(c.PublicBaseURL) != ""
}

// DNSEnabled reports whether the DNS callback listener is configured.
func (c Config) DNSEnabled() bool {
	return strings.TrimSpace(c.DNSAddr) != "" && strings.TrimSpace(c.DNSDomain) != ""
}

// ConfigFromEnv reads ARTEX_OOB_MODE, ARTEX_OOB_HTTP_ADDR,
// ARTEX_OOB_PUBLIC_BASE_URL, ARTEX_OOB_DNS_ADDR, ARTEX_OOB_DNS_DOMAIN, and
// ARTEX_OOB_DNS_ANSWER_IP. With no complete listener configuration (or
// ARTEX_OOB_MODE=off) it returns enabled=false and opens nothing.
func ConfigFromEnv() (Config, bool, error) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv(EnvMode)))
	switch mode {
	case "off", "disabled", "false", "0":
		return Config{}, false, nil
	case "", "on", "enabled", "true", "1":
	default:
		return Config{}, false, fmt.Errorf("unsupported %s value %q", EnvMode, mode)
	}

	var cfg Config

	addr := strings.TrimSpace(os.Getenv(EnvHTTPAddr))
	base := strings.TrimSpace(os.Getenv(EnvPublicBaseURL))
	if addr != "" && base != "" {
		u, err := normalizePublicBaseURL(base)
		if err != nil {
			return Config{}, false, err
		}
		cfg.Addr = addr
		cfg.PublicBaseURL = u
	}

	dnsAddr := strings.TrimSpace(os.Getenv(EnvDNSAddr))
	dnsDomainRaw := strings.TrimSpace(os.Getenv(EnvDNSDomain))
	if (dnsAddr == "") != (dnsDomainRaw == "") {
		return Config{}, false, fmt.Errorf("%s and %s must both be set to enable the OOB DNS listener", EnvDNSAddr, EnvDNSDomain)
	}
	if dnsAddr != "" && dnsDomainRaw != "" {
		domain, err := normalizeDNSDomain(dnsDomainRaw)
		if err != nil {
			return Config{}, false, err
		}
		v4, v6, err := parseDNSAnswerIPs(os.Getenv(EnvDNSAnswerIP))
		if err != nil {
			return Config{}, false, err
		}
		cfg.DNSAddr = dnsAddr
		cfg.DNSDomain = domain
		cfg.DNSAnswerIPv4 = v4
		cfg.DNSAnswerIPv6 = v6
	}

	if !cfg.HTTPEnabled() && !cfg.DNSEnabled() {
		return Config{}, false, nil
	}
	return cfg, true, nil
}

func normalizePublicBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return "", errors.New("ARTEX_OOB_PUBLIC_BASE_URL must be an http(s) URL without userinfo")
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", errors.New("ARTEX_OOB_PUBLIC_BASE_URL port must be between 1 and 65535")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", errors.New("ARTEX_OOB_PUBLIC_BASE_URL port must be between 1 and 65535")
		}
	}
	// strings.Contains catches a bare trailing "#" too: url.Parse reports an
	// empty Fragment for "https://oob.example.com/#", which would turn the
	// appended "/oob/<token>" callback path into a client-side fragment.
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", errors.New("ARTEX_OOB_PUBLIC_BASE_URL must not contain a query or fragment")
	}
	return strings.TrimRight(raw, "/"), nil
}

func normalizeDNSDomain(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("ARTEX_OOB_DNS_DOMAIN must not be empty")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return "", errors.New("ARTEX_OOB_DNS_DOMAIN must not contain whitespace")
	}
	if strings.Contains(raw, "://") {
		return "", errors.New("ARTEX_OOB_DNS_DOMAIN must be a domain name without a scheme")
	}
	if strings.ContainsAny(raw, ":/*_?#@") {
		return "", errors.New("ARTEX_OOB_DNS_DOMAIN must be a valid RFC 1123 domain name without ports, wildcards, or underscores")
	}
	if strings.Contains(raw, "..") {
		return "", errors.New("ARTEX_OOB_DNS_DOMAIN must not contain empty labels")
	}
	s := strings.ToLower(raw)
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", errors.New("ARTEX_OOB_DNS_DOMAIN must not be empty")
	}
	if len(s) > maxDNSDomainLength {
		return "", fmt.Errorf("ARTEX_OOB_DNS_DOMAIN exceeds %d characters", maxDNSDomainLength)
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > maxDNSDomainLabelLen {
			return "", errors.New("ARTEX_OOB_DNS_DOMAIN contains an invalid label length")
		}
		if !isASCIIAlphaNum(label[0]) || !isASCIIAlphaNum(label[len(label)-1]) {
			return "", errors.New("ARTEX_OOB_DNS_DOMAIN labels must start and end with an ASCII letter or digit")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !isASCIIAlphaNum(c) && c != '-' {
				return "", errors.New("ARTEX_OOB_DNS_DOMAIN must contain only ASCII letters, digits, hyphens, and dots")
			}
		}
	}
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", errors.New("ARTEX_OOB_DNS_DOMAIN top-level label must not be all numeric")
	}
	return s, nil
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func parseDNSAnswerIPs(raw string) (v4, v6 netip.Addr, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultDNSAnswerIPv4, defaultDNSAnswerIPv6, nil
	}
	parts := strings.Split(raw, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return netip.Addr{}, netip.Addr{}, errors.New("ARTEX_OOB_DNS_ANSWER_IP contains an empty entry")
		}
		addr, parseErr := netip.ParseAddr(part)
		if parseErr != nil || addr.Zone() != "" || addr.Is4In6() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("ARTEX_OOB_DNS_ANSWER_IP invalid IP address %q", part)
		}
		if addr.Is4() {
			if v4.IsValid() {
				return netip.Addr{}, netip.Addr{}, errors.New("ARTEX_OOB_DNS_ANSWER_IP must specify at most one IPv4 address")
			}
			v4 = addr
		} else {
			if v6.IsValid() {
				return netip.Addr{}, netip.Addr{}, errors.New("ARTEX_OOB_DNS_ANSWER_IP must specify at most one IPv6 address")
			}
			v6 = addr
		}
	}
	return v4, v6, nil
}

// CanonicalToken normalizes either an HTTP token (oob_<32hex>) or a DNS-safe
// token (oob-<32hex>, case-insensitive) into the canonical lowercase
// oob_<32hex> representation.
func CanonicalToken(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != len(tokenPrefix)+tokenHexLength {
		return "", false
	}
	if !strings.HasPrefix(s, tokenPrefix) && !strings.HasPrefix(s, dnsTokenPrefix) {
		return "", false
	}
	hexPart := s[len(tokenPrefix):]
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", false
		}
	}
	return tokenPrefix + hexPart, true
}

// DNSToken returns the RFC 1123 hostname-safe form (oob-<32hex>) of a valid
// OOB token, or the empty string when token is invalid.
func DNSToken(token string) string {
	canon, ok := CanonicalToken(token)
	if !ok {
		return ""
	}
	return dnsTokenPrefix + canon[len(tokenPrefix):]
}

// StoreOptions configures an OOB Store with HTTP and/or DNS callback endpoints.
type StoreOptions struct {
	PublicBaseURL string
	DNSDomain     string
	Secret        []byte
}

// Probe is one allocated callback token bound to (task_id, intent_id, label).
type Probe struct {
	Token            string    `json:"token"`
	TaskID           string    `json:"-"`
	IntentID         int64     `json:"intent_id,omitempty"`
	Label            string    `json:"label"`
	CallbackURL      string    `json:"callback_url,omitempty"`
	CallbackDomain   string    `json:"callback_domain,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	OriginExchangeID string    `json:"origin_exchange_id,omitempty"`
	OriginHost       string    `json:"origin_host,omitempty"`
	OriginMethod     string    `json:"origin_method,omitempty"`
	OriginTemplate   string    `json:"origin_template,omitempty"`
	OriginAmbiguous  bool      `json:"origin_ambiguous,omitempty"`
	InteractionCount int       `json:"interaction_count,omitempty"`
}

// Interaction is one received callback, redacted and scoped to its task.
type Interaction struct {
	ID               string    `json:"id"`
	TaskID           string    `json:"-"`
	Token            string    `json:"-"`
	ProbeLabel       string    `json:"label"`
	IntentID         int64     `json:"intent_id,omitempty"`
	Protocol         string    `json:"protocol,omitempty"`
	QueryType        string    `json:"query_type,omitempty"`
	OriginExchangeID string    `json:"origin_exchange_id,omitempty"`
	OriginHost       string    `json:"origin_host,omitempty"`
	OriginMethod     string    `json:"origin_method,omitempty"`
	OriginTemplate   string    `json:"origin_template,omitempty"`
	OriginAmbiguous  bool      `json:"origin_ambiguous,omitempty"`
	CallbackMethod   string    `json:"callback_method"`
	CallbackPath     string    `json:"callback_path"`
	RemoteIP         string    `json:"remote_ip"`
	At               time.Time `json:"at"`
}

// OriginSignal aggregates callbacks for one emitting exchange.
type OriginSignal struct {
	TaskID           string      `json:"-"`
	OriginExchangeID string      `json:"origin_exchange_id"`
	OriginHost       string      `json:"origin_host,omitempty"`
	OriginMethod     string      `json:"origin_method,omitempty"`
	OriginTemplate   string      `json:"origin_template,omitempty"`
	OriginAmbiguous  bool        `json:"origin_ambiguous,omitempty"`
	Count            int         `json:"count"`
	Protocols        []string    `json:"protocols,omitempty"`
	Labels           []string    `json:"labels,omitempty"`
	Latest           Interaction `json:"latest"`
	FirstAt          time.Time   `json:"first_at"`
	LastAt           time.Time   `json:"last_at"`
}

type probeState struct {
	probe        Probe
	interactions []Interaction
}

// Store is the task-scoped in-memory OOB probe and callback store.
type Store struct {
	publicBaseURL string
	dnsDomain     string
	secret        []byte

	mu     sync.Mutex
	probes map[string]*probeState // canonical token -> state
	byTask map[string]map[string]*probeState
	gen    atomic.Uint64
	seq    atomic.Uint64
}

// NewStore creates a store whose callback URLs use publicBaseURL. A random
// HMAC key is generated unless one is supplied via NewStoreWithSecret.
func NewStore(publicBaseURL string) (*Store, error) {
	return NewStoreWithSecret(publicBaseURL, nil)
}

// NewStoreWithSecret creates a store with an explicit HMAC secret (tests or an
// operator-provided secret); empty secret falls back to a random one.
func NewStoreWithSecret(publicBaseURL string, secret []byte) (*Store, error) {
	base, err := normalizePublicBaseURL(publicBaseURL)
	if err != nil {
		return nil, err
	}
	return NewStoreWithOptions(StoreOptions{
		PublicBaseURL: base,
		Secret:        secret,
	})
}

// NewStoreWithOptions creates a store configured for HTTP, DNS, or both
// callback protocols sharing a single task-scoped token namespace.
func NewStoreWithOptions(opts StoreOptions) (*Store, error) {
	var base string
	if opts.PublicBaseURL != "" {
		var err error
		base, err = normalizePublicBaseURL(opts.PublicBaseURL)
		if err != nil {
			return nil, err
		}
	}
	var domain string
	if opts.DNSDomain != "" {
		var err error
		domain, err = normalizeDNSDomain(opts.DNSDomain)
		if err != nil {
			return nil, err
		}
	}
	if base == "" && domain == "" {
		return nil, errors.New("oob store requires a public base URL or DNS domain")
	}
	secret := append([]byte(nil), opts.Secret...)
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("oob secret: %w", err)
		}
	}
	return &Store{
		publicBaseURL: base,
		dnsDomain:     domain,
		secret:        secret,
		probes:        map[string]*probeState{},
		byTask:        map[string]map[string]*probeState{},
	}, nil
}

// PublicBaseURL returns the HTTP address under which targets reach the listener.
func (s *Store) PublicBaseURL() string {
	if s == nil {
		return ""
	}
	return s.publicBaseURL
}

// DNSDomain returns the normalized authoritative DNS zone for callbacks.
func (s *Store) DNSDomain() string {
	if s == nil {
		return ""
	}
	return s.dnsDomain
}

// ProtocolsEnabled returns the sorted list of callback protocols configured on
// this store ("dns", "http", or both).
func (s *Store) ProtocolsEnabled() []string {
	if s == nil {
		return nil
	}
	var out []string
	if s.dnsDomain != "" {
		out = append(out, "dns")
	}
	if s.publicBaseURL != "" {
		out = append(out, "http")
	}
	return out
}

// Generation increments whenever a callback arrives or an emitting exchange is
// correlated; traffic signal caches include it in their cache key.
func (s *Store) Generation() uint64 {
	if s == nil {
		return 0
	}
	return s.gen.Load()
}

func cleanLabel(label string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(label) {
		if r >= 0x20 && r != 0x7f && b.Len() < 64 {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "probe"
	}
	return out
}

func validTaskID(taskID string) bool {
	taskID = strings.TrimSpace(taskID)
	if len(taskID) == 0 || len(taskID) > 64 || taskID == "0" {
		return false
	}
	c0 := taskID[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	for i := 1; i < len(taskID); i++ {
		c := taskID[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return false
		}
		if c == '.' && taskID[i-1] == '.' {
			return false
		}
	}
	return true
}

// Allocate creates a bounded opaque callback token bound to (task_id,
// intent_id, label) and returns its configured HTTP URL and/or DNS domain.
func (s *Store) Allocate(taskID string, intentID int64, label string) (Probe, error) {
	if s == nil {
		return Probe{}, errors.New("oob store is not configured")
	}
	taskID = strings.TrimSpace(taskID)
	if !validTaskID(taskID) {
		return Probe{}, errors.New("oob probe requires a valid task id")
	}
	if s.publicBaseURL == "" && s.dnsDomain == "" {
		return Probe{}, errors.New("oob callback endpoint is not configured")
	}
	label = cleanLabel(label)
	s.mu.Lock()
	defer s.mu.Unlock()
	total := len(s.probes)
	taskCount := len(s.byTask[taskID])
	if total >= maxProbes || taskCount >= maxTaskProbes {
		return Probe{}, errors.New("oob probe allocation limit reached")
	}
	var token string
	for attempt := 0; attempt < 8; attempt++ {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return Probe{}, fmt.Errorf("oob token: %w", err)
		}
		mac := hmac.New(sha256.New, s.secret)
		fmt.Fprintf(mac, "%s|%d|%s|%d|%x", taskID, intentID, label, s.seq.Add(1), nonce)
		token = tokenPrefix + hex.EncodeToString(mac.Sum(nil))[:tokenHexLength]
		if _, exists := s.probes[token]; !exists {
			break
		}
		token = ""
	}
	if token == "" {
		return Probe{}, errors.New("oob token generation failed")
	}
	p := Probe{
		Token:     token,
		TaskID:    taskID,
		IntentID:  intentID,
		Label:     label,
		CreatedAt: time.Now().UTC(),
	}
	if s.publicBaseURL != "" {
		p.CallbackURL = s.publicBaseURL + "/oob/" + token
	}
	if s.dnsDomain != "" {
		p.CallbackDomain = DNSToken(token) + "." + s.dnsDomain
	}
	st := &probeState{probe: p}
	s.probes[token] = st
	if s.byTask[taskID] == nil {
		s.byTask[taskID] = map[string]*probeState{}
	}
	s.byTask[taskID][token] = st
	return p, nil
}

// ReleaseTask forgets the probes and callbacks of a task that is deleted or
// archived, so they no longer count against the store limit. A later request to
// one of its callback URLs or domains is an unknown token.
func (s *Store) ReleaseTask(taskID string) {
	if s == nil {
		return
	}
	taskID = strings.TrimSpace(taskID)
	s.mu.Lock()
	defer s.mu.Unlock()
	probes := s.byTask[taskID]
	if len(probes) == 0 {
		return
	}
	for token := range probes {
		delete(s.probes, token)
	}
	delete(s.byTask, taskID)
	s.gen.Add(1)
}

// ValidToken reports whether token (in either oob_<hex> or case-insensitive
// oob-<hex> form) is an allocated OOB token.
func (s *Store) ValidToken(token string) bool {
	if s == nil {
		return false
	}
	canon, ok := CanonicalToken(token)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, exists := s.probes[canon]
	return exists
}

// IndexOutgoing scans one recorded outgoing request of taskID for active
// tokens (both oob_<32hex> and case-insensitive oob-<32hex>) and binds the
// first matching emitter exchange to each probe.
func (s *Store) IndexOutgoing(taskID, exchangeID, method, rawURL, host, template string, headers http.Header, body []byte) bool {
	if s == nil {
		return false
	}
	taskID = strings.TrimSpace(taskID)
	exchangeID = strings.TrimSpace(exchangeID)
	if taskID == "" || exchangeID == "" {
		return false
	}
	s.mu.Lock()
	taskProbes := s.byTask[taskID]
	if len(taskProbes) == 0 {
		s.mu.Unlock()
		return false
	}
	var hay []byte
	hay = append(hay, rawURL...)
	hay = append(hay, '\n')
	for name, values := range headers {
		hay = append(hay, name...)
		hay = append(hay, ':')
		for _, v := range values {
			hay = append(hay, v...)
		}
		hay = append(hay, '\n')
	}
	hay = append(hay, body...)
	changed := false
	tokenLen := len(tokenPrefix) + tokenHexLength
	for i := 0; i+tokenLen <= len(hay); i++ {
		c0 := hay[i]
		if c0 != 'o' && c0 != 'O' {
			continue
		}
		c1 := hay[i+1]
		if c1 != 'o' && c1 != 'O' {
			continue
		}
		c2 := hay[i+2]
		if c2 != 'b' && c2 != 'B' {
			continue
		}
		c3 := hay[i+3]
		if c3 != '_' && c3 != '-' {
			continue
		}
		token, ok := CanonicalToken(string(hay[i : i+tokenLen]))
		if !ok {
			continue
		}
		st := taskProbes[token]
		if st == nil {
			continue
		}
		i += tokenLen - 1
		if st.probe.OriginExchangeID != "" {
			if st.probe.OriginExchangeID != exchangeID && !st.probe.OriginAmbiguous {
				st.probe.OriginAmbiguous = true
				for j := range st.interactions {
					st.interactions[j].OriginAmbiguous = true
				}
				changed = true
			}
			continue
		}
		st.probe.OriginExchangeID = exchangeID
		st.probe.OriginHost = host
		st.probe.OriginMethod = strings.ToUpper(strings.TrimSpace(method))
		st.probe.OriginTemplate = template
		for j := range st.interactions {
			if st.interactions[j].OriginExchangeID == "" {
				st.interactions[j].OriginExchangeID = st.probe.OriginExchangeID
				st.interactions[j].OriginHost = st.probe.OriginHost
				st.interactions[j].OriginMethod = st.probe.OriginMethod
				st.interactions[j].OriginTemplate = st.probe.OriginTemplate
			}
		}
		changed = true
	}
	s.mu.Unlock()
	if changed {
		s.gen.Add(1)
	}
	return changed
}

// RecordCallback validates token, records a redacted HTTP callback event in
// the probe's task scope, and returns it. Unknown tokens are ignored.
func (s *Store) RecordCallback(token, method, rawPath, remoteAddr string) (Interaction, bool) {
	if s == nil {
		return Interaction{}, false
	}
	canon, ok := CanonicalToken(token)
	if !ok {
		return Interaction{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.probes[canon]
	if st == nil {
		return Interaction{}, false
	}
	now := time.Now().UTC()
	callbackMethod := strings.ToUpper(strings.TrimSpace(method))
	if callbackMethod == "" {
		callbackMethod = "GET"
	}
	ev := Interaction{
		ID:               fmt.Sprintf("oob-%d", s.seq.Add(1)),
		TaskID:           st.probe.TaskID,
		Token:            canon,
		ProbeLabel:       st.probe.Label,
		IntentID:         st.probe.IntentID,
		Protocol:         "http",
		OriginExchangeID: st.probe.OriginExchangeID,
		OriginHost:       st.probe.OriginHost,
		OriginMethod:     st.probe.OriginMethod,
		OriginTemplate:   st.probe.OriginTemplate,
		OriginAmbiguous:  st.probe.OriginAmbiguous,
		CallbackMethod:   limitUTF8Bytes(callbackMethod, maxCallbackMethodBytes),
		CallbackPath:     RedactCallbackPath(rawPath, canon),
		RemoteIP:         AnonymizeRemoteIP(st.probe.TaskID, remoteAddr),
		At:               now,
	}
	appendInteraction(st, ev)
	s.gen.Add(1)
	return ev, true
}

// RecordDNSCallback validates token, records a redacted DNS callback event in
// the probe's task scope, and returns it. Unknown tokens are ignored.
func (s *Store) RecordDNSCallback(token, qtype, qname, remoteAddr string) (Interaction, bool) {
	if s == nil {
		return Interaction{}, false
	}
	canon, ok := CanonicalToken(token)
	if !ok {
		return Interaction{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.probes[canon]
	if st == nil {
		return Interaction{}, false
	}
	now := time.Now().UTC()
	qt := cleanDNSQueryType(qtype)
	ev := Interaction{
		ID:               fmt.Sprintf("oob-%d", s.seq.Add(1)),
		TaskID:           st.probe.TaskID,
		Token:            canon,
		ProbeLabel:       st.probe.Label,
		IntentID:         st.probe.IntentID,
		Protocol:         "dns",
		QueryType:        qt,
		OriginExchangeID: st.probe.OriginExchangeID,
		OriginHost:       st.probe.OriginHost,
		OriginMethod:     st.probe.OriginMethod,
		OriginTemplate:   st.probe.OriginTemplate,
		OriginAmbiguous:  st.probe.OriginAmbiguous,
		CallbackMethod:   limitUTF8Bytes("DNS:"+qt, maxCallbackMethodBytes),
		CallbackPath:     RedactDNSQueryName(qname, canon, s.dnsDomain),
		RemoteIP:         AnonymizeRemoteIP(st.probe.TaskID, remoteAddr),
		At:               now,
	}
	appendInteraction(st, ev)
	s.gen.Add(1)
	return ev, true
}

func appendInteraction(st *probeState, ev Interaction) {
	if len(st.interactions) >= maxInteractions {
		copy(st.interactions, st.interactions[1:])
		st.interactions = st.interactions[:len(st.interactions)-1]
	}
	st.interactions = append(st.interactions, ev)
}

func cleanDNSQueryType(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if ((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) && b.Len() < 12 {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "UNKNOWN"
	}
	return b.String()
}

// Probes returns a deterministic copy of all probes allocated by taskID,
// annotated with each probe's current InteractionCount.
func (s *Store) Probes(taskID string) []Probe {
	if s == nil {
		return nil
	}
	tid := strings.TrimSpace(taskID)
	if tid == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	taskProbes := s.byTask[tid]
	if len(taskProbes) == 0 {
		return nil
	}
	out := make([]Probe, 0, len(taskProbes))
	for _, st := range taskProbes {
		p := st.probe
		p.InteractionCount = len(st.interactions)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].Token < out[j].Token
	})
	return out
}

// ProbeForToken returns a copy of the probe matching token only when it
// belongs to taskID. Foreign or unknown tokens both return (Probe{}, false).
func (s *Store) ProbeForToken(taskID, token string) (Probe, bool) {
	if s == nil {
		return Probe{}, false
	}
	tid := strings.TrimSpace(taskID)
	canon, ok := CanonicalToken(token)
	if tid == "" || !ok {
		return Probe{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.byTask[tid][canon]
	if st == nil {
		return Probe{}, false
	}
	p := st.probe
	p.InteractionCount = len(st.interactions)
	return p, true
}

// Interactions returns a copy of the callbacks recorded for taskID.
func (s *Store) Interactions(taskID string) []Interaction {
	if s == nil {
		return nil
	}
	tid := strings.TrimSpace(taskID)
	if tid == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Interaction
	for _, st := range s.byTask[tid] {
		out = append(out, st.interactions...)
	}
	sortInteractions(out)
	return out
}

// InteractionsForToken returns a copy of the callbacks recorded for token
// strictly within taskID's scope. Passing a token belonging to another task
// returns nil without revealing whether it exists.
func (s *Store) InteractionsForToken(taskID, token string) []Interaction {
	if s == nil {
		return nil
	}
	tid := strings.TrimSpace(taskID)
	canon, ok := CanonicalToken(token)
	if tid == "" || !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.byTask[tid][canon]
	if st == nil || len(st.interactions) == 0 {
		return nil
	}
	out := make([]Interaction, len(st.interactions))
	copy(out, st.interactions)
	sortInteractions(out)
	return out
}

func sortInteractions(out []Interaction) {
	sort.Slice(out, func(i, j int) bool {
		if !out[i].At.Equal(out[j].At) {
			return out[i].At.Before(out[j].At)
		}
		return out[i].ID < out[j].ID
	})
}

// ConfirmedOrigins returns deterministic, strictly task-scoped OriginSignal
// proof-binding records for taskID only.
func (s *Store) ConfirmedOrigins(taskID string) []OriginSignal {
	if s == nil {
		return nil
	}
	tid := strings.TrimSpace(taskID)
	if tid == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.aggregateOriginSignalsLocked(s.byTask[tid], nil)
}

// OriginSignals aggregates callbacks by emitting exchange for the given task
// ids. With no taskIDs it returns signals for every task (operator view).
func (s *Store) OriginSignals(taskIDs []int64) []OriginSignal {
	if s == nil {
		return nil
	}
	var want map[string]bool
	if len(taskIDs) > 0 {
		want = map[string]bool{}
		for _, id := range taskIDs {
			if id > 0 {
				want[strconv.FormatInt(id, 10)] = true
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.aggregateOriginSignalsLocked(s.probes, want)
}

func (s *Store) aggregateOriginSignalsLocked(source map[string]*probeState, want map[string]bool) []OriginSignal {
	if len(source) == 0 {
		return nil
	}
	type group struct {
		sig   OriginSignal
		label map[string]bool
		proto map[string]bool
	}
	groups := map[string]*group{}
	for _, st := range source {
		tid := st.probe.TaskID
		if want != nil && !want[tid] {
			continue
		}
		for _, ev := range st.interactions {
			originID := ev.OriginExchangeID
			if originID == "" {
				originID = st.probe.OriginExchangeID
			}
			if originID == "" {
				continue
			}
			key := tid + "|" + originID
			g := groups[key]
			if g == nil {
				g = &group{
					sig: OriginSignal{
						TaskID:           tid,
						OriginExchangeID: originID,
						OriginHost:       ev.OriginHost,
						OriginMethod:     ev.OriginMethod,
						OriginTemplate:   ev.OriginTemplate,
						FirstAt:          ev.At,
						LastAt:           ev.At,
					},
					label: map[string]bool{},
					proto: map[string]bool{},
				}
				if g.sig.OriginHost == "" {
					g.sig.OriginHost = st.probe.OriginHost
					g.sig.OriginMethod = st.probe.OriginMethod
					g.sig.OriginTemplate = st.probe.OriginTemplate
				}
				groups[key] = g
			}
			if ev.OriginAmbiguous || st.probe.OriginAmbiguous {
				g.sig.OriginAmbiguous = true
			}
			g.sig.Count++
			if ev.At.Before(g.sig.FirstAt) {
				g.sig.FirstAt = ev.At
			}
			if !ev.At.Before(g.sig.LastAt) {
				g.sig.LastAt = ev.At
				g.sig.Latest = ev
			}
			if !g.label[st.probe.Label] {
				g.label[st.probe.Label] = true
				g.sig.Labels = append(g.sig.Labels, st.probe.Label)
			}
			proto := strings.ToLower(strings.TrimSpace(ev.Protocol))
			if proto == "" {
				proto = "http"
			}
			if !g.proto[proto] {
				g.proto[proto] = true
				g.sig.Protocols = append(g.sig.Protocols, proto)
			}
		}
	}
	out := make([]OriginSignal, 0, len(groups))
	for _, g := range groups {
		sort.Strings(g.sig.Labels)
		sort.Strings(g.sig.Protocols)
		out = append(out, g.sig)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TaskID != out[j].TaskID {
			return out[i].TaskID < out[j].TaskID
		}
		return out[i].OriginExchangeID < out[j].OriginExchangeID
	})
	return out
}

// RedactCallbackPath removes the token (both HTTP and DNS-safe forms), query,
// fragment and unsafe path segments so callback content can never smuggle
// secrets or instructions into signals.
func RedactCallbackPath(rawPath, token string) string {
	p := strings.TrimSpace(rawPath)
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = limitUTF8Bytes(strings.ToValidUTF8(p, "?"), maxCallbackPathInput)
	if token != "" {
		p = replaceCaseInsensitive(p, token, "[token]")
		if dnsTok := DNSToken(token); dnsTok != "" {
			p = replaceCaseInsensitive(p, dnsTok, "[token]")
		}
	}
	parts := strings.Split(p, "/")
	kept := make([]string, 0, len(parts))
	for _, seg := range parts {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "[token]" {
			if seg == "[token]" {
				kept = append(kept, seg)
			}
			continue
		}
		lower := strings.ToLower(seg)
		sensitive := false
		for _, marker := range []string{"secret", "token", "key", "pass", "auth", "session", "bearer", "jwt"} {
			if strings.Contains(lower, marker) {
				sensitive = true
				break
			}
		}
		if len(seg) > 40 || !safeCallbackSegment(seg) || sensitive {
			seg = "[redacted]"
		}
		kept = append(kept, seg)
	}
	if len(kept) == 0 {
		return "/[redacted]"
	}
	return limitUTF8Bytes("/"+strings.Join(kept, "/"), maxCallbackPathBytes)
}

func asciiLowerString(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b == nil {
				b = []byte(s)
			}
			b[i] = c + ('a' - 'A')
		}
	}
	if b == nil {
		return s
	}
	return string(b)
}

func replaceCaseInsensitive(s, needle, replacement string) string {
	if needle == "" || len(s) < len(needle) {
		return s
	}
	// ASCII-only lowercasing preserves 1:1 byte offsets even when s contains
	// multibyte Unicode characters whose strings.ToLower expansion changes byte length.
	lowerS := asciiLowerString(s)
	lowerN := asciiLowerString(needle)
	var b strings.Builder
	for pos := 0; pos < len(s); {
		idx := strings.Index(lowerS[pos:], lowerN)
		if idx < 0 {
			b.WriteString(s[pos:])
			break
		}
		b.WriteString(s[pos : pos+idx])
		b.WriteString(replacement)
		pos += idx + len(needle)
	}
	return b.String()
}

// RedactDNSQueryName replaces the token label with [token], preserves only the
// configured base dnsDomain, and replaces every sublabel outside dnsDomain
// with bounded [sub] placeholders so exfiltrated data or prompt-injection text
// in DNS subdomains is never stored or surfaced.
func RedactDNSQueryName(qname, token, dnsDomain string) string {
	domain := strings.ToLower(strings.Trim(strings.TrimSpace(dnsDomain), "."))
	q := strings.ToLower(strings.Trim(strings.TrimSpace(qname), "."))
	if q == "" {
		if domain != "" {
			return limitUTF8Bytes("[token]."+domain, maxCallbackPathBytes)
		}
		return "[redacted]"
	}
	labels := strings.Split(q, ".")
	var domainLabels []string
	if domain != "" {
		domainLabels = strings.Split(domain, ".")
	}
	zoneStart := len(labels)
	if len(domainLabels) > 0 && len(labels) >= len(domainLabels) {
		cand := len(labels) - len(domainLabels)
		match := true
		for i := range domainLabels {
			if labels[cand+i] != domainLabels[i] {
				match = false
				break
			}
		}
		if match {
			zoneStart = cand
		}
	}
	wantCanon, hasWant := CanonicalToken(token)
	tokIdx := -1
	for i := zoneStart - 1; i >= 0; i-- {
		if c, ok := CanonicalToken(labels[i]); ok {
			if !hasWant || c == wantCanon {
				tokIdx = i
				break
			}
		}
	}
	if tokIdx < 0 {
		if domain != "" {
			return limitUTF8Bytes("[token]."+domain, maxCallbackPathBytes)
		}
		return "[redacted]"
	}
	var parts []string
	if tokIdx == 1 {
		parts = append(parts, "[sub]")
	} else if tokIdx > 1 {
		parts = append(parts, fmt.Sprintf("[sub:%d]", tokIdx))
	}
	parts = append(parts, "[token]")
	midCount := zoneStart - tokIdx - 1
	if midCount == 1 {
		parts = append(parts, "[sub]")
	} else if midCount > 1 {
		parts = append(parts, fmt.Sprintf("[sub:%d]", midCount))
	}
	if domain != "" {
		parts = append(parts, domain)
	}
	return limitUTF8Bytes(strings.Join(parts, "."), maxCallbackPathBytes)
}

func safeCallbackSegment(seg string) bool {
	for _, r := range seg {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '[' || r == ']' {
			continue
		}
		return false
	}
	return true
}

// AnonymizeRemoteIP returns a stable task-scoped pseudonym, never the raw IP.
func AnonymizeRemoteIP(taskID, remoteAddr string) string {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return "unknown"
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(taskID) + "|" + ip.String()))
	family := "ip4:"
	if ip.To4() == nil {
		family = "ip6:"
	}
	return family + hex.EncodeToString(sum[:6])
}
