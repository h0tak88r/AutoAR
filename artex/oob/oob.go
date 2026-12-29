// Package oob provides a lightweight, opt-in, task-scoped out-of-band callback
// allocator and HTTP listener. It is disabled unless ARTEX_OOB_HTTP_ADDR and
// ARTEX_OOB_PUBLIC_BASE_URL are configured, and every token is bound to one
// task so callback events cannot be read across task boundaries.
package oob

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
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

	tokenPrefix     = "oob_"
	tokenHexLength  = 32
	maxProbes       = 1024
	maxTaskProbes   = 128
	maxInteractions = 256

	maxCallbackPathInput   = 2048
	maxCallbackPathBytes   = 256
	maxCallbackMethodBytes = 16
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

// Config is the explicit opt-in configuration for the OOB listener.
type Config struct {
	Addr          string
	PublicBaseURL string
}

// ConfigFromEnv reads ARTEX_OOB_MODE, ARTEX_OOB_HTTP_ADDR and
// ARTEX_OOB_PUBLIC_BASE_URL. With no listener address/public callback URL (or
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
	addr := strings.TrimSpace(os.Getenv(EnvHTTPAddr))
	base := strings.TrimSpace(os.Getenv(EnvPublicBaseURL))
	if addr == "" || base == "" {
		return Config{}, false, nil
	}
	u, err := normalizePublicBaseURL(base)
	if err != nil {
		return Config{}, false, err
	}
	return Config{Addr: addr, PublicBaseURL: u}, true, nil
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

// Probe is one allocated callback token bound to (task_id, intent_id, label).
type Probe struct {
	Token            string    `json:"token"`
	TaskID           string    `json:"-"`
	IntentID         int64     `json:"intent_id,omitempty"`
	Label            string    `json:"label"`
	CallbackURL      string    `json:"callback_url"`
	CreatedAt        time.Time `json:"created_at"`
	OriginExchangeID string    `json:"origin_exchange_id,omitempty"`
	OriginHost       string    `json:"origin_host,omitempty"`
	OriginMethod     string    `json:"origin_method,omitempty"`
	OriginTemplate   string    `json:"origin_template,omitempty"`
	OriginAmbiguous  bool      `json:"origin_ambiguous,omitempty"`
}

// Interaction is one received callback, redacted and scoped to its task.
type Interaction struct {
	ID               string    `json:"id"`
	TaskID           string    `json:"-"`
	Token            string    `json:"-"`
	ProbeLabel       string    `json:"label"`
	IntentID         int64     `json:"intent_id,omitempty"`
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
	TaskID           string
	OriginExchangeID string
	OriginHost       string
	OriginMethod     string
	OriginTemplate   string
	OriginAmbiguous  bool
	Count            int
	Labels           []string
	Latest           Interaction
	FirstAt          time.Time
	LastAt           time.Time
}

type probeState struct {
	probe        Probe
	interactions []Interaction
}

// Store is the task-scoped in-memory OOB probe and callback store.
type Store struct {
	publicBaseURL string
	secret        []byte

	mu     sync.Mutex
	probes map[string]*probeState // token -> state
	byTask map[string]map[string]*probeState
	gen    atomic.Uint64
	seq    atomic.Uint64
}

// NewStore creates a store whose callback URLs use publicBaseURL. A random
// HMAC key is generated unless one is supplied via NewStoreWithSecret.
func NewStore(publicBaseURL string) (*Store, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("oob secret: %w", err)
	}
	return NewStoreWithSecret(publicBaseURL, secret)
}

// NewStoreWithSecret creates a store with an explicit HMAC secret (tests or an
// operator-provided secret); empty secret falls back to a random one.
func NewStoreWithSecret(publicBaseURL string, secret []byte) (*Store, error) {
	if len(secret) == 0 {
		return NewStore(publicBaseURL)
	}
	base, err := normalizePublicBaseURL(publicBaseURL)
	if err != nil {
		return nil, err
	}
	return &Store{
		publicBaseURL: base,
		secret:        append([]byte(nil), secret...),
		probes:        map[string]*probeState{},
		byTask:        map[string]map[string]*probeState{},
	}, nil
}

// PublicBaseURL returns the address under which targets reach the listener.
func (s *Store) PublicBaseURL() string {
	if s == nil {
		return ""
	}
	return s.publicBaseURL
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
// intent_id, label) and returns its public callback URL.
func (s *Store) Allocate(taskID string, intentID int64, label string) (Probe, error) {
	if s == nil {
		return Probe{}, errors.New("oob store is not configured")
	}
	taskID = strings.TrimSpace(taskID)
	if !validTaskID(taskID) {
		return Probe{}, errors.New("oob probe requires a valid task id")
	}
	if s.publicBaseURL == "" {
		return Probe{}, errors.New("oob public base URL is not configured")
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
		Token: token, TaskID: taskID, IntentID: intentID, Label: label,
		CallbackURL: s.publicBaseURL + "/oob/" + token,
		CreatedAt:   time.Now().UTC(),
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
// one of its callback URLs is an unknown token.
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

// ValidToken reports whether token is an allocated OOB token.
func (s *Store) ValidToken(token string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.probes[token]
	return ok
}

// IndexOutgoing scans one recorded outgoing request of taskID for active
// tokens and binds the first matching emitter exchange to each probe.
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
	for offset := 0; offset < len(hay); {
		idx := bytes.Index(hay[offset:], []byte(tokenPrefix))
		if idx < 0 {
			break
		}
		start := offset + idx
		offset = start + len(tokenPrefix)
		if start+tokenLen > len(hay) {
			break
		}
		token := string(hay[start : start+tokenLen])
		st := taskProbes[token]
		if st == nil {
			continue
		}
		if st.probe.OriginExchangeID != "" {
			if st.probe.OriginExchangeID != exchangeID && !st.probe.OriginAmbiguous {
				st.probe.OriginAmbiguous = true
				for i := range st.interactions {
					st.interactions[i].OriginAmbiguous = true
				}
				changed = true
			}
			continue
		}
		st.probe.OriginExchangeID = exchangeID
		st.probe.OriginHost = host
		st.probe.OriginMethod = strings.ToUpper(strings.TrimSpace(method))
		st.probe.OriginTemplate = template
		for i := range st.interactions {
			if st.interactions[i].OriginExchangeID == "" {
				st.interactions[i].OriginExchangeID = st.probe.OriginExchangeID
				st.interactions[i].OriginHost = st.probe.OriginHost
				st.interactions[i].OriginMethod = st.probe.OriginMethod
				st.interactions[i].OriginTemplate = st.probe.OriginTemplate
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

// RecordCallback validates token, records a redacted callback event in the
// probe's task scope, and returns it. Unknown tokens are ignored.
func (s *Store) RecordCallback(token, method, rawPath, remoteAddr string) (Interaction, bool) {
	if s == nil {
		return Interaction{}, false
	}
	token = strings.TrimSpace(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.probes[token]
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
		Token:            token,
		ProbeLabel:       st.probe.Label,
		IntentID:         st.probe.IntentID,
		OriginExchangeID: st.probe.OriginExchangeID,
		OriginHost:       st.probe.OriginHost,
		OriginMethod:     st.probe.OriginMethod,
		OriginTemplate:   st.probe.OriginTemplate,
		OriginAmbiguous:  st.probe.OriginAmbiguous,
		CallbackMethod:   limitUTF8Bytes(callbackMethod, maxCallbackMethodBytes),
		CallbackPath:     RedactCallbackPath(rawPath, token),
		RemoteIP:         AnonymizeRemoteIP(st.probe.TaskID, remoteAddr),
		At:               now,
	}
	if len(st.interactions) >= maxInteractions {
		copy(st.interactions, st.interactions[1:])
		st.interactions = st.interactions[:len(st.interactions)-1]
	}
	st.interactions = append(st.interactions, ev)
	s.gen.Add(1)
	return ev, true
}

// Interactions returns a copy of the callbacks recorded for taskID.
func (s *Store) Interactions(taskID string) []Interaction {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Interaction
	for _, st := range s.byTask[strings.TrimSpace(taskID)] {
		out = append(out, st.interactions...)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].At.Equal(out[j].At) {
			return out[i].At.Before(out[j].At)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// OriginSignals aggregates callbacks by emitting exchange for the given task
// ids. With no taskIDs it returns signals for every task (operator view).
func (s *Store) OriginSignals(taskIDs []int64) []OriginSignal {
	if s == nil {
		return nil
	}
	want := map[string]bool{}
	for _, id := range taskIDs {
		if id > 0 {
			want[strconv.FormatInt(id, 10)] = true
		}
	}
	s.mu.Lock()
	type group struct {
		sig   OriginSignal
		label map[string]bool
	}
	groups := map[string]*group{}
	for _, st := range s.probes {
		tid := st.probe.TaskID
		if len(want) > 0 && !want[tid] {
			continue
		}
		for _, ev := range st.interactions {
			if ev.OriginExchangeID == "" && st.probe.OriginExchangeID == "" {
				continue
			}
			originID := ev.OriginExchangeID
			if originID == "" {
				originID = st.probe.OriginExchangeID
			}
			key := tid + "|" + originID
			g := groups[key]
			if g == nil {
				g = &group{
					sig: OriginSignal{
						TaskID: tid, OriginExchangeID: originID,
						OriginHost: ev.OriginHost, OriginMethod: ev.OriginMethod, OriginTemplate: ev.OriginTemplate,
						FirstAt: ev.At, LastAt: ev.At,
					},
					label: map[string]bool{},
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
		}
	}
	s.mu.Unlock()
	out := make([]OriginSignal, 0, len(groups))
	for _, g := range groups {
		sort.Strings(g.sig.Labels)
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

// RedactCallbackPath removes the token, query, fragment and unsafe path
// segments so callback content can never smuggle secrets or instructions into
// signals.
func RedactCallbackPath(rawPath, token string) string {
	p := strings.TrimSpace(rawPath)
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = limitUTF8Bytes(strings.ToValidUTF8(p, "?"), maxCallbackPathInput)
	if token != "" {
		p = strings.ReplaceAll(p, token, "[token]")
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
