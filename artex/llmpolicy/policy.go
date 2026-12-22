// Package llmpolicy resolves endpoint-specific defaults without making requests.
// Protocol compatibility alone does not establish support for routing hints.
package llmpolicy

import (
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/net/http/httpguts"
)

const (
	Auto    = "auto"
	Off     = "off"
	Custom  = "custom"
	Session = "session"
)

// Options stores user intent. Resolved platform capabilities are never persisted.
type Options struct {
	SessionHeaderMode   string `json:"session_header_mode"`
	SessionRecoveryMode string `json:"session_recovery_mode"`
	PromptCacheKeyMode  string `json:"prompt_cache_key_mode"`
}

func (o Options) Normalize(header string) (Options, error) {
	if o.SessionHeaderMode == "" {
		o.SessionHeaderMode = Off
		if strings.TrimSpace(header) != "" {
			o.SessionHeaderMode = Custom
		}
	}
	if o.SessionRecoveryMode == "" {
		o.SessionRecoveryMode = Off
	}
	if o.PromptCacheKeyMode == "" {
		o.PromptCacheKeyMode = Off
	}
	if o.SessionHeaderMode != Auto && o.SessionHeaderMode != Custom && o.SessionHeaderMode != Off {
		return o, fmt.Errorf("invalid session_header_mode %q", o.SessionHeaderMode)
	}
	if o.SessionRecoveryMode != Auto && o.SessionRecoveryMode != Off {
		return o, fmt.Errorf("invalid session_recovery_mode %q", o.SessionRecoveryMode)
	}
	if o.PromptCacheKeyMode != Auto && o.PromptCacheKeyMode != Session && o.PromptCacheKeyMode != Off {
		return o, fmt.Errorf("invalid prompt_cache_key_mode %q", o.PromptCacheKeyMode)
	}
	if o.SessionHeaderMode == Custom {
		header = strings.TrimSpace(header)
		if !httpguts.ValidHeaderFieldName(header) {
			return o, fmt.Errorf("invalid session header name")
		}
		switch strings.ToLower(header) {
		case "authorization", "proxy-authorization", "x-api-key", "api-key", "host", "cookie", "content-type", "content-length", "transfer-encoding", "connection":
			return o, fmt.Errorf("session header cannot replace %s", header)
		}
	}
	return o, nil
}

// Policy is safe to expose in connection-test diagnostics: it contains no values
// of session identifiers, credentials, prompts, or private endpoint URLs.
type Policy struct {
	Platform       string `json:"platform"`
	SessionHeader  string `json:"session_header"`
	HeaderSource   string `json:"header_source"`
	PromptCacheKey bool   `json:"prompt_cache_key"`
	CacheKeySource string `json:"cache_key_source"`
	RecoverSession bool   `json:"recover_session"`
}

type endpoint struct {
	platform, host, path string
	formats              string
	header               string
	cacheKey, recovery   bool
}

// Entries describe confirmed protocol/product combinations, not entire vendors.
// See docs/maas-cache-affinity.md for evidence and intentionally deferred cases.
var endpoints = []endpoint{
	{"tokenhub", "tokenhub.tencentmaas.com", "/v1", "openai", "X-Session-ID", true, true},
	{"openrouter", "openrouter.ai", "/api", "openai|openai-responses|anthropic", "x-session-id", false, false},
	{"fireworks", "api.fireworks.ai", "/inference/v1", "openai", "x-session-affinity", false, false},
	{"huawei-maas", "api.modelarts-maas.com", "", "openai|anthropic", "X-Session-ID", false, false},
	{"huawei-maas", "api-ap-southeast-1.modelarts-maas.com", "", "openai|anthropic", "X-Session-ID", false, false},
	{"opencode", "opencode.ai", "/inference/openai", "openai|openai-responses", "x-opencode-session", false, false},
	{"opencode", "opencode.ai", "/inference/go/openai", "openai|openai-responses", "x-opencode-session", false, false},
	{"opencode", "opencode.ai", "/inference/anthropic", "anthropic", "x-opencode-session", false, false},
	{"opencode", "opencode.ai", "/inference/go/anthropic", "anthropic", "x-opencode-session", false, false},
	{"ark", "ark.cn-beijing.volces.com", "/api/v3", "openai|openai-responses", "", true, false},
	{"openai", "api.openai.com", "/v1", "openai|openai-responses", "", false, false},
}

// Resolve uses parsed hostnames and path segment boundaries. Unknown endpoints
// receive no automatic hints. Explicit options still support private gateways.
func Resolve(rawURL, format, header string, options Options) (Policy, error) {
	o, err := options.Normalize(header)
	if err != nil {
		return Policy{}, err
	}
	if o.PromptCacheKeyMode == Session && format != "openai" && format != "openai-responses" {
		return Policy{}, fmt.Errorf("prompt_cache_key requires Chat Completions or Responses")
	}
	p := Policy{Platform: "unknown", HeaderSource: o.SessionHeaderMode, CacheKeySource: o.PromptCacheKeyMode}
	u, err := url.Parse(rawURL)
	if err != nil {
		return p, fmt.Errorf("invalid LLM endpoint: %w", err)
	}
	best := -1
	var matched endpoint
	for _, e := range endpoints {
		path := strings.TrimRight(u.EscapedPath(), "/")
		if u.Scheme != "https" || !strings.EqualFold(u.Hostname(), e.host) || (u.Port() != "" && u.Port() != "443") {
			continue
		}
		if path != e.path && !strings.HasPrefix(path, e.path+"/") {
			continue
		}
		if len(e.path) > best && strings.Contains("|"+e.formats+"|", "|"+format+"|") {
			matched, best = e, len(e.path)
		}
	}
	if best >= 0 {
		p.Platform = matched.platform
	}
	switch o.SessionHeaderMode {
	case Auto:
		p.SessionHeader = matched.header
	case Custom:
		p.SessionHeader = strings.TrimSpace(header)
	}
	p.PromptCacheKey = o.PromptCacheKeyMode == Session || (o.PromptCacheKeyMode == Auto && matched.cacheKey)
	p.RecoverSession = matched.recovery && o.SessionRecoveryMode == Auto && strings.EqualFold(p.SessionHeader, "X-Session-ID")
	return p, nil
}
