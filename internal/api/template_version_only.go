package api

// Version-only detection screen for nuclei templates.
//
// A large share of official PDCP / nuclei-templates CVE templates detect a
// vulnerability purely by VERSION or BANNER — a `compare_versions(...)` gate,
// or a `word`/`regex` read of `Server:` / `X-Powered-By:` / a `<meta
// name="generator">`. A match from one of those proves the target RUNS a
// version in the affected range; it does NOT prove the instance is
// exploitable. Owner rule (this is the same bar the AI template prompt holds):
// a version/banner match is a false positive for our purposes and is
// out-of-scope on every bug-bounty platform as a standalone finding, so the
// PoC-day pipeline and the template watcher must not sweep the fleet with one.
//
// templateVersionOnlyReason returns a non-empty reason when a template's
// POSITIVE detection is version/banner only ("" = it sends/checks something
// more, so keep it). It fails toward KEEP: anything that looks like it sends a
// payload or checks a content oracle is kept, so a real exploitation template
// is never dropped by a misclassification — the cost of a wrong "version-only"
// verdict is lost coverage, the cost of a missed one is an FP sweep, and only
// the unambiguous version/banner shapes are rejected.

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// templateExploitSignals are substrings that, present anywhere in the raw
// YAML, mark a template as doing something more than reading a version/banner:
// a sent payload, an active request, or a content/OOB oracle. Generous by
// design — any hit means KEEP. Lower-cased comparison.
var templateExploitSignals = []string{
	// out-of-band / active fuzzing
	"interactsh", "oast", "burpcollaborator", "payloads:", "fuzzing:", "attack:", "\nraw:", " raw:", "- raw:",
	// non-GET methods send data
	"method: post", "method: put", "method: patch", "method: delete", "method: \"post\"", "method: 'post'",
	// path traversal / local file read
	"../", "..%2f", "..%252f", "..\\", "%2e%2e", "etc/passwd", "etc%2fpasswd", "root:.*:0", "root:x:0",
	"win.ini", "boot.ini", "[extensions]", "[fonts]",
	// template injection
	"{{7*7}}", "{{7*'7'}}", "${7*7}", "<%= 7*7", "#{7*7}", "{{= 7*7",
	// sql injection
	"union select", "union all select", " or 1=1", "' or '", "\" or \"", "sleep(", "pg_sleep", "waitfor delay",
	"benchmark(", "extractvalue(", "updatexml(", "sql syntax", "you have an error in your sql", "ora-0", "sqlstate",
	// xss / html injection
	"<script", "onerror=", "onmouseover=", "javascript:", "alert(", "confirm(", "prompt(",
	// command / code execution
	"$(id)", "`id`", ";id", "|id", "/bin/sh", "/bin/bash", "cmd.exe", "whoami", "phpinfo(", "system(", "shell_exec",
	// jndi / log4j, ssrf, deserialization
	"${jndi:", "jndi:ldap", "169.254.169.254", "metadata.google", "rO0AB", "aced0005", "__proto__",
}

// templateBannerTokens are header/meta surfaces that only reveal a version or
// product banner. A word/regex matcher whose content references one of these
// is a banner read. Lower-cased comparison.
var templateBannerTokens = []string{
	"server:", "x-powered-by", "x-generator", "x-aspnet-version", "x-aspnetmvc-version",
	"x-drupal-dynamic-cache", "x-redirect-by", `meta name="generator"`, "meta name='generator'",
	"name=\"generator\"", "name='generator'",
}

func templateHasExploitSignal(lowerRaw string) bool {
	for _, sig := range templateExploitSignals {
		if strings.Contains(lowerRaw, sig) {
			return true
		}
	}
	return false
}

// templateVersionOnlyReason reports why a template's detection is version/
// banner only, or "" when it is not (keep it).
func templateVersionOnlyReason(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	low := strings.ToLower(raw)

	// Anything that sends a payload or checks an oracle → not version-only.
	if templateHasExploitSignal(low) {
		return ""
	}

	// compare_versions(...) with no exploit signal is the textbook version gate.
	if strings.Contains(low, "compare_versions(") {
		return "detection is a version comparison (compare_versions) — a version match is not proof of exploitability"
	}

	// Otherwise inspect the positive matchers: if every one that asserts a hit
	// reads a banner/version surface, the template is banner-only.
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil || doc == nil {
		return "" // unparseable here is handled by the safety gate; don't guess
	}
	matchers := templateCollectMatchers(doc)
	if len(matchers) == 0 {
		return "" // no matchers to judge
	}
	sawBanner := false
	for _, m := range matchers {
		banner, positiveNonBanner := templateClassifyMatcher(m)
		if positiveNonBanner {
			return "" // a content oracle / unverifiable dsl → keep
		}
		if banner {
			sawBanner = true
		}
	}
	if sawBanner {
		return "detection is a banner/version read (Server / X-Powered-By / generator) — not proof of exploitability"
	}
	return ""
}

// templateCollectMatchers gathers every matcher object across the request
// sections a safe template may carry.
func templateCollectMatchers(doc map[string]any) []map[string]any {
	var out []map[string]any
	for _, section := range []string{"http", "requests", "network", "tcp", "ssl", "dns", "websocket"} {
		reqs, _ := doc[section].([]any)
		for _, r := range reqs {
			m, _ := r.(map[string]any)
			ms, _ := m["matchers"].([]any)
			for _, mm := range ms {
				if obj, ok := mm.(map[string]any); ok {
					out = append(out, obj)
				}
			}
		}
	}
	return out
}

// templateClassifyMatcher labels a single matcher. banner=true means it reads a
// version/banner surface; positiveNonBanner=true means it asserts a hit on
// something that is NOT a banner (a content oracle, or a dsl we can't vouch
// for) — which forces the whole template to be kept. A negative matcher, a
// bare status/favicon check, or a word/regex we can't place is neutral (both
// false).
func templateClassifyMatcher(m map[string]any) (banner, positiveNonBanner bool) {
	if neg, _ := m["negative"].(bool); neg {
		return false, false // exclusion filter, asserts nothing
	}
	typ := strings.ToLower(strings.TrimSpace(toStr(m["type"])))
	switch typ {
	case "status", "favicon", "", "size", "time", "binary":
		return false, false // not version-only, not a content oracle on its own
	case "dsl":
		// compare_versions already handled by the caller; any other dsl asserts a
		// condition we can't confirm is a banner read → keep the template.
		return false, true
	case "word", "regex":
		content := strings.ToLower(templateMatcherContent(m))
		for _, tok := range templateBannerTokens {
			if strings.Contains(content, tok) {
				return true, false
			}
		}
		// A word/regex on non-banner content is a content oracle → keep.
		return false, true
	default:
		return false, true // unknown matcher type → keep (fail safe)
	}
}

// templateMatcherContent joins a matcher's words/regex/dsl needles into one
// string for token scanning.
func templateMatcherContent(m map[string]any) string {
	var parts []string
	for _, key := range []string{"words", "regex", "dsl", "part"} {
		switch v := m[key].(type) {
		case string:
			parts = append(parts, v)
		case []any:
			for _, e := range v {
				if s, ok := e.(string); ok {
					parts = append(parts, s)
				}
			}
		}
	}
	return strings.Join(parts, "\n")
}

func toStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
