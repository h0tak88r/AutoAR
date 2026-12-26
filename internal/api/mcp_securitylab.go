package api

// MCP tools over the Security Lab reference libraries and the keyhack
// templates.
//
// These exposed nothing before: the payload libraries were browser-only
// <script> assets (see securitylab_data.go) and keyhack had a DB-backed
// list/search API with no tool, so an assistant driving AutoAR over MCP could
// launch scans but could not reach any of the reference data shipped in the
// same binary.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func init() {
	mcpTools = append(mcpTools, securityLabMCPTools...)
}

// defaultDorkTarget keeps a dork readable when the caller gives no target,
// matching the Security Lab's own placeholder.
const defaultDorkTarget = "example.com"

var securityLabMCPTools = []mcpTool{
	{Name: "security_lab",
		Description: "Security Lab reference libraries, one tool, by `action`:\n" +
			"- ssrf: 345 SSRF bypass payloads in 7 categories; each has a request-ready URL (prefix+payload+suffix), the technique it defeats and placement (URL/HOST/PATH). Filter category/tag/filter/q; no filter = category index.\n" +
			"- xss: 432 XSS payloads with event handler, tag and whether they need interaction — user_interaction=no for the 56 zero-click ones. Filter event/tag/q.\n" +
			"- dorks: 70 recon dorks (Google/GitHub/Shodan/crt.sh/Wayback/URLScan/Censys/FOFA/IntelX); pass target to get {T}-substituted, ready-to-open URLs, worst-first. Filter severity/platform/q.\n" +
			"- takeover: subdomain (76) + DNS (40) takeover fingerprints — the response that marks a dangling service, its status and claim steps. Filter kind/status/q.\n" +
			"- keyhack: how to VALIDATE a leaked API key per provider (the exact request + what a live key returns). Filter q.\n" +
			"- jwt: is a JWT signed with a known secret? Tries a list of common ones, and your own in secrets, on an HS256/HS384/HS512 token. Runs on AutoAR, nothing is sent to the target.",
		InputSchema: obj(map[string]any{
			"action":           strProp("ssrf | xss | dorks | takeover | keyhack | jwt"),
			"category":         strProp("SSRF category substring (action=ssrf)"),
			"tag":              strProp("SSRF placement tag / XSS HTML tag"),
			"filter":           strProp("SSRF bypass-technique substring (action=ssrf)"),
			"event":            strProp("XSS event handler substring (action=xss)"),
			"user_interaction": strProp("XSS: 'no' = zero-click, 'yes' = needs interaction (action=xss)"),
			"target":           strProp("domain to substitute for {T} (action=dorks)"),
			"severity":         strProp("dork tier: critical|high|medium|low|info (action=dorks)"),
			"platform":         strProp("dork platform filter (action=dorks)"),
			"kind":             strProp("'subdomain' | 'dns' (action=takeover)"),
			"status":           strProp("takeover status substring (action=takeover)"),
			"token":            strProp("the JWT to check (action=jwt)"),
			"secrets":          strProp("own secrets to try as well, one per line or with commas (action=jwt)"),
			"q":                strProp("free-text filter (all actions but jwt)"),
			"limit":            intProp("max rows"),
		}, "action")},
}

// callSecurityLabTool handles the Security Lab / keyhack tools. The bool reports
// whether name was one of them.
func callSecurityLabTool(name string, getStr func(string) string, getInt func(string, int) int) (map[string]any, bool) {
	switch name {
	case "ssrf_payloads":
		return mcpSSRFPayloads(getStr, getInt), true
	case "xss_payloads":
		return mcpXSSPayloads(getStr, getInt), true
	case "recon_dorks":
		return mcpReconDorks(getStr, getInt), true
	case "takeover_fingerprints":
		return mcpTakeoverFingerprints(getStr, getInt), true
	case "keyhack_search":
		return mcpKeyhackSearch(getStr, getInt), true
	case "jwt_wordlist_check":
		return mcpJWTCheck(getStr), true
	}
	return nil, false
}

// mcpJWTCheck answers with the secret it found: the caller has the token already.
func mcpJWTCheck(getStr func(string) string) map[string]any {
	out, err := mcpPage(mcpRoleMember, apiJWTBrute, mcpPageCall{Body: map[string]any{"token": getStr("token"), "secrets": getStr("secrets")}})
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(out))
}

// slLimit keeps a caller-supplied limit sane.
func slLimit(n, def, max int) int {
	if n <= 0 {
		n = def
	}
	if n > max {
		n = max
	}
	return n
}

func slContains(hay, needle string) bool {
	return needle == "" || strings.Contains(strings.ToLower(hay), strings.ToLower(needle))
}

func slAnyContains(hays []string, needle string) bool {
	if needle == "" {
		return true
	}
	for _, h := range hays {
		if slContains(h, needle) {
			return true
		}
	}
	return false
}

// ── ssrf_payloads ─────────────────────────────────────────────────────────────

type ssrfHit struct {
	Category    string   `json:"category"`
	Payload     string   `json:"payload"`
	Full        string   `json:"full,omitempty"`
	Description string   `json:"description,omitempty"`
	Filters     []string `json:"bypasses,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

func mcpSSRFPayloads(getStr func(string) string, getInt func(string, int) int) map[string]any {
	cats, err := SSRFPayloadCategories()
	if err != nil {
		return mcpErr(err)
	}
	category, tag, filter, q := getStr("category"), getStr("tag"), getStr("filter"), getStr("q")
	limit := slLimit(getInt("limit", 0), 40, 345)

	// No filter at all: hand back the index so the next call can narrow.
	if category == "" && tag == "" && filter == "" && q == "" {
		var idx []map[string]any
		total := 0
		for _, c := range cats {
			idx = append(idx, map[string]any{"category": c.Name, "payloads": len(c.Payloads)})
			total += len(c.Payloads)
		}
		return mcpText(fmt.Sprintf("%d SSRF payloads in %d categories. Narrow with category/tag/filter/q.\n%s",
			total, len(cats), mcpJSON(idx)))
	}

	var hits []ssrfHit
	matched := 0
	for _, c := range cats {
		if !slContains(c.Name, category) {
			continue
		}
		for _, p := range c.Payloads {
			if !slAnyContains(p.Tags, tag) || !slAnyContains(p.Filters, filter) {
				continue
			}
			if q != "" && !slContains(p.Payload, q) && !slContains(p.Description, q) {
				continue
			}
			matched++
			if len(hits) >= limit {
				continue
			}
			hits = append(hits, ssrfHit{
				Category:    c.Name,
				Payload:     p.Payload,
				Full:        p.Prefix + p.Payload + p.Suffix,
				Description: p.Description,
				Filters:     p.Filters,
				Tags:        p.Tags,
			})
		}
	}
	if matched == 0 {
		return mcpText("no SSRF payload matched those filters")
	}
	return mcpText(fmt.Sprintf("%d SSRF payload(s) matched, showing %d. 'full' is prefix+payload+suffix — request-ready.\n%s",
		matched, len(hits), mcpJSON(hits)))
}

// ── xss_payloads ──────────────────────────────────────────────────────────────

func mcpXSSPayloads(getStr func(string) string, getInt func(string, int) int) map[string]any {
	all, err := XSSPayloads()
	if err != nil {
		return mcpErr(err)
	}
	event, tag, q := getStr("event"), getStr("tag"), getStr("q")
	limit := slLimit(getInt("limit", 0), 40, 432)

	wantInteraction, filterInteraction := false, false
	switch strings.ToLower(getStr("user_interaction")) {
	case "no", "false", "none":
		wantInteraction, filterInteraction = false, true
	case "yes", "true", "required":
		wantInteraction, filterInteraction = true, true
	}

	var hits []XSSPayload
	matched := 0
	for _, p := range all {
		if !slContains(p.Event, event) || !slContains(p.Tag, tag) {
			continue
		}
		if filterInteraction && p.UserInteraction != wantInteraction {
			continue
		}
		if q != "" && !slContains(p.Code, q) && !slContains(p.Description, q) {
			continue
		}
		matched++
		if len(hits) < limit {
			hits = append(hits, p)
		}
	}
	if matched == 0 {
		return mcpText("no XSS payload matched those filters")
	}
	return mcpText(fmt.Sprintf("%d XSS payload(s) matched, showing %d (userInteraction=false fires with no victim action).\n%s",
		matched, len(hits), mcpJSON(hits)))
}

// ── recon_dorks ───────────────────────────────────────────────────────────────

type dorkHit struct {
	Severity  string   `json:"severity"`
	Title     string   `json:"title"`
	Platforms []string `json:"platforms,omitempty"`
	Query     string   `json:"query"`
	URL       string   `json:"url"`
}

func mcpReconDorks(getStr func(string) string, getInt func(string, int) int) map[string]any {
	all, err := ReconDorks()
	if err != nil {
		return mcpErr(err)
	}
	target := getStr("target")
	if target == "" {
		target = defaultDorkTarget
	}
	severity, platform, q := strings.ToLower(getStr("severity")), getStr("platform"), getStr("q")
	limit := slLimit(getInt("limit", 0), 25, len(all))

	var hits []dorkHit
	matched := 0
	for _, d := range all {
		if severity != "" && !strings.EqualFold(d.Severity, severity) {
			continue
		}
		if !slAnyContains(d.Platforms, platform) {
			continue
		}
		if q != "" && !slContains(d.Title, q) && !slContains(d.Query, q) && !slContains(d.B64Query, q) {
			continue
		}
		matched++
		if len(hits) < limit {
			hits = append(hits, dorkHit{
				Severity:  d.Severity,
				Title:     d.Title,
				Platforms: d.Platforms,
				Query:     d.DorkQuery(target),
				URL:       d.DorkURL(target),
			})
		}
	}
	if matched == 0 {
		return mcpText("no dork matched those filters")
	}
	return mcpText(fmt.Sprintf("%d dork(s) matched for %s, showing %d (worst severity first).\n%s",
		matched, target, len(hits), mcpJSON(hits)))
}

// ── takeover_fingerprints ─────────────────────────────────────────────────────

type takeoverHit struct {
	Kind          string `json:"kind"`
	Service       string `json:"service"`
	Fingerprint   string `json:"fingerprint"`
	Status        string `json:"status,omitempty"`
	Instructions  string `json:"instructions,omitempty"`
	Documentation string `json:"documentation,omitempty"`
}

func mcpTakeoverFingerprints(getStr func(string) string, getInt func(string, int) int) map[string]any {
	kind := strings.ToLower(getStr("kind"))
	q, status := getStr("q"), getStr("status")
	limit := slLimit(getInt("limit", 0), 40, 200)

	var hits []takeoverHit
	matched := 0
	var loadErrs []string

	if kind == "" || kind == "subdomain" || kind == "both" {
		rows, err := SubdomainTakeoverFingerprints()
		if err != nil {
			loadErrs = append(loadErrs, err.Error())
		}
		for _, r := range rows {
			if !slContains(r.Status, status) {
				continue
			}
			if q != "" && !slContains(r.Engine, q) && !slContains(r.Fingerprint, q) {
				continue
			}
			matched++
			if len(hits) < limit {
				hits = append(hits, takeoverHit{
					Kind: "subdomain", Service: r.Engine, Fingerprint: r.Fingerprint,
					Status: r.Status, Documentation: r.Documentation,
				})
			}
		}
	}
	if kind == "" || kind == "dns" || kind == "both" {
		rows, err := DNSTakeoverFingerprints()
		if err != nil {
			loadErrs = append(loadErrs, err.Error())
		}
		for _, r := range rows {
			if !slContains(r.Status, status) {
				continue
			}
			if q != "" && !slContains(r.Provider, q) && !slContains(r.Fingerprint, q) {
				continue
			}
			matched++
			if len(hits) < limit {
				hits = append(hits, takeoverHit{
					Kind: "dns", Service: r.Provider, Fingerprint: r.Fingerprint,
					Status: r.Status, Instructions: r.Instructions,
				})
			}
		}
	}

	if matched == 0 {
		if len(loadErrs) > 0 {
			return mcpErr(fmt.Errorf("takeover grid unavailable: %s", strings.Join(loadErrs, "; ")))
		}
		return mcpText("no takeover fingerprint matched those filters")
	}
	msg := fmt.Sprintf("%d fingerprint(s) matched, showing %d.\n%s", matched, len(hits), mcpJSON(hits))
	if len(loadErrs) > 0 {
		msg += "\n\nnote: " + strings.Join(loadErrs, "; ")
	}
	return mcpText(msg)
}

// ── keyhack_search ────────────────────────────────────────────────────────────

func mcpKeyhackSearch(getStr func(string) string, getInt func(string, int) int) map[string]any {
	q := getStr("q")
	limit := slLimit(getInt("limit", 0), 25, 500)

	var rows []db.KeyhackTemplate
	var err error
	if q == "" {
		rows, err = db.ListKeyhackTemplates()
	} else {
		rows, err = db.SearchKeyhackTemplates(q)
	}
	if err != nil {
		return mcpErr(err)
	}
	if len(rows) == 0 {
		// The bundled catalog is seeded at API start-up (SeedKeyhackTemplates),
		// so an empty table means that seeding has not run or failed here —
		// which is worth saying rather than returning an empty list that reads
		// like a search miss.
		const why = "No keyhack templates are stored. The bundled catalog is seeded into keyhack_templates when " +
			"the API starts, so an empty table means that seeding has not run in this process or failed — " +
			"it is not a search miss. Check the API start-up log for a '[keyhack] catalog ready' line."
		if q == "" {
			return mcpText(why)
		}
		return mcpText(fmt.Sprintf("No keyhack template matches %q. %s", q, why))
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Keyname < rows[j].Keyname })
	total := len(rows)
	if total > limit {
		rows = rows[:limit]
	}
	return mcpText(fmt.Sprintf("%d keyhack template(s), showing %d. Send the request to prove what a leaked key reaches — a key with no demonstrated access is informational.\n%s",
		total, len(rows), mcpJSON(rows)))
}
