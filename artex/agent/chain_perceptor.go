package agent

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

const (
	maxUnlockedChains = 10
	// maxUnlockedChainPaths is the most of the window capability_path may take
	// when another rule also has an entry, so a finding-derived chain keeps a
	// place.
	maxUnlockedChainPaths   = 6
	chainRuleCapabilityPath = "capability_path"
	maxBridgeHeld           = 3 // held capabilities one capability_bridge entry names
	hostZeroGainMinRuns     = 8
	stagnationMaxEntries    = 5
)

const rceMentionTermPattern = `(?:(?:remote|arbitrary|os|system|server[- ]side|direct|confirmed)\s+)*(?:rce|rces|cmdi|cmdis|command[\s_-]+injection|command[\s_-]+execution|code[\s_-]+execution)`

var nonConfirmedRCEPrefixRe = regexp.MustCompile(
	`\b(?:` +
		`no(?:\s+(?:evidence|proof|sign|signs|indication|indications|confirmation|path|vector|vectors|finding|findings|impact|possibility|chance)\s+(?:of|for|to|showing|indicating))?` +
		`|absence\s+of` +
		`|lack(?:\s+of|s|ing)?` +
		`|non` +
		`|not(?:\s+(?:vulnerable\s+to|confirmed(?:\s+as)?|reproduced(?:\s+as)?|exploitable(?:\s+as)?|a|an|any|achieving|yielding|allowing|causing))?` +
		`|without(?:\s+(?:any|confirmed|achieving|obtaining|getting|triggering|proving|demonstrating|evidence\s+of))?` +
		`|(?:unable|failed|failing)\s+to(?:\s+(?:achieve|get|confirm|reproduce|exploit|trigger|obtain|demonstrate|prove|verify|execute|reach|escalate\s+to))?` +
		`|(?:did\s+not|didn't|does\s+not|doesn't|do\s+not|don't|cannot|can't|could\s+not|couldn't|will\s+not|won't|would\s+not|wouldn't|never)(?:\s+(?:achieve|achieved|get|got|confirm|confirmed|reproduce|reproduced|exploit|exploited|trigger|triggered|obtain|obtained|demonstrate|demonstrated|prove|proved|proven|verify|verified|execute|executed|allow|enable|permit|provide|yield|result\s+in|lead\s+to|escalate\s+to|reach|reached|observe|observed|find|found|show|indicate))?` +
		`|(?:could|may|might|can|would)\s+(?:lead\s+to|result\s+in|allow|enable|escalate\s+to|cause|yield|potentially\s+lead\s+to|possibly\s+lead\s+to)` +
		`|ruled\s+out|rules\s+out|ruling\s+out|refuted|disproven|dismissed|false\s+positive(?:\s+(?:for|of|on))?` +
		`|unconfirmed|unverified|unreproduced|unproven|unexploitable|unlikely|impossible|potential|potentially|possible|possibly|suspected|speculative|theoretical|theoretically|hypothetical|hypothetically|alleged|claimed` +
		`|rather\s+than|instead\s+of|short\s+of|prevents|prevented|preventing|mitigates|mitigated|excludes|excluded|blocks|blocked` +
		`)(?:\s+|\s*[:\-]\s*)(?:(?:any|a|an|the|further|actual|real)\s+)?` + rceMentionTermPattern + `\b`,
)

var nonConfirmedRCESuffixRe = regexp.MustCompile(
	`\b` + rceMentionTermPattern +
		`(?:\s*[:\-(]\s*|\s+)` +
		`(?:(?:is|was|were|remains|remained|appears|appeared|seems|seemed|has\s+been|have\s+been|had\s+been|to\s+be|still|also|apparently|probably|a|an|the)\s+){0,4}` +
		`(?:` +
		`ruled\s+out` +
		`|not\s+(?:reproduced|reproducible|confirmed|confirmable|exploitable|vulnerable|achieved|achievable|observed|verified|verifiable|proven|demonstrated|triggered|possible|feasible|found|detected|present|applicable|supported|allowed|permitted|working|valid|evident|established)` +
		`|never\s+(?:reproduced|confirmed|exploited|achieved|observed|verified|proven|demonstrated|triggered|found|detected|reached|succeeded)` +
		`|(?:cannot|can't|could\s+not|couldn't|did\s+not|didn't|does\s+not|doesn't|do\s+not|don't|will\s+not|won't|would\s+not|wouldn't|unable\s+to|failed\s+to|fails\s+to|failing\s+to)\s+(?:be\s+)?(?:reproduced|reproduce|confirmed|confirm|exploited|exploit|achieved|achieve|verified|verify|proven|prove|demonstrated|demonstrate|triggered|trigger|executed|execute|obtained|obtain|worked|work|succeeded|succeed|reached|reach|occur|happen|allowed|allow)` +
		`|failed|failing|unconfirmed|unverified|unreproduced|unreproducible|unproven|unexploitable|unlikely|impossible|improbable|false\s+positive|refuted|disproven|dismissed|denied|rejected|blocked|prevented|mitigated|excluded|absent|none|n/a|negative(?:\s+result)?` +
		`)\b`,
)

var genericVulnClasses = map[string]bool{
	"other":            true,
	"general":          true,
	"misc":             true,
	"unknown":          true,
	"web":              true,
	"app":              true,
	"vulnerability":    true,
	"vuln":             true,
	"security":         true,
	"finding":          true,
	"injection":        true,
	"misconfiguration": true,
	"business_logic":   true,
	"business-logic":   true,
	"logic":            true,
}

var nonHostFileExtensions = map[string]bool{
	"py": true, "go": true, "js": true, "ts": true, "tsx": true, "jsx": true,
	"mjs": true, "cjs": true, "mts": true, "cts": true, "map": true,
	"rb": true, "php": true, "jsp": true, "asp": true, "aspx": true, "java": true,
	"html": true, "htm": true, "css": true, "scss": true,
	"json": true, "yaml": true, "yml": true, "xml": true, "toml": true,
	"ini": true, "cfg": true, "conf": true, "env": true,
	"txt": true, "md": true, "log": true, "csv": true, "sql": true, "db": true, "sqlite": true,
	"sh": true, "bash": true, "zsh": true, "ps1": true, "bat": true,
	"exe": true, "dll": true, "so": true, "bin": true, "jar": true, "war": true, "apk": true,
	"zip": true, "tar": true, "gz": true, "tgz": true, "rar": true, "7z": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "ico": true, "pdf": true,
	"pem": true, "key": true, "crt": true, "cer": true, "p12": true,
	"bak": true, "old": true, "tmp": true, "swp": true, "lock": true,
}

// UnlockedChain represents a deterministic multi-step exploitation lead inferred
// from observed facts, findings, verified capabilities, and credential metadata
// (never passwords). Keeping preconditions and next steps outside the model is
// the idea of CHECKMATE (arXiv:2512.11143); that system runs a classical
// planner, while this is a fixed list of rules and tables (capabilityHops,
// findingPowers, findingPairs) that plans nothing.
type UnlockedChain struct {
	// ID names the chain across rounds. The planner copies it into the summary of
	// the intent it dispatches (plannerUnlockedChainsRule), which is how
	// perceiveUnlockedChains recognises a chain that is in progress or closed.
	ID              string   `json:"chain_id"`
	RuleID          string   `json:"rule_id"`
	Priority        int      `json:"priority"`
	Host            string   `json:"host,omitempty"`
	Preconditions   []string `json:"preconditions"`
	Path            []string `json:"path,omitempty"` // capability kinds from the held one to the required one
	NextAction      string   `json:"next_action"`
	EvidenceNodeIDs []int64  `json:"evidence_node_ids,omitempty"`
	// Confirm is set on a lead that comes from the source (sourceLeads).
	Confirm *confirmationLead `json:"confirm,omitempty"`

	pair    bool // opened by two findings together (pairLeads)
	assumed bool // rests on what a finding class usually gives (findingPowers)
}

func isInactiveChainNode(n *db.Node) bool {
	if n == nil {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(n.State)) {
	case "superseded", "dismissed", "deleted":
		return true
	}
	return false
}

func isNonObservationFact(f *db.Node, p map[string]any) bool {
	if _, ok := isHypothesisNode(f); ok {
		return true
	}
	if _, ok := isGateConstantNode(f); ok {
		return true
	}
	return ownFactSubtype(p)
}

func isNonPositiveFactOutcome(outcome string) bool {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "negative", "blocked", "incomplete":
		return true
	}
	return false
}

func isUntrustedFactProvenance(f *db.Node, p map[string]any) bool {
	if src, _ := p["source"].(string); strings.EqualFold(strings.TrimSpace(src), factSourceTargetResponse) {
		return true
	}
	if f != nil && strings.EqualFold(strings.TrimSpace(f.Origin), "dnslog") {
		return true
	}
	if orig, _ := p["origin"].(string); strings.EqualFold(strings.TrimSpace(orig), "dnslog") {
		return true
	}
	return false
}

// observedFact returns the payload, the summary and the host of a fact that may open a
// chain. Dead ends, speculation and text that a target planted open none.
func observedFact(f *db.Node) (p map[string]any, summ, host string, ok bool) {
	if json.Unmarshal(f.Payload, &p) != nil || isNonObservationFact(f, p) {
		return nil, "", "", false
	}
	outcome, _ := p["outcome"].(string)
	confidence, _ := p["confidence"].(string)
	summ, _ = p["summary"].(string)
	if isNonPositiveFactOutcome(outcome) || strings.EqualFold(strings.TrimSpace(confidence), "inferred") ||
		isUntrustedFactProvenance(f, p) || strings.TrimSpace(summ) == "" {
		return nil, "", "", false
	}
	return p, summ, extractFactHost(p, summ), true
}

// classedFact reads a verified fact as a clue (findingPowers).
func classedFact(f *db.Node, p map[string]any, summ, host string) (classedNode, bool) {
	outcome, _ := p["outcome"].(string)
	prov, _ := p["provenance"].(string)
	if !strings.EqualFold(strings.TrimSpace(outcome), "verified") || prov != factProvenanceRecorded && prov != factProvenanceOperator {
		return classedNode{}, false
	}
	power := cluePowerOf(summ)
	return classedNode{id: f.ID, host: host, power: power}, power != nil
}

// classedFinding returns the row of findingPowers a standing finding has, if any, and the
// class it counts as for the fixed rules, "" for none.
func classedFinding(fd *db.Node) (n classedNode, class string, ok bool) {
	var p map[string]any
	if isInactiveChainNode(fd) || json.Unmarshal(fd.Payload, &p) != nil {
		return n, "", false
	}
	if st, _ := p["status"].(string); st == "false_positive" || st == "duplicate" || st == "ignored" {
		return n, "", false
	}
	summ, _ := p["summary"].(string)
	vc, _ := p["vulnclass"].(string)
	n = classedNode{id: fd.ID, host: extractFindingHost(p, summ), power: findingPowerOf(vc, summ)}
	class = classifyFindingVulnClass(vc, summ)
	if class == "xss" && n.power != nil && n.power.class == headlessRenderClass {
		class = ""
	}
	return n, class, true
}

func chainHostLabel(host string) string {
	if host == "" {
		return "unknown_host"
	}
	return host
}

func stripNonConfirmedRCEMentions(low string) string {
	low = nonConfirmedRCEPrefixRe.ReplaceAllString(low, " ")
	low = nonConfirmedRCESuffixRe.ReplaceAllString(low, " ")
	return low
}

func classifyVulnText(low string) string {
	switch {
	case containsWord(low, "rce", "cmdi") || containsAny(low, "command injection", "command_injection", "code execution", "code_execution"):
		return "rce"
	case containsWord(low, "lfi") || containsAny(low, "path traversal", "path_traversal", "arbitrary file read", "file_read", "file read", "directory traversal", "directory_traversal"):
		return "file_read"
	case containsWord(low, "ssrf") || containsAny(low, "server-side request forgery", "server_side_request_forgery"):
		return "ssrf"
	case containsWord(low, "sqli") || containsAny(low, "sql injection", "sql_injection"):
		return "sqli"
	case containsWord(low, "xss") || containsAny(low, "cross-site scripting", "cross_site_scripting"):
		return "xss"
	case containsWord(low, "bola", "idor") || containsAny(low, "broken object", "broken_object"):
		return "bola"
	case containsAny(low, "upload", "unrestricted file", "unrestricted_file"):
		return "upload"
	default:
		return ""
	}
}

func classifyFindingVulnClass(vulnClass, summary string) string {
	vc := strings.ToLower(strings.TrimSpace(vulnClass))
	if vc != "" {
		if cls := classifyVulnText(stripNonConfirmedRCEMentions(vc)); cls != "" {
			return cls
		}
		if !genericVulnClasses[vc] {
			return ""
		}
	}
	return classifyVulnText(stripNonConfirmedRCEMentions(strings.ToLower(summary)))
}

// chainHistory is what earlier rounds did: the finished intents and the
// intent -> yielded fact/finding edges. The zero value means no history.
type chainHistory struct {
	intents  []*db.Node
	yieldsOf map[int64][]int64
}

// closedNegative reports whether a finished intent that carried the chain's ID
// ended negative: at least one fact with outcome negative, and no finding, no
// verified fact, and no work left to do (a blocked or incomplete fact, or a
// negative one that lists untested dimensions).
// Evidence newer than that intent, other than what it wrote itself, reopens the
// chain. A negative fact that only relays target text does not close anything:
// such text does not unlock a chain either.
// For an intent steered to the chain while it ran, all of this starts at that
// moment: the evidence is often newer than the intent, or its own, and what it
// concluded before was about something else.
func (h chainHistory) closedNegative(c UnlockedChain, facts, findings []*db.Node) bool {
	for _, in := range h.intents {
		if in == nil || in.State != "done" || !intentCarriesChain(in, c.ID) {
			continue
		}
		since, yields := in.ID, h.yieldsOf[in.ID]
		if after, ok := steeredSince(in, c.ID); ok {
			since = after
			yields = slices.DeleteFunc(slices.Clone(yields), func(id int64) bool { return id <= after })
		}
		if slices.ContainsFunc(c.EvidenceNodeIDs, func(id int64) bool { return id > since && !slices.Contains(yields, id) }) {
			continue
		}
		negative, other := false, false
		for _, n := range facts {
			if n == nil || !slices.Contains(yields, n.ID) || isInactiveChainNode(n) {
				continue
			}
			if capP, ok := isCapabilityNode(n); ok {
				if capP.Status == "held" && capP.Verified {
					other = true // it gained something verified
				}
				continue
			}
			var p map[string]any
			_ = json.Unmarshal(n.Payload, &p)
			outcome, _ := p["outcome"].(string)
			switch strings.ToLower(strings.TrimSpace(outcome)) {
			case "negative":
				negative = negative || !isUntrustedFactProvenance(n, p)
				// A negative that names what it did not test leaves that to do.
				scope, _ := p["observation_scope"].(map[string]any)
				untested, _ := scope["untested_dimensions"].([]any)
				other = other || len(untested) > 0
			case "verified", "blocked", "incomplete":
				other = true
			}
		}
		for _, n := range findings {
			if n == nil || !slices.Contains(yields, n.ID) || isInactiveChainNode(n) {
				continue
			}
			var p map[string]any
			_ = json.Unmarshal(n.Payload, &p)
			status, _ := p["status"].(string)
			other = other || !isDismissedFindingStatus(status)
		}
		if negative && !other {
			return true
		}
	}
	return false
}

// intentNamesChain reports whether the summary of an intent carries the chain ID
// as a whole: capability_bridge#1 is not in capability_bridge#12, nor the ID of
// a host in the one of a longer host name.
func intentNamesChain(in *db.Node, id string) bool {
	if in == nil || id == "" {
		return false
	}
	var p struct {
		Summary string `json:"summary"`
	}
	if json.Unmarshal(in.Payload, &p) != nil {
		return false
	}
	name := func(b byte) bool { return b == '-' || b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' }
	text := strings.ToLower(p.Summary)
	id = strings.ToLower(id)
	for from := 0; ; {
		i := strings.Index(text[from:], id)
		if i < 0 {
			return false
		}
		start, rest := from+i, text[from+i+len(id):]
		longer := rest != "" && (name(rest[0]) || len(rest) > 1 && (rest[0] == '.' || rest[0] == ':') && name(rest[1]))
		if !longer && (start == 0 || !name(text[start-1])) {
			return true
		}
		from = start + 1
	}
}

// capRef is a capability of the ledger with its node ID. host is set when the
// capability was read from a finding instead (projectedCapabilities).
type capRef struct {
	id   int64
	cap  capabilityPayload
	host string
}

func sameCapability(a, b capabilityPayload) bool {
	same := func(x, y string) bool { return strings.EqualFold(strings.TrimSpace(x), strings.TrimSpace(y)) }
	return same(a.Holder, b.Holder) && same(a.Verb, b.Verb) && same(a.Object, b.Object)
}

// capabilitySettled reports whether nothing is left to bridge toward r: the same
// capability is held, or was recorded as unreachable after it was required. The
// ledger only grows, so the required entry itself never changes.
func capabilitySettled(r capRef, held, closed []capRef) bool {
	return slices.ContainsFunc(held, func(h capRef) bool { return sameCapability(h.cap, r.cap) }) ||
		slices.ContainsFunc(closed, func(c capRef) bool { return c.id > r.id && sameCapability(c.cap, r.cap) })
}

// bridgeCandidates returns the held capabilities to offer for a required one, at
// most maxBridgeHeld: those that share the most words with what is required
// come first, then the newest. Words cannot tell that a signing key forges a
// session, so the entry lists candidates instead of choosing one, and always
// has the newest, which is what the last round gained.
func bridgeCandidates(required capabilityPayload, held []capRef) []capRef {
	words := func(ss ...string) []string {
		return strings.FieldsFunc(strings.ToLower(strings.Join(ss, " ")), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		})
	}
	want := words(required.Verb, required.Object, required.Precondition)
	score := func(c capRef) int {
		n := 0
		for _, w := range slices.Compact(slices.Sorted(slices.Values(words(c.cap.Verb, c.cap.Object)))) {
			if len(w) >= 3 && slices.Contains(want, w) {
				n++
			}
		}
		return n
	}
	var out []capRef
	for _, h := range held {
		if strings.TrimSpace(h.cap.Verb) != "" || strings.TrimSpace(h.cap.Object) != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil
	}
	newest := slices.MaxFunc(out, func(a, b capRef) int { return cmp.Compare(a.id, b.id) })
	slices.SortFunc(out, func(a, b capRef) int {
		return cmp.Or(cmp.Compare(score(b), score(a)), cmp.Compare(b.id, a.id))
	})
	if len(out) > maxBridgeHeld {
		out = out[:maxBridgeHeld]
		if !slices.ContainsFunc(out, func(c capRef) bool { return c.id == newest.id }) {
			out[maxBridgeHeld-1] = newest
		}
	}
	return out
}

// intentSeeksCapability reports whether an active intent already goes for the
// required capability: its gains name it, or its summary does, on that host or
// on none. A one-word verb ("read") is in too many summaries to mean anything
// alone, so it counts only together with the object.
func intentSeeksCapability(in *db.Node, r capRef, host string) bool {
	if isInactiveChainNode(in) {
		return false
	}
	var p struct {
		Summary string            `json:"summary"`
		Gains   []json.RawMessage `json:"gains"`
	}
	if json.Unmarshal(in.Payload, &p) != nil {
		return false
	}
	for _, g := range p.Gains {
		if pid(g) == r.id {
			return true
		}
		var c capabilityPayload
		if json.Unmarshal(g, &c) == nil && c.Verb != "" {
			c.Holder = r.cap.Holder
			if sameCapability(c, r.cap) {
				return true
			}
		}
	}
	text := strings.ToLower(p.Summary)
	if h := extractFirstHost(text); host != "" && h != "" && !strings.Contains(text, host) {
		return false
	}
	spaced := func(s string) string {
		return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", " ")
	}
	text = spaced(text)
	verb, object := spaced(r.cap.Verb), spaced(r.cap.Object)
	if verb == "" || isAlphaNumWord(verb) && object != "" {
		return (verb == "" || containsWord(text, verb)) && containsWord(text, object)
	}
	return containsWord(text, verb)
}

// perceiveUnlockedChains deterministically evaluates precondition -> unlocked
// next-hop rules over the current exploration graph. It never inspects or emits
// plaintext passwords, and suppresses chains already covered by open intents or
// closed by a finished one (chainHistory).
func perceiveUnlockedChains(facts, findings, openIntents []*db.Node, creds []map[string]any, history chainHistory) []UnlockedChain {
	// 1. Credential metadata only (domain + distinct usernames; never touch password).
	usersByHost := map[string]map[string]bool{}
	for _, c := range creds {
		dom, _ := c["domain"].(string)
		usr, _ := c["username"].(string)
		h := normalizeChainHost(dom)
		usr = strings.TrimSpace(usr)
		if h == "" || usr == "" {
			continue
		}
		if usersByHost[h] == nil {
			usersByHost[h] = map[string]bool{}
		}
		usersByHost[h][usr] = true
	}
	multiAccountHosts := map[string]int{}
	for h, us := range usersByHost {
		if len(us) >= 2 {
			multiAccountHosts[h] = len(us)
		}
	}

	// Findings, and clues proven by a fact, whose class usually gives a capability.
	var classed []classedNode

	// 2. Capabilities (verified held vs open required) and non-negative observed surfaces.
	var heldCaps, reqCaps, closedCaps []capRef
	surfaceHosts := map[string]map[string][]int64{} // surfaceKind -> host ("" when hostless) -> factIDs
	addSurface := func(kind, host string, id int64) {
		if surfaceHosts[kind] == nil {
			surfaceHosts[kind] = map[string][]int64{}
		}
		if len(surfaceHosts[kind][host]) < 3 {
			surfaceHosts[kind][host] = append(surfaceHosts[kind][host], id)
		}
	}

	for _, f := range facts {
		if isInactiveChainNode(f) {
			continue
		}
		if capP, ok := isCapabilityNode(f); ok {
			switch capP.Status {
			case "held":
				if capP.Verified {
					heldCaps = append(heldCaps, capRef{id: f.ID, cap: capP})
				}
			case "required":
				reqCaps = append(reqCaps, capRef{id: f.ID, cap: capP})
			case "closed":
				closedCaps = append(closedCaps, capRef{id: f.ID, cap: capP})
			}
			continue
		}
		p, summ, host, ok := observedFact(f)
		if !ok {
			continue
		}
		low := strings.ToLower(summ)
		if n, ok := classedFact(f, p, summ, host); ok {
			classed = append(classed, n)
		}
		if containsAny(low, "/api/", "order_id", "user_id", "account_id", "invoice", "object id", "graphql", "/v1/", "/v2/") {
			addSurface("api_objects", host, f.ID)
		}
		if containsAny(low, "admin", "staff", "moderator", "privileged", "session cookie", "csrf") {
			addSurface("auth_admin", host, f.ID)
		}
		if containsWord(low, "rag", "llm", "mcp", "chatbot") || containsAny(low, "/v1/chat", "tools/list", "embeddings", "prompt injection", "system prompt", "chat completion", "language model", "ai assistant", "copilot") {
			addSurface("ai_llm_mcp", host, f.ID)
		}
		if containsAny(low, "upload", "multipart/form-data", "avatar", "attachment") {
			addSurface("upload", host, f.ID)
		}
	}

	// 3. Confirmed actionable findings indexed by normalized vuln class + host.
	// Keep hostless findings under "" instead of collapsing into "*" so an RCE
	// with no host never suppresses chains on unrelated hosts.
	vulnHosts := map[string]map[string][]int64{} // class -> host ("" when hostless) -> findingIDs
	addVuln := func(cls, host string, id int64) {
		if cls == "" {
			return
		}
		if vulnHosts[cls] == nil {
			vulnHosts[cls] = map[string][]int64{}
		}
		if len(vulnHosts[cls][host]) < 3 {
			vulnHosts[cls][host] = append(vulnHosts[cls][host], id)
		}
	}
	for _, fd := range findings {
		n, cls, ok := classedFinding(fd)
		if !ok {
			continue
		}
		addVuln(cls, n.host, fd.ID)
		if n.power != nil {
			classed = append(classed, n)
		}
	}
	hasRCEOnHost := func(host string) bool {
		if host == "" {
			return false
		}
		return len(vulnHosts["rce"][host]) > 0
	}

	// Build normalized open-intent text list to suppress already-queued chains.
	openTexts := make([]string, 0, len(openIntents))
	for _, in := range openIntents {
		if isInactiveChainNode(in) {
			continue
		}
		var p map[string]any
		if json.Unmarshal(in.Payload, &p) == nil {
			if s, _ := p["summary"].(string); s != "" {
				openTexts = append(openTexts, strings.ToLower(s))
			}
		}
	}
	isAlreadyOpen := func(host string, keywords ...string) bool {
		for _, txt := range openTexts {
			if host != "" && host != "*" && !strings.Contains(txt, host) {
				continue
			}
			for _, kw := range keywords {
				kw = strings.ToLower(strings.TrimSpace(kw))
				if kw == "" {
					continue
				}
				if isAlphaNumWord(kw) {
					if containsWord(txt, kw) {
						return true
					}
					continue
				}
				if strings.Contains(txt, kw) {
					return true
				}
			}
		}
		return false
	}

	// A verified grant says more than the class of a finding, and a capability
	// closed since the finding says that the class did not hold its promise.
	settledOn := func(verb, host string, since int64) bool {
		on := func(c capRef) bool {
			h := c.hostName()
			return capabilityKind(c.cap.Verb) == verb && (h == "" || host == "" || h == host)
		}
		return slices.ContainsFunc(heldCaps, on) || slices.ContainsFunc(closedCaps, func(c capRef) bool { return c.id > since && on(c) })
	}
	granted := func(verb string, n classedNode) bool { return settledOn(verb, n.host, n.id) }

	var chains []UnlockedChain

	// Rule 1: Capability path, or bridge when no path is known (verified held
	// capabilities + an open required one).
	onPath := map[int64]bool{}    // findings that granted the start of a path
	projected := map[int64]bool{} // findings a path starts from without a grant
	for _, r := range reqCaps {
		if strings.TrimSpace(r.cap.Verb) == "" && strings.TrimSpace(r.cap.Object) == "" {
			continue
		}
		if capabilitySettled(r, heldCaps, closedCaps) {
			continue
		}
		closed := func(id string, evidence []int64) bool {
			return history.closedNegative(UnlockedChain{ID: id, EvidenceNodeIDs: evidence}, facts, findings)
		}
		start, path := capabilityPath(r, heldCaps, closed)
		if len(path) > 0 {
			for _, id := range start.cap.ProvingIDs {
				onPath[id] = true
			}
			c := capabilityPathChain(r, start, path)
			if !slices.ContainsFunc(openIntents, func(in *db.Node) bool { return intentSeeksCapability(in, r, c.Host) }) {
				chains = append(chains, c)
			}
			continue
		}
		// Nothing held leads there: what the findings usually give may. The bridge
		// below is still offered, since it speaks of what is held.
		want := capabilityKind(r.cap.Verb)
		if settledOn(want, capabilityHost(r.cap), r.id) {
			// that kind of power is held there already
		} else if from, path := capabilityPath(r, projectedCapabilities(classed, want, granted), closed); len(path) > 0 {
			node := classed[slices.IndexFunc(classed, func(n classedNode) bool { return n.id == from.id })]
			projected[node.id] = true
			c := projectedPathChain(r, node, path)
			if !slices.ContainsFunc(openIntents, func(in *db.Node) bool { return intentSeeksCapability(in, r, c.Host) }) {
				chains = append(chains, c)
			}
		} else if start, path := scopedCapabilityPath(r, heldCaps, closed); len(path) > 0 {
			c := capabilityPathChain(r, start, path)
			c.Priority = 94 // after what is held on the host itself
			if !slices.ContainsFunc(openIntents, func(in *db.Node) bool { return intentSeeksCapability(in, r, c.Host) }) {
				chains = append(chains, c)
			}
		}
		held := bridgeCandidates(r.cap, heldCaps)
		if len(held) == 0 {
			continue
		}
		capHost := extractFirstHost(r.cap.Object + " " + r.cap.Evidence)
		if capHost == "" {
			capHost = extractFirstHost(held[0].cap.Object + " " + held[0].cap.Evidence)
		}
		if slices.ContainsFunc(openIntents, func(in *db.Node) bool { return intentSeeksCapability(in, r, capHost) }) {
			continue
		}
		c := UnlockedChain{
			ID:       fmt.Sprintf("capability_bridge#%d", r.id),
			RuleID:   "capability_bridge",
			Priority: 95,
			Host:     capHost,
		}
		var names []string
		for _, h := range held {
			names = append(names, fmt.Sprintf("%q on %q", h.cap.Verb, h.cap.Object))
			c.Preconditions = append(c.Preconditions, fmt.Sprintf("held_verified(%s:%s:%s)", h.cap.Holder, h.cap.Verb, h.cap.Object))
			c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, h.id)
		}
		c.Preconditions = append(c.Preconditions, fmt.Sprintf("required(%s:%s:%s)", r.cap.Holder, r.cap.Verb, r.cap.Object))
		c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, r.id)
		c.NextAction = fmt.Sprintf("chain the held capability that fits (%s) toward required capability %q on %q", strings.Join(names, "; "), r.cap.Verb, r.cap.Object)
		chains = append(chains, c)
	}

	// Rule 2: LFI / arbitrary file read -> config/secret extraction -> session forge or RCE.
	for host, ids := range vulnHosts["file_read"] {
		if hasRCEOnHost(host) || isAlreadyOpen(host, ".env", "secret_key", "environ", "session forge") {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "lfi_to_secret_or_rce",
			Priority:        90,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(file_read, %s)", chainHostLabel(host))},
			NextAction:      "chain file read to inspect app config, signing secrets (.env, framework SECRET_KEY, /proc/self/environ) and test session forgery or RCE; save the source files it gives in a directory of their own and ingest that (ingest_source_surface)",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 3: SSRF -> internal service / metadata pivot within declared scope.
	for host, ids := range vulnHosts["ssrf"] {
		if hasRCEOnHost(host) || isAlreadyOpen(host, "metadata", "internal port", "ssrf pivot") {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "ssrf_to_internal_pivot",
			Priority:        88,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(ssrf, %s)", chainHostLabel(host))},
			NextAction:      "chain SSRF to enumerate authorized internal services, local admin APIs, or cloud metadata endpoints reachable from the target",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 4: SQLi -> credential extraction, auth bypass, or file/RCE escalation.
	for host, ids := range vulnHosts["sqli"] {
		if hasRCEOnHost(host) || isAlreadyOpen(host, "sqli escalate", "dump credential", "auth bypass") {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "sqli_to_auth_or_exec",
			Priority:        86,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(sqli, %s)", chainHostLabel(host))},
			NextAction:      "chain confirmed SQLi to test authentication bypass, privileged token/hash extraction, or database file read/write escalation",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 5: Multi-account + API object surface -> Producer->Consumer BOLA/IDOR matrix.
	for host, acctCount := range multiAccountHosts {
		if len(vulnHosts["bola"][host]) > 0 || isAlreadyOpen(host, "bola", "idor", "diff_identity", "object_flow") {
			continue
		}
		ids := surfaceHosts["api_objects"][host]
		if len(ids) == 0 {
			ids = surfaceHosts["api_objects"][""]
		}
		if len(ids) == 0 {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "multi_account_bola_matrix",
			Priority:        84,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("multi_account(%s, count=%d)", host, acctCount), fmt.Sprintf("surface(api_objects, %s)", host)},
			NextAction:      "run cross-identity BOLA/IDOR checks: harvest object IDs created by actor A and replay object routes under actor B and anon with AuthMatrix, verifying with diff_identity",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 6: XSS + auth/admin surface -> session / privileged action escalation.
	for host, ids := range vulnHosts["xss"] {
		if isAlreadyOpen(host, "account takeover", "session hijack", "csrf chain") {
			continue
		}
		hasAuthSurface := len(surfaceHosts["auth_admin"][""]) > 0
		if host != "" && len(surfaceHosts["auth_admin"][host]) > 0 {
			hasAuthSurface = true
		}
		if !hasAuthSurface {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "xss_to_privileged_action",
			Priority:        80,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(xss, %s)", chainHostLabel(host)), fmt.Sprintf("surface(auth_admin, %s)", chainHostLabel(host))},
			NextAction:      "chain XSS with authenticated/admin actions (CSRF token read, email/password change, or admin state mutation) to prove account takeover impact",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 7: Upload vulnerability -> execution / polyglot / stored XSS.
	for host, ids := range vulnHosts["upload"] {
		if hasRCEOnHost(host) || isAlreadyOpen(host, "polyglot", "webshell", "stored xss") {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "upload_to_exec_or_xss",
			Priority:        78,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(upload, %s)", chainHostLabel(host))},
			NextAction:      "chain file upload to test extension/MIME bypass, path traversal in filename, SVG/HTML stored XSS, or server-side execution",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 8: AI / LLM / RAG / MCP surface observed -> indirect prompt injection + OOB proof.
	for host, ids := range surfaceHosts["ai_llm_mcp"] {
		if isAlreadyOpen(host, "prompt injection", "mcp", "rag", "ai_surface") {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "ai_surface_oob_chain",
			Priority:        75,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("surface(ai_llm_mcp, %s)", chainHostLabel(host))},
			NextAction:      "test AI/RAG/MCP surface for indirect prompt injection, cross-tenant RAG isolation, MCP tool authorization, and deterministic OOB exfil via dnslog",
			EvidenceNodeIDs: ids,
		})
	}

	chains = append(chains, adPathLeads(facts, findings, history)...)

	// Tables: one lead per finding class without a rule above, then the pairs.
	chains = append(chains, findingLeads(classed, projected, func(n classedNode) bool {
		return hasRCEOnHost(n.host) || slices.ContainsFunc(n.power.verbs, func(verb string) bool { return granted(verb, n) }) ||
			slices.ContainsFunc(openTexts, func(txt string) bool {
				return (n.host == "" || strings.Contains(txt, n.host)) && n.power.vc.MatchString(classWordsReplacer.Replace(txt))
			})
	})...)
	chains = append(chains, pairLeads(classed, func(p findingPair, host string, since int64) bool {
		return p.to != "act_as_admin" && hasRCEOnHost(host) || p.to != "" && settledOn(p.to, host, since)
	})...)
	chains = append(chains, cloudPathLeads(facts, findings, history)...)

	for i := range chains {
		if chains[i].ID == "" {
			chains[i].ID = chains[i].RuleID + "@" + chainHostLabel(chains[i].Host)
		}
	}
	chains = slices.DeleteFunc(chains, func(c UnlockedChain) bool {
		// The path says more than the rule of the finding class it starts from.
		if !c.pair && len(c.EvidenceNodeIDs) > 0 && !slices.ContainsFunc(c.EvidenceNodeIDs, func(id int64) bool {
			return !onPath[id] || !slices.ContainsFunc(findings, func(n *db.Node) bool { return n != nil && n.ID == id })
		}) {
			return true
		}
		return slices.ContainsFunc(openIntents, func(in *db.Node) bool {
			return !isInactiveChainNode(in) && intentCarriesChain(in, c.ID)
		}) || history.closedNegative(c, facts, findings)
	})

	sort.Slice(chains, func(i, j int) bool {
		if chains[i].Priority != chains[j].Priority {
			return chains[i].Priority > chains[j].Priority
		}
		if chains[i].RuleID != chains[j].RuleID {
			return chains[i].RuleID < chains[j].RuleID
		}
		if chains[i].Host != chains[j].Host {
			return chains[i].Host < chains[j].Host
		}
		return chains[i].NextAction < chains[j].NextAction
	})
	if len(chains) > maxUnlockedChains {
		// capability_path sits at the top of the order, one entry per open
		// required capability, so a graph with many of them fills the window and
		// drops every finding-derived chain. The window was raised to ten so
		// those entries would not push the others out, so a path may take at most
		// its share and the rest keeps its place.
		others := 0
		for _, c := range chains {
			if c.RuleID != chainRuleCapabilityPath {
				others++
			}
		}
		pathShare := maxUnlockedChains - min(others, maxUnlockedChains-maxUnlockedChainPaths)
		kept := make([]UnlockedChain, 0, maxUnlockedChains)
		paths := 0
		for _, c := range chains {
			if c.RuleID == chainRuleCapabilityPath {
				if paths >= pathShare {
					continue
				}
				paths++
			}
			kept = append(kept, c)
		}
		if len(kept) > maxUnlockedChains {
			kept = kept[:maxUnlockedChains]
		}
		chains = kept
	}
	return chains
}

// openBlindspotHosts collects hosts that still carry unresolved observation
// blindspots (non-empty observation_scope.untested_dimensions or an unscoped
// negative warning). It operates only on active observation facts.
func openBlindspotHosts(facts []*db.Node) (map[string]bool, bool) {
	hosts := map[string]bool{}
	hasHostless := false
	if len(facts) == 0 {
		return hosts, false
	}

	activeObs := make([]*db.Node, 0, len(facts))
	factPayloadByID := make(map[int64]map[string]any, len(facts))
	for _, f := range facts {
		if isInactiveChainNode(f) {
			continue
		}
		if _, ok := isCapabilityNode(f); ok {
			continue
		}
		var p map[string]any
		if json.Unmarshal(f.Payload, &p) != nil {
			continue
		}
		if isNonObservationFact(f, p) {
			continue
		}
		activeObs = append(activeObs, f)
		factPayloadByID[f.ID] = p
	}
	if len(activeObs) == 0 {
		return hosts, false
	}

	// Ensure newest-first order for collectObservationBlindspotsFromNodes so
	// newer verified scopes supersede older untested dimensions reliably.
	sort.Slice(activeObs, func(i, j int) bool { return activeObs[i].ID > activeObs[j].ID })

	recordHost := func(h string) {
		if h != "" {
			hosts[h] = true
		} else {
			hasHostless = true
		}
	}

	items, _ := collectObservationBlindspotsFromNodes(activeObs, len(activeObs))
	for _, b := range items {
		h := normalizeChainHost(b.Host)
		if h == "" {
			if p := factPayloadByID[b.FactID]; p != nil {
				summ, _ := p["summary"].(string)
				h = extractFactHost(p, summ)
			}
		}
		recordHost(h)
	}

	// Track verified host+path observations so a later verified check on the
	// same endpoint supersedes an older unscoped negative on that endpoint.
	verifiedHostPaths := map[string]bool{}
	for _, f := range activeObs {
		p := factPayloadByID[f.ID]
		outcome, scope := decodePayloadScope(f.Payload)
		validOut := validFactOutcome(outcome)
		summ, _ := p["summary"].(string)
		h := ""
		if scope != nil && scope.Host != "" {
			h = normalizeChainHost(scope.Host)
		}
		if h == "" {
			h = extractFactHost(p, summ)
		}
		if validOut == "verified" && scope != nil && h != "" && strings.TrimSpace(scope.Path) != "" {
			verifiedHostPaths[h+"\x00"+strings.TrimSpace(scope.Path)] = true
			continue
		}
		scopeWarn, _ := p["scope_warning"].(string)
		explicitUnscoped := strings.HasPrefix(strings.ToLower(strings.TrimSpace(scopeWarn)), "unscoped_negative")
		computedUnscoped := strings.HasPrefix(factScopeWarning(validOut, scope), "unscoped_negative")
		if !explicitUnscoped && !computedUnscoped {
			continue
		}
		if scope != nil && h != "" && strings.TrimSpace(scope.Path) != "" && verifiedHostPaths[h+"\x00"+strings.TrimSpace(scope.Path)] {
			continue
		}
		recordHost(h)
	}
	return hosts, hasHostless
}

// detectInfoGainStagnation extends text-repeat stagnation (detectStagnation):
//  1. A repeated direction (>=3 runs) emits action="pivot" unless, since its
//     first attempt, there is a finding, a verified held capability, or a
//     fact recorded with outcome "verified" about the direction's own host.
//     No other fact counts here: workers record observations on nearly every
//     intent, and counting them would silence the warning detectStagnation
//     gives. A multi-step blind probe keeps going by recording its confirmed
//     steps as "verified" with the URL it probes.
//  2. A host whose last >=8 finished intents brought nothing at all (no
//     finding, no verified held capability, no observed positive fact about
//     that host) emits action="pivot_surface" when unlocked chains or open
//     observation blindspots remain on that host, skips if open/running intents
//     remain on that host, and emits action="verify_or_close" only when none of
//     those remain.
//
// MAPTA (arXiv:2508.20816) is the reason to stop early at all: it reports that
// failed attempts cost several times more than successful ones. Its own stop
// rule is a budget (about 40 tool calls per challenge), not this one.
type stagnationOverviewContext struct {
	UnlockedChains []UnlockedChain
	ActiveIntents  []*db.Node
	// ViewIncomplete is true when authoritative active-intent or graph queries
	// failed or were truncated, so verify_or_close must never be emitted.
	ViewIncomplete bool
}

func detectInfoGainStagnation(done, facts, findings []*db.Node) []map[string]any {
	return detectInfoGainStagnationWithOptions(done, facts, findings, stagnationOverviewContext{})
}

func detectInfoGainStagnationWithContext(done, facts, findings []*db.Node, unlockedChains []UnlockedChain, activeIntents []*db.Node) []map[string]any {
	return detectInfoGainStagnationWithOptions(done, facts, findings, stagnationOverviewContext{
		UnlockedChains: unlockedChains,
		ActiveIntents:  activeIntents,
	})
}

func detectInfoGainStagnationWithOptions(done, facts, findings []*db.Node, ctx stagnationOverviewContext) []map[string]any {
	// Identify all positive information-gain node IDs and their target host (if any).
	type gainPoint struct {
		id       int64
		host     string
		fact     bool // a plain fact, not a finding or a capability
		verified bool // the worker recorded the fact with outcome "verified"
	}
	var gains []gainPoint
	for _, fd := range findings {
		if isInactiveChainNode(fd) {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(fd.Payload, &p)
		if st, _ := p["status"].(string); st == "false_positive" || st == "duplicate" || st == "ignored" {
			continue
		}
		summ, _ := p["summary"].(string)
		gains = append(gains, gainPoint{id: fd.ID, host: extractFindingHost(p, summ)})
	}
	for _, f := range facts {
		if isInactiveChainNode(f) {
			continue
		}
		if capP, ok := isCapabilityNode(f); ok {
			if capP.Status == "held" && capP.Verified {
				gains = append(gains, gainPoint{id: f.ID, host: extractFirstHost(capP.Object + " " + capP.Evidence)})
			}
			continue
		}
		var p map[string]any
		if json.Unmarshal(f.Payload, &p) != nil {
			continue
		}
		if isNonObservationFact(f, p) {
			continue
		}
		outcome, _ := p["outcome"].(string)
		outcome = strings.TrimSpace(outcome)
		if isNonPositiveFactOutcome(outcome) {
			continue
		}
		// Only count observed/confirmed positive facts (not speculative inferences).
		if conf, _ := p["confidence"].(string); strings.EqualFold(strings.TrimSpace(conf), "inferred") {
			continue
		}
		// Skip uncorroborated target_response and dnslog receipts so external
		// target-controlled payloads never reset stagnation warnings.
		if isUntrustedFactProvenance(f, p) {
			continue
		}
		summ, _ := p["summary"].(string)
		gains = append(gains, gainPoint{id: f.ID, host: extractFactHost(p, summ), fact: true, verified: strings.EqualFold(outcome, "verified")})
	}

	// hasGainAfter reports a gain recorded after sinceID. A finding or a
	// verified capability with no host in its text counts for every host, as
	// any finding does for detectStagnation. A plain fact must name the same
	// host so hostless observations cannot silently disarm host stagnation;
	// with strict set, it must also carry outcome "verified".
	hasGainAfter := func(sinceID int64, host string, strict bool) bool {
		for _, g := range gains {
			if g.id <= sinceID {
				continue
			}
			if g.fact {
				if host == "" || g.host != host {
					continue
				}
				if strict && !g.verified {
					continue
				}
				return true
			}
			if host == "" || g.host == "" || g.host == host {
				return true
			}
		}
		return false
	}

	// 1. Direction-level repeat check (compatible with detectStagnation, now
	//    aware of verified positive facts so active blind probes aren't cut).
	type dirAcc struct {
		firstID int64
		repeats int
		summary string
		host    string
	}
	dirs := map[string]*dirAcc{}
	var dirOrder []string
	type doneEntry struct {
		id      int64
		summary string
		host    string
	}
	doneChrono := make([]doneEntry, 0, len(done))
	for _, n := range done {
		if isInactiveChainNode(n) {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summ, _ := p["summary"].(string)
		if strings.TrimSpace(summ) == "" || p["branch_winner_id"] != nil {
			continue // a decided tournament repeats one summary and is no failure
		}
		h := extractIntentHost(p, summ)
		doneChrono = append(doneChrono, doneEntry{id: n.ID, summary: summ, host: h})
		fp := normalizeDirection(summ)
		if fp == "" {
			continue
		}
		d, ok := dirs[fp]
		if !ok {
			d = &dirAcc{firstID: n.ID, summary: summ, host: h}
			dirs[fp] = d
			dirOrder = append(dirOrder, fp)
		}
		if n.ID < d.firstID {
			d.firstID = n.ID
			d.summary = summ
			d.host = h
		}
		d.repeats++
	}

	var out []map[string]any
	flaggedHosts := map[string]bool{}
	for _, fp := range dirOrder {
		d := dirs[fp]
		if d.repeats < stagnationMinRepeats {
			continue
		}
		if hasGainAfter(d.firstID, d.host, true) {
			continue
		}
		out = append(out, map[string]any{
			"direction": d.summary,
			"repeats":   d.repeats,
			"since":     d.firstID,
			"action":    "pivot",
		})
		if d.host != "" {
			flaggedHosts[d.host] = true
		}
		if len(out) >= 3 {
			break
		}
	}

	// Collect per-host context that blocks premature verify_or_close.
	blindspotHosts, hasHostlessBlindspot := openBlindspotHosts(facts)
	chainHosts := map[string]bool{}
	hasHostlessChain := false
	for _, c := range ctx.UnlockedChains {
		h := ""
		if c.Host != "*" {
			h = normalizeChainHost(c.Host)
		}
		if h != "" {
			chainHosts[h] = true
		} else if !c.assumed {
			// A lead that only assumes a power on an unknown host is no reason to
			// keep every host open.
			hasHostlessChain = true
		}
	}
	activeIntentHosts := map[string]bool{}
	hasHostlessActiveIntent := false
	for _, in := range ctx.ActiveIntents {
		if isInactiveChainNode(in) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(in.State)) {
		case "open", "running", "paused":
		default:
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(in.Payload, &p)
		summ, _ := p["summary"].(string)
		if h := extractIntentHost(p, summ); h != "" {
			activeIntentHosts[h] = true
		} else {
			hasHostlessActiveIntent = true
		}
	}

	// 2. Host-level consecutive zero-gain budget check (oldest -> newest).
	sort.Slice(doneChrono, func(i, j int) bool { return doneChrono[i].id < doneChrono[j].id })
	byHost := map[string][]doneEntry{}
	for _, e := range doneChrono {
		if e.host == "" {
			continue
		}
		byHost[e.host] = append(byHost[e.host], e)
	}
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		if len(out) >= stagnationMaxEntries || flaggedHosts[h] {
			continue
		}
		entries := byHost[h]
		if len(entries) < hostZeroGainMinRuns {
			continue
		}
		// Count trailing finished intents on host with zero positive info gain since their start.
		streak := 0
		var sinceID int64
		for i := len(entries) - 1; i >= 0; i-- {
			if hasGainAfter(entries[i].id, h, false) {
				break
			}
			streak++
			sinceID = entries[i].id
		}
		if streak < hostZeroGainMinRuns {
			continue
		}
		hasChains := chainHosts[h] || hasHostlessChain
		hasBlindspots := blindspotHosts[h] || hasHostlessBlindspot
		switch {
		case hasChains || hasBlindspots:
			out = append(out, map[string]any{
				"host":                  h,
				"consecutive_zero_gain": streak,
				"since":                 sinceID,
				"action":                "pivot_surface",
			})
		case activeIntentHosts[h] || hasHostlessActiveIntent || ctx.ViewIncomplete:
			// Active (open/running/paused) intents remain on this host or with an
			// ambiguous host, or the authoritative overview state is incomplete or
			// truncated; never emit verify_or_close.
			continue
		default:
			out = append(out, map[string]any{
				"host":                  h,
				"consecutive_zero_gain": streak,
				"since":                 sinceID,
				"action":                "verify_or_close",
			})
		}
	}

	return out
}

func stagnationWarningInstruction(entries []map[string]any) string {
	hasVerifyOrClose := false
	for _, e := range entries {
		if act, _ := e["action"].(string); act == "verify_or_close" {
			hasVerifyOrClose = true
			break
		}
	}
	if hasVerifyOrClose {
		return "for action=pivot or action=pivot_surface, do NOT re-dispatch the same approach: pivot to an unlocked chain, an untested observation blindspot (role/method/surface), or a materially different vulnerability class; only for action=verify_or_close (where no unlocked chains, open observation blindspots, or active intents remain on that host) consider judging or closing the goal on existing evidence"
	}
	return "these repeated directions or host streaks brought no qualifying information gain: do NOT re-dispatch the same approach; pivot to an unlocked chain, an untested observation blindspot (role/method/surface), or a materially different vulnerability class"
}

func normalizeChainHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	}
	if u, err := url.Parse("http://" + raw); err == nil && u.Hostname() != "" {
		return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	if ip := net.ParseIP(raw); ip != nil {
		return strings.ToLower(ip.String())
	}
	return strings.ToLower(strings.TrimSuffix(raw, "."))
}

func extractFactHost(p map[string]any, summ string) string {
	if h := extractFirstHost(summ); h != "" {
		return h
	}
	if p == nil {
		return ""
	}
	if scopeMap, ok := p["observation_scope"].(map[string]any); ok {
		if raw, _ := scopeMap["host"].(string); raw != "" {
			if h := normalizeChainHost(raw); h != "" {
				return h
			}
		}
	}
	for _, key := range []string{"host", "domain", "url"} {
		if raw, _ := p[key].(string); raw != "" {
			if h := normalizeChainHost(raw); h != "" {
				return h
			}
		}
	}
	return ""
}

func extractFindingHost(p map[string]any, summ string) string {
	if h := extractFirstHost(summ); h != "" {
		return h
	}
	if p == nil {
		return ""
	}
	for _, key := range []string{"host", "asset_host", "target_host", "domain", "url"} {
		if raw, _ := p[key].(string); raw != "" {
			if h := normalizeChainHost(raw); h != "" {
				return h
			}
		}
	}
	if scopeMap, ok := p["observation_scope"].(map[string]any); ok {
		if raw, _ := scopeMap["host"].(string); raw != "" {
			if h := normalizeChainHost(raw); h != "" {
				return h
			}
		}
	}
	if assetMap, ok := p["asset"].(map[string]any); ok {
		if h := extractHostFromAssetMap(assetMap); h != "" {
			return h
		}
	}
	if assets, ok := p["assets"].([]any); ok {
		for _, item := range assets {
			switch v := item.(type) {
			case string:
				if h := normalizeChainHost(v); h != "" {
					return h
				}
			case map[string]any:
				if h := extractHostFromAssetMap(v); h != "" {
					return h
				}
			}
		}
	}
	if name, _ := p["name"].(string); name != "" {
		if h := extractFirstHost(name); h != "" {
			return h
		}
	}
	return ""
}

func extractHostFromAssetMap(m map[string]any) string {
	for _, key := range []string{"host", "domain", "url", "ip"} {
		if raw, _ := m[key].(string); raw != "" {
			if h := normalizeChainHost(raw); h != "" {
				return h
			}
		}
	}
	return ""
}

func extractIntentHost(p map[string]any, summ string) string {
	if h := extractFirstHost(summ); h != "" {
		return h
	}
	return extractFactHost(p, "")
}

func trimHostToken(tok string) string {
	tok = strings.Trim(tok, ".,;:'\"(){}")
	if strings.HasPrefix(tok, "[") {
		if closeIdx := strings.IndexByte(tok, ']'); closeIdx > 1 && net.ParseIP(tok[1:closeIdx]) != nil {
			return tok
		}
		tok = strings.Trim(tok, "[]")
	} else {
		tok = strings.TrimRight(tok, "]")
	}
	return tok
}

func parseSchemelessHostToken(tok string) string {
	if tok == "" || strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, ".") || strings.Contains(tok, "://") {
		return ""
	}
	authority := tok
	hasPath := false
	if cut := strings.IndexAny(tok, "/?#"); cut >= 0 {
		authority = tok[:cut]
		hasPath = tok[cut] == '/'
	}
	if authority == "" || strings.Contains(authority, "@") || strings.ContainsAny(authority, " \t\r\n\\=;'\"") {
		return ""
	}

	// Bracketed IPv6 literal with optional :port.
	if strings.HasPrefix(authority, "[") {
		if host, port, err := net.SplitHostPort(authority); err == nil {
			if net.ParseIP(host) != nil && isValidScopePort(port) {
				return strings.ToLower(host)
			}
			return ""
		}
		if strings.HasSuffix(authority, "]") {
			inner := authority[1 : len(authority)-1]
			if net.ParseIP(inner) != nil {
				return strings.ToLower(inner)
			}
		}
		return ""
	}

	host := authority
	hasPort := false
	if colons := strings.Count(authority, ":"); colons == 1 {
		h, port, err := net.SplitHostPort(authority)
		if err != nil || !isValidScopePort(port) {
			return ""
		}
		host = h
		hasPort = true
	} else if colons > 1 {
		// Bare IPv6 address.
		if net.ParseIP(authority) != nil {
			return strings.ToLower(authority)
		}
		return ""
	}

	low := strings.ToLower(strings.TrimSuffix(host, "."))
	if low == "" {
		return ""
	}
	if low == "localhost" {
		return "localhost"
	}
	if strings.Count(low, ".") == 3 && net.ParseIP(low) != nil {
		return low
	}
	if !strings.Contains(low, ".") {
		// Allow single-label container/service hostnames only when anchored by both
		// an explicit port and a path (e.g. target:3000/login), avoiding key:value
		// pairs like status:200 or port:8080.
		if hasPort && hasPath && isValidDNSLabel(low) {
			return low
		}
		return ""
	}

	labels := strings.Split(low, ".")
	if len(labels) < 2 {
		return ""
	}
	hasAlpha := false
	for _, lbl := range labels {
		if !isValidDNSLabel(lbl) {
			return ""
		}
		for i := 0; i < len(lbl); i++ {
			if lbl[i] >= 'a' && lbl[i] <= 'z' {
				hasAlpha = true
				break
			}
		}
	}
	if !hasAlpha {
		return ""
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return ""
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return ""
		}
	}
	if nonHostFileExtensions[tld] {
		return ""
	}
	return low
}

func isValidDNSLabel(lbl string) bool {
	if lbl == "" || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
		return false
	}
	for i := 0; i < len(lbl); i++ {
		c := lbl[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func extractFirstHost(text string) string {
	fields := strings.Fields(text)
	// First pass: prefer explicit URLs with a scheme.
	for _, raw := range fields {
		tok := trimHostToken(raw)
		if strings.Contains(tok, "://") {
			if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
				return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			}
		}
	}
	// Second pass: fall back to scheme-less hostnames/IPs (e.g. api.example.test/v1 or 10.0.0.5:8080).
	for _, raw := range fields {
		tok := trimHostToken(raw)
		if h := parseSchemelessHostToken(tok); h != "" {
			return h
		}
	}
	return ""
}

func isAlphaNumWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')) {
			return false
		}
	}
	return true
}

// containsWord reports whether one of words stands in haystack as a whole
// word, or as its plural in "s": "rce" is in "pre-auth rce" and not in
// "resource", "rag" is not in "storage" or "ragged", "llm" is in "two llms".
// haystack and words are lower case.
func containsWord(haystack string, words ...string) bool {
	alnum := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' }
	for _, w := range words {
		if w == "" {
			continue
		}
		for from := 0; ; {
			i := strings.Index(haystack[from:], w)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(w)
			if end < len(haystack) && haystack[end] == 's' {
				end++
			}
			if (start == 0 || !alnum(haystack[start-1])) && (end == len(haystack) || !alnum(haystack[end])) {
				return true
			}
			from = start + 1
		}
	}
	return false
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}
