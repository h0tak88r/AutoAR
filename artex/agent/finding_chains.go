package agent

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// findingPower says what a class of confirmed finding usually gives, in the verbs
// of capabilityKinds. It is a reading of the graph and never written to it: the
// capability is not held until a worker showed it and declared it in grants.
type findingPower struct {
	class string
	// vc matches the vulnclass of a finding and text its summary, both lower case
	// with spaces for "_" and "-". Nil for the classes classifyFindingVulnClass
	// already knows; a nil text means vc.
	vc, text *regexp.Regexp
	// clue: a thing found lying around rather than a flaw. It is also read in a
	// verified fact, and in the summary of a finding filed under no class here.
	clue  bool
	verbs []string
	// The lead offered when no path starts from the finding. Empty for a class
	// with a rule of its own in perceiveUnlockedChains.
	action   string
	priority int
	// gadget: worth a lead, but gives nothing alone, so no path starts from it.
	gadget bool
}

const (
	exposedWords        = `\b(?:exposed|readable|accessible|downloadable|downloaded|dumped|leaked|served|recovered|extracted|disclosed|cracked|hard ?coded)\b`
	disclosureClass     = "info_disclosure"
	headlessRenderClass = "headless_renderer"
)

// exposedRe matches a thing said to be exposed, in either order.
func exposedRe(thing string) *regexp.Regexp {
	return regexp.MustCompile(`(?:` + thing + `)[^;]{0,80}?` + exposedWords + `|` + exposedWords + `[^;]{0,60}?(?:` + thing + `)`)
}

// findingPowers is data like capabilityHops. The first row that matches wins.
var findingPowers = []findingPower{
	{class: "ssti", vc: regexp.MustCompile(`\bssti\b|\btemplate injection\b`), verbs: []string{"execute_command"}, priority: 89,
		action: "identify the template engine and show, with a harmless command, that the template reaches code execution"},
	{class: "deserialization", vc: regexp.MustCompile(`\b(?:de|un)seriali[sz]ation\b|\bobject injection\b`), verbs: []string{"execute_command"}, priority: 89,
		action: "find the library and a gadget the application loads, and show with a harmless command that the payload executes"},
	{class: "xxe", vc: regexp.MustCompile(`\bxxe\b|\bxml external entit(?:y|ies)\b`), verbs: []string{"read_file", "request_internal"}, priority: 88,
		action: "read a server file through the entity (configuration and keys first), in band or out of band, and try an internal address"},
	{class: headlessRenderClass,
		vc:    regexp.MustCompile(`\b(?:server side (?:xss|cross site scripting|html(?: injection)?)|ss ?xss|headless (?:browser|renderer|chrom(?:e|ium))|(?:pdf|html to pdf|image|screenshot) (?:injection|renderer|generator))\b`),
		text:  regexp.MustCompile(`\b(?:server side (?:xss|cross site scripting|html(?: injection)?)|ss ?xss)\b|\b(?:(?:html|javascript|script) (?:injection|execution|rendered|executes?)|xss|cross site scripting)\b[^;,.\n()]{0,40}?\b(?:headless (?:browser|chrom(?:e|ium)|firefox|renderer)|wkhtmlto(?:pdf|image)|weasyprint|puppeteer|playwright|gotenberg|princexml|chromium|pdf (?:renderer|generator|export)|screenshot (?:renderer|generator|service))\b|\b(?:headless (?:browser|chrom(?:e|ium)|firefox|renderer)|wkhtmlto(?:pdf|image)|weasyprint|puppeteer|playwright|gotenberg|princexml|pdf (?:renderer|generator|export)|screenshot (?:renderer|generator|service))\b[^;,.\n()]{0,40}?\b(?:(?:html|javascript|script) (?:injection|execution)|xss|cross site scripting|(?:renders?|executes?) (?:user|untrusted|injected|arbitrary))\b`),
		verbs: []string{"read_file", "request_internal"}, priority: 88,
		action: "read a local server file through the renderer (file:///proc/self/cmdline and /proc/self/cwd/ config first; zoom or OCR if the output is an image/PDF) and probe loopback/internal services (metadata, local admin or WebDriver/CDP ports)"},
	{class: "nosqli", vc: regexp.MustCompile(`\bnosqli?\b|\b(?:mongo(?:db)?|operator) injection\b`), verbs: []string{"read_database", "act_as_user"}, priority: 86,
		action: "use the operators to pass the login, and to read accounts, reset tokens or sessions"},
	{class: "jwt", vc: regexp.MustCompile(`\bjwt\b|\bjson web tokens?\b|\b(?:session|token|cookie) forg|\b(?:weak|predictable) session\b|\b(?:session|signed) cookies?\b`),
		text:  regexp.MustCompile(`\b(?:jwt|json web token|(?:session|signed) (?:token|cookie))s?\b[^;]{0,80}?\b(?:forge[ds]?|forgeable|forgery|unsigned|cracked|alg(?:orithm)?\W{0,3}none|none algorithm|weak (?:secret|key)|(?:key|algorithm) confusion|signature (?:is )?(?:not|never) (?:verified|checked|validated))\b|\bforg(?:ed?|ing) (?:an? |the )?(?:\w+ )?(?:jwt|token|session)`),
		verbs: []string{"know_signing_key"}, priority: 87,
		action: "forge a token for another account (no algorithm, weak or known secret, key confusion) and show that the application accepts it"},
	{class: "auth_bypass", vc: regexp.MustCompile(`\b(?:auth(?:entication|orization|n|z)?|login|session) bypass\b|\bbroken auth(?:entication|n)?\b`), verbs: []string{"act_as_user"}, priority: 85,
		action: "list what the bypass opens, administration first, and act there as an existing account"},
	{class: "csrf", vc: regexp.MustCompile(`\b[cx]srf\b|\bcross site request forgery\b`), verbs: []string{"act_as_user"}, priority: 76,
		action: "find the most powerful action the forged request can reach (role, email or password change, administration) and show it on an account you control"},
	{class: "open_redirect", vc: regexp.MustCompile(`\bopen redirect(?:ion|s)?\b|\bunvalidated redirects?\b`), verbs: []string{"act_as_user"}, priority: 74, gadget: true,
		action: "use the redirect as a gadget: a login or OAuth flow that sends a code or token to the redirected address, or a server-side fetch that follows it"},
	{class: "working_credential", clue: true, vc: regexp.MustCompile(`\b(?:default|leaked|exposed|hard ?coded|weak) (?:credentials?|passwords?|logins?)\b|\bcredentials? (?:leak|exposure|disclosure)\b`),
		text:  regexp.MustCompile(`\b(?:credentials?|passwords?|logins?)\b[^;]{0,60}?\b(?:works?|worked|accepted|logs? in|logged in)\b`),
		verbs: []string{"know_credential"}, priority: 85,
		action: "sign in with it on every login surface, administration first, and see what the account can do"},
	{class: "exposed_key", clue: true, vc: regexp.MustCompile(`\b(?:signing|secret|private) keys?\b|\bsecrets? (?:leak|exposure|disclosure)\b|\bhard ?coded secrets?\b`),
		text:  exposedRe(`\b(?:signing|jwt|hmac|session|flask|django|private|secret|app|machine) ?(?:secret|key)s?\b`),
		verbs: []string{"know_signing_key"}, priority: 87,
		action: "find what the key signs (session, token, serialized data) and show that a value signed with it is accepted"},
	{class: "exposed_source", clue: true, vc: regexp.MustCompile(`\bsource (?:code )?(?:leak|exposure|disclosure)\b|\b(?:git|svn|repository) (?:leak|exposure|disclosure)\b|\bexposed (?:git|svn|source|repository)\b`),
		text:  exposedRe(`(?:^|[^\w.])(?:/?\.(?:git|svn|hg)\b|git repository|source ?maps?\b|source code\b|source archive\b)|\.js\.map\b`),
		verbs: []string{"read_source"}, priority: 85,
		action: "recover the source, its history included, into a directory of its own, ingest it (ingest_source_surface), and look for a secret, a login, or an input that reaches a dangerous sink"},

	// Known to pairs only: a disclosure of nothing in particular.
	{class: disclosureClass, vc: regexp.MustCompile(`\b(?:disclosure|exposures?|exposed|leak(?:age|s)?|info)\b`)},

	// Classes with a rule of their own: here for the paths they can start.
	{class: "rce", verbs: []string{"execute_command"}},
	{class: "file_read", verbs: []string{"read_file"}},
	{class: "ssrf", verbs: []string{"request_internal"}},
	{class: "sqli", verbs: []string{"read_database"}},
	{class: "xss", verbs: []string{"run_script_in_browser"}},
	{class: "bola", verbs: []string{"read_other_user_data"}},
	{class: "upload", verbs: []string{"write_file"}},
}

// findingPair is a chain that needs two findings of the same host.
type findingPair struct {
	rule     string
	a, b     []string // classes, one of each side
	to       string   // the capability it aims at; "" when one side already gives it
	priority int
	action   string
}

var findingPairs = []findingPair{
	{"file_read_upload_to_exec", []string{"file_read"}, []string{"upload"}, "execute_command", 93,
		"upload a file the server can run or include, find where it is stored with the file read, and have it included or executed"},
	{"leak_deserialization_to_exec", []string{"exposed_key", "exposed_source", "file_read", disclosureClass}, []string{"deserialization"}, "execute_command", 93,
		"take from the disclosure what the payload lacks (signing key, class names, library versions) and trigger the deserialization with it"},
	{"leak_jwt_to_session_forge", []string{"exposed_key", "exposed_source", "file_read", disclosureClass}, []string{"jwt"}, "act_as_admin", 92,
		"look in what is disclosed for the key that signs the token or cookie, and forge the session of an administrator"},
	{"xss_csrf_to_privileged_action", []string{"xss"}, []string{"csrf"}, "act_as_admin", 91,
		"have the injected script send the unprotected request from the page of the user who opens it, and show the privileged change it makes"},
	{"redirect_ssrf_to_internal", []string{"open_redirect"}, []string{"ssrf"}, "", 91,
		"send the server-side request through the redirect to reach the addresses it refuses directly"},
}

func (p findingPower) rule() string { return p.class + "_to_" + p.verbs[0] }

var (
	classWordsReplacer = strings.NewReplacer("_", " ", "-", " ")
	// What takes back a class named next to it, and what takes back a clue
	// anywhere in the same clause. "No authentication" takes nothing back.
	deniedBeforeRe         = regexp.MustCompile(`\b(?:no|not|never|without|nor|possible|possibly|potential|potentially|suspected|may|might|could)\s+(?:\S+\s+){0,2}$`)
	deniedRendererBeforeRe = regexp.MustCompile(`\b(?:cannot|failed|unable)\s+(?:\S+\s+){0,3}$`)
	deniedAfterRe          = regexp.MustCompile(`^\W*(?:\S+\s+){0,2}(?:(?:not|never|cannot|failed|refuted|blocked|unconfirmed|unlikely)\b|ruled out\b|\w+n't\b)`)
	deniedInnerRe          = regexp.MustCompile(`\b(?:no|not|never|cannot|without|nor|failed|refuted|blocked|unconfirmed|unlikely|possible|possibly|potential|potentially|suspected|may|might|could)\b|ruled out\b|\w+n't\b`)
	clientTestHarnessRe    = regexp.MustCompile(`\b(?:reproduc(?:ed|ing)|tested|testing|verified|verifying)\s+(?:in|with|using)\s+(?:playwright|puppeteer|chrom(?:e|ium)|firefox)\b`)
	serverSideRenderRe     = regexp.MustCompile(`\b(?:server side|headless (?:browser|renderer|chrom(?:e|ium)|firefox)|wkhtmlto(?:pdf|image)|weasyprint|gotenberg|princexml|pdf (?:renderer|generator|export)|screenshot (?:renderer|generator|service))\b`)
	deniedClueRe           = regexp.MustCompile(`\b(?:no|not|never|none|cannot|denied|forbidden|blocked|absent|removed|patched|fixed|40[134]|possibl[ey]|potential(?:ly)?|suspected|may|might|could|if)\b|n't\b`)
	noAuthRe               = regexp.MustCompile(`\b(?:no|not requir\w+) (?:any )?(?:auth\w*|login|session)\b`)
	clauseEndRe            = regexp.MustCompile(`[;\n]|\.\s`)
)

// says reports whether text affirms the class of p.
func (p findingPower) says(text string) bool {
	re := cmp.Or(p.text, p.vc)
	for _, clause := range clauseEndRe.Split(classWordsReplacer.Replace(strings.ToLower(text)), -1) {
		if p.clue && deniedClueRe.MatchString(noAuthRe.ReplaceAllString(clause, " ")) {
			continue
		}
		at := re.FindStringIndex(clause)
		if at == nil {
			continue
		}
		if p.class == headlessRenderClass {
			if deniedInnerRe.MatchString(noAuthRe.ReplaceAllString(clause[at[0]:at[1]], " ")) ||
				deniedRendererBeforeRe.MatchString(clause[:at[0]]) ||
				(clientTestHarnessRe.MatchString(clause) && !serverSideRenderRe.MatchString(clause)) {
				continue
			}
		}
		if p.clue || !deniedBeforeRe.MatchString(clause[:at[0]]) && !deniedAfterRe.MatchString(clause[at[1]:]) {
			return true
		}
	}
	return false
}

// findingPowerByClass returns the findingPower entry for class, or nil.
func findingPowerByClass(class string) *findingPower {
	for i := range findingPowers {
		if findingPowers[i].class == class {
			return &findingPowers[i]
		}
	}
	return nil
}

// findingPowerOf returns the row of a finding. The class it was filed under
// decides. Its summary is read for any class when that one says nothing, and for
// a clue when it is none of these classes or only says something was disclosed.
func findingPowerOf(vulnClass, summary string) *findingPower {
	known := classifyFindingVulnClass(vulnClass, summary)
	vc := strings.ToLower(strings.TrimSpace(vulnClass))
	open := vc == "" || genericVulnClasses[vc]
	words := classWordsReplacer.Replace(vc)
	if known == "xss" || words == "html injection" {
		if hr := findingPowerByClass(headlessRenderClass); hr != nil && ((!open && hr.vc.MatchString(words)) || hr.says(summary)) {
			return hr
		}
	}
	var disclosure *findingPower
	for i := range findingPowers {
		p := &findingPowers[i]
		switch {
		case known != "":
			if p.class == known {
				return p
			}
		case p.vc == nil:
		case !open && p.vc.MatchString(words):
			if p.class != disclosureClass {
				return p
			}
			disclosure = p
		case open && p.class != disclosureClass && p.says(summary):
			return p
		}
	}
	return cmp.Or(cluePowerOf(summary), disclosure)
}

// cluePowerOf returns the row of a clue that text says was found.
func cluePowerOf(text string) *findingPower {
	for i := range findingPowers {
		if p := &findingPowers[i]; p.clue && p.says(text) {
			return p
		}
	}
	return nil
}

// classedNode is a confirmed finding, or a clue proven by a verified fact.
type classedNode struct {
	id    int64
	host  string
	power *findingPower
}

// projectedCapabilities reads what the nodes usually give as capabilities toward
// want, for capabilityPath. The object is empty: nothing was declared.
func projectedCapabilities(nodes []classedNode, want string, granted func(verb string, n classedNode) bool) []capRef {
	var out []capRef
	for _, n := range nodes {
		// A finding that gives what is wanted needs no path: it has its own lead.
		if n.power.gadget || slices.Contains(n.power.verbs, want) {
			continue
		}
		for _, verb := range n.power.verbs {
			if !granted(verb, n) {
				out = append(out, capRef{id: n.id, host: n.host, cap: capabilityPayload{Verb: verb}})
			}
		}
	}
	return out
}

// projectedPathChain is capabilityPathChain for a path that starts from a finding
// whose capability nobody declared: showing it is part of the step.
func projectedPathChain(r capRef, start classedNode, path []capabilityHop) UnlockedChain {
	c := capabilityPathChain(r, capRef{id: start.id, host: start.host}, path)
	c.Priority = 94 // after what is really held
	c.assumed = true
	c.Preconditions[0] = fmt.Sprintf("vuln_confirmed(%s, %s)", start.power.class, chainHostLabel(start.host))
	c.NextAction = fmt.Sprintf("step 1 of %d toward %q on %q: node #%d (%s) usually gives %s, which no grant shows yet: show it and grant it, then %s; expected grant: %s",
		len(path), r.cap.Verb, r.cap.Object, start.id, start.power.class, path[0].from, path[0].how, path[0].to)
	return c
}

// findingLeads returns one lead per class and host for the classes without a rule
// of their own, except for the nodes a path already starts from.
func findingLeads(nodes []classedNode, onPath map[int64]bool, skip func(n classedNode) bool) []UnlockedChain {
	type key struct{ rule, host string }
	at := map[key]int{}
	var out []UnlockedChain
	for _, n := range nodes {
		if n.power.action == "" || onPath[n.id] || skip(n) {
			continue
		}
		k := key{n.power.rule(), n.host}
		if i, ok := at[k]; ok {
			if len(out[i].EvidenceNodeIDs) < 3 {
				out[i].EvidenceNodeIDs = append(out[i].EvidenceNodeIDs, n.id)
			}
			continue
		}
		at[k] = len(out)
		out = append(out, UnlockedChain{
			RuleID: k.rule, Priority: n.power.priority, Host: n.host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(%s, %s)", n.power.class, chainHostLabel(n.host))},
			NextAction:      n.power.action + "; expected grant: " + strings.Join(n.power.verbs, " or "),
			EvidenceNodeIDs: []int64{n.id},
			assumed:         true,
		})
	}
	return out
}

// pairLeads returns the chains that two nodes of one host open together. Nodes
// without a host are not paired: nothing says they are on the same one.
func pairLeads(nodes []classedNode, skip func(p findingPair, host string, since int64) bool) []UnlockedChain {
	newest := map[string]map[string]classedNode{} // host -> class
	for _, n := range nodes {
		if n.host == "" {
			continue
		}
		if newest[n.host] == nil {
			newest[n.host] = map[string]classedNode{}
		}
		if n.id > newest[n.host][n.power.class].id {
			newest[n.host][n.power.class] = n
		}
	}
	var out []UnlockedChain
	for host, byClass := range newest {
		side := func(classes []string) (classedNode, bool) {
			for _, class := range classes {
				if n, ok := byClass[class]; ok {
					return n, true
				}
			}
			return classedNode{}, false
		}
		for _, p := range findingPairs {
			a, okA := side(p.a)
			b, okB := side(p.b)
			if !okA || !okB || skip(p, host, max(a.id, b.id)) {
				continue
			}
			c := UnlockedChain{RuleID: p.rule, Priority: p.priority, Host: host, NextAction: p.action, pair: true}
			for _, n := range []classedNode{a, b} {
				c.Preconditions = append(c.Preconditions, fmt.Sprintf("vuln_confirmed(%s, %s)", n.power.class, host))
				c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, n.id)
			}
			if p.to != "" {
				c.NextAction += "; expected grant: " + p.to
			}
			out = append(out, c)
		}
	}
	return out
}

// fixedChainRules are the rules written out in perceiveUnlockedChains whose ID is
// the rule and the host.
var fixedChainRules = []string{
	"lfi_to_secret_or_rce", "ssrf_to_internal_pivot", "sqli_to_auth_or_exec", "multi_account_bola_matrix",
	"xss_to_privileged_action", "upload_to_exec_or_xss", "ai_surface_oob_chain",
}

const maxChainsPerSteer = 3

var bracketedChainRe = regexp.MustCompile(`\[(?:(capability_path#\d{1,19}:[a-z_]{1,40}-to-[a-z_]{1,40}|capability_bridge#\d{1,19})|(([a-z_]{1,60})@[a-z0-9._:-]{1,253}))\]`)

// chainIDsIn returns the chain IDs a message carries in square brackets, as
// plannerUnlockedChainsRule asks for. Only the exact form of an ID with a known
// rule passes, so no other text of the message can get into the payload.
func chainIDsIn(message string) []string {
	var ids []string
	for _, m := range bracketedChainRe.FindAllStringSubmatch(strings.ToLower(message), -1) {
		id := cmp.Or(m[1], m[2])
		known := m[1] != "" || slices.Contains(fixedChainRules, m[3]) || isVariantSweepRule(m[3]) || isSourceLeadRule(m[3]) || isGapChainRule(m[3]) || m[3] == adLeadRuleID ||
			slices.ContainsFunc(findingPowers, func(p findingPower) bool { return p.action != "" && p.rule() == m[3] }) ||
			slices.ContainsFunc(findingPairs, func(p findingPair) bool { return p.rule == m[3] }) || m[3] == cloudLeadRuleID
		if known && !slices.Contains(ids, id) && len(ids) < maxChainsPerSteer {
			ids = append(ids, id)
		}
	}
	return ids
}

// steeredSince returns the mark steer_work left when it gave the chain to the
// intent: the newest node of that moment. What the intent recorded up to it was
// about something else.
func steeredSince(in *db.Node, id string) (int64, bool) {
	if in == nil {
		return 0, false
	}
	for _, c := range db.SteeredChains(in.Payload) {
		if strings.EqualFold(c.ID, id) {
			return c.After, true
		}
	}
	return 0, false
}

// intentCarriesChain reports whether an intent was dispatched for the chain, or
// steered to it since.
func intentCarriesChain(in *db.Node, id string) bool {
	_, steered := steeredSince(in, id)
	return steered || intentNamesChain(in, id)
}
