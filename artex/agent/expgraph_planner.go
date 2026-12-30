package agent

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"math/bits"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Some steps of an attack need a power and a function of the application at the same
// time: a signing key matters where a login callback accepts tokens. For what the task wants
// to reach, this planner looks for the chains of such steps where one precondition is
// missing, so that the next intent checks that one. It calls no model. It reads what the
// overview already loaded, and the functions recorded before that (withAllGadgets).

// expgraphEnv turns gap_chains off. On by default.
const expgraphEnv = "ARTEX_EXPGRAPH"

func expgraphEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(expgraphEnv))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

const (
	expMaxDepth      = 5  // rules one after the other on the way to a goal
	expMaxHosts      = 32 // hosts a goal without a host is tried on
	expMaxGoals      = 8
	maxGapChains     = 5
	maxGapsPerTarget = 2 // entries of one goal on one host
)

// gadgetKinds are the functions of an application that a rule of expRules can need. A
// worker records one as a fact (functional_gadget): it is an observation, no weakness.
var gadgetKinds = []struct{ kind, meaning string }{
	{"file_upload", "users can store a file on the server"},
	{"webhook_callback", "the server calls or fetches an address that a user gives (webhook, import from a URL, link preview)"},
	{"template_preview", "the server renders a template or an expression that a user edits"},
	{"export_render", "the server turns content of a user into a document or an image (PDF export, report, screenshot, thumbnail)"},
	{"sso_callback", "the application accepts a login from an identity provider (OAuth, OIDC or SAML callback)"},
	{"password_reset", "an account can be opened again with a token or a code that is sent out"},
}

func gadgetNames() []string {
	names := make([]string, 0, len(gadgetKinds))
	for _, g := range gadgetKinds {
		names = append(names, g.kind)
	}
	return names
}

func isGadget(term string) bool { return slices.Contains(gadgetNames(), term) }

func functionalGadgetSchema() map[string]any {
	meanings := make([]string, 0, len(gadgetKinds))
	for _, g := range gadgetKinds {
		meanings = append(meanings, g.kind+" = "+g.meaning)
	}
	return map[string]any{
		"type": "string", "enum": gadgetNames(),
		"description": "Optional: a function of the application that you saw working on observation_scope.host (else on the host in the summary); with outcome negative, one that this host does not have. An observation, not a weakness; evidence quotes the output line with the exchange id. " + strings.Join(meanings, "; ") + ".",
	}
}

// checkFunctionalGadget refuses a kind outside the closed list, and a fact that would
// need two subtypes.
func checkFunctionalGadget(kind, invariant string) error {
	switch {
	case kind == "":
		return nil
	case !isGadget(kind):
		return fmt.Errorf("functional_gadget %q is not valid: use one of %s, or omit it", kind, strings.Join(gadgetNames(), ", "))
	case invariant != "":
		return fmt.Errorf("a fact is either a project_invariant or a functional_gadget: record two facts")
	}
	return nil
}

// expRule says what follows when all of needs hold on one host.
type expRule struct {
	needs, gives []string
	how          string
}

// expRules holds the rules that need a gadget, most of them together with a power or
// another gadget. It is data like capabilityHops: a rule makes a step worth checking and
// proves nothing.
var expRules = []expRule{
	{[]string{"sso_callback", "know_signing_key"}, []string{"act_as_admin", "act_as_user"}, "when the key signs the identity tokens, the callback accepts a login for any account that a token names"},
	{[]string{"sso_callback", "run_script_in_browser"}, []string{"act_as_user"}, "script in the browser of a signed-in user can start the login and read the code or token that comes back"},
	{[]string{"sso_callback", "write_database"}, []string{"act_as_admin", "act_as_user"}, "the link between an external identity and an account is stored there and can be set to another account"},
	{[]string{"password_reset", "read_database"}, []string{"act_as_admin", "act_as_user"}, "the reset token of an account is often stored there in a usable form"},
	{[]string{"password_reset", "read_other_user_data"}, []string{"act_as_user"}, "the exposed records may hold the token or the code of a reset"},
	{[]string{"password_reset", "write_database"}, []string{"act_as_admin", "act_as_user"}, "a reset goes to the address stored for the account, which can be changed there"},
	{[]string{"password_reset", "know_signing_key"}, []string{"act_as_admin", "act_as_user"}, "many frameworks sign the reset token with the key of the application instead of storing it"},
	{[]string{"webhook_callback"}, []string{"request_internal"}, "the server may call an address of its own network when that is the one given"},
	{[]string{"webhook_callback", "read_source"}, []string{"request_internal"}, "the source shows how the address is checked before the call and what the check misses"},
	{[]string{"export_render"}, []string{"read_file", "request_internal"}, "the renderer may open the file and network references in that content"},
	{[]string{"file_upload", "export_render"}, []string{"read_file", "request_internal"}, "the converter opens the stored file and may follow the file and network references in it"},
	{[]string{"export_render", "run_script_in_browser"}, []string{"read_file", "request_internal"}, "markup that the pages do not escape often reaches the renderer on the server as well"},
	{[]string{"file_upload"}, []string{"execute_command"}, "the server may run or include a type of file that the upload accepts"},
	{[]string{"file_upload", "read_source"}, []string{"execute_command"}, "the source tells where uploads are stored and which types the server runs"},
	{[]string{"file_upload", "read_file"}, []string{"execute_command"}, "the file read shows where uploads are stored and whether the server includes or runs them"},
	{[]string{"template_preview"}, []string{"execute_command"}, "the engine may give the template of a user more functions than the preview needs"},
	{[]string{"template_preview", "act_as_admin"}, []string{"execute_command"}, "an administrator may edit templates with functions that other accounts do not get"},
	{[]string{"template_preview", "write_file"}, []string{"execute_command"}, "a template written to the place the preview loads from is rendered by the server"},
	{[]string{"template_preview", "read_source"}, []string{"execute_command"}, "the source names the template engine and the functions it leaves open to a template"},
}

// expAllRules are expRules, then every capabilityHop as a rule with one need.
var expAllRules = func() *expTable {
	var hops []expRule
	for _, h := range capabilityHops {
		hops = append(hops, expRule{[]string{h.from}, []string{h.to}, h.how})
	}
	return newExpTable(expRules, hops)
}()

// expTable is a list of rules with its terms by number: the own ones, which are steps to
// try once their needs hold, then the hops with one need each, which are for
// unlocked_chains to name. A set of rules is a bit set of their places in the list, so
// there are at most 64.
type expTable struct {
	rules        []expRule
	own          int
	terms        map[string]int
	needs, gives [][]int  // the terms of each rule
	givers       []uint64 // the rules that give each term
}

func newExpTable(own, hops []expRule) *expTable {
	t := &expTable{rules: slices.Concat(own, hops), own: len(own), terms: map[string]int{}}
	number := func(names []string) []int {
		var out []int
		for _, name := range names {
			if _, ok := t.terms[name]; !ok {
				t.terms[name] = len(t.terms)
				t.givers = append(t.givers, 0)
			}
			out = append(out, t.terms[name])
		}
		return out
	}
	for i, r := range t.rules {
		t.needs, t.gives = append(t.needs, number(r.needs)), append(t.gives, number(r.gives))
		for _, g := range t.gives[i] {
			t.givers[g] |= 1 << i
		}
	}
	return t
}

// better returns the set with fewer rules, else the one with the first rule of the table.
// a is 0 when there is none yet.
func better(a, b uint64) uint64 {
	if a == 0 {
		return b
	}
	if c := bits.OnesCount64(a) - bits.OnesCount64(b); c != 0 {
		if c < 0 {
			return a
		}
		return b
	}
	if diff := a ^ b; a&(diff&-diff) != 0 {
		return a
	}
	return b
}

// gapStep is something to do next on a host: to look for the precondition missing, or, when
// that is "", to try the rule first, whose needs hold. ways holds the best set of rules that
// leads from it to each term, 0 for none.
type gapStep struct {
	missing string
	first   int
	ways    []uint64
}

// search returns the best way to every term over at most depth rules one after the other.
// Each way has the term missing as the direct need of a rule with several needs, while the
// other needs hold or follow from what holds. With missing < 0 it starts with the rule
// first instead. No rule gives a term that is shut (recorded as out of reach).
func (t *expTable) search(holds, shut []bool, missing, first, depth int) []uint64 {
	full, open := make([]uint64, len(t.givers)), make([]uint64, len(t.givers))
	for range depth {
		nextFull, nextOpen := slices.Clone(full), slices.Clone(open)
		for i, needs := range t.needs {
			// put adds the rule to one way per need. A way that gave the term before is a
			// circle.
			put := func(next []uint64, way func(j, need int) (uint64, bool)) {
				var set uint64
				for j, need := range needs {
					w, ok := way(j, need)
					if !ok {
						return
					}
					set |= w
				}
				for _, g := range t.gives[i] {
					if !holds[g] && !shut[g] && g != missing && set&t.givers[g] == 0 {
						next[g] = better(next[g], set|1<<i)
					}
				}
			}
			follows := func(_, need int) (uint64, bool) { return full[need], holds[need] || full[need] != 0 }
			put(nextFull, follows)
			if i == first {
				put(nextOpen, follows)
				continue
			}
			for one := range needs { // this need is an open one, the others only where they must be
				put(nextOpen, func(j, need int) (uint64, bool) {
					if w, ok := follows(j, need); ok && j != one {
						return w, true
					}
					return open[need], open[need] != 0 || need == missing && len(needs) > 1
				})
			}
		}
		full, open = nextFull, nextOpen
	}
	return open
}

// path returns the rules that lead from step to term, in an order in which each finds its
// needs.
func (t *expTable) path(step gapStep, term string, held map[string]heldTerm) []expRule {
	have := map[string]bool{step.missing: true}
	for h := range held {
		have[h] = true
	}
	set := step.ways[t.terms[term]]
	var out []expRule
	for range bits.OnesCount64(set) {
		for i, r := range t.rules {
			if set&(1<<i) == 0 || len(out) == 0 && step.first >= 0 && i != step.first || slices.ContainsFunc(r.needs, func(n string) bool { return !have[n] }) {
				continue
			}
			for _, g := range r.gives {
				have[g] = true
			}
			set &^= 1 << i
			out = append(out, r)
			break
		}
	}
	return out
}

// hops returns how many hops lead from what holds to each term, 0 for none. skip leaves
// out a first one.
func (t *expTable) hops(holds, shut []bool, skip func(rule int) bool, depth int) []int {
	far := make([]int, len(t.givers))
	for d := range depth {
		for i := t.own; i < len(t.rules); i++ {
			need, give := t.needs[i][0], t.gives[i][0]
			if holds[give] || shut[give] || far[give] != 0 {
				continue
			}
			if d == 0 && holds[need] && !skip(i) || d > 0 && far[need] == d {
				far[give] = d + 1
			}
		}
	}
	return far
}

// steps returns the steps on one host: each own rule whose needs hold, the one with more
// needs where two give the same, then each term that is the direct need of a rule with
// several needs and is neither held nor shut. Where hops
// alone lead to a term with no more rules, nothing is missing for it, and unlocked_chains
// names the first one, unless skip tells that it was tried. skip is nil when nothing is
// required: unlocked_chains names no hop then.
func (t *expTable) steps(held map[string]heldTerm, shut func(term string) bool, skip func(rule int) bool, depth int) []gapStep {
	holds, gone := make([]bool, len(t.givers)), make([]bool, len(t.givers))
	for term, n := range t.terms {
		_, holds[n] = held[term]
		gone[n] = shut(term)
	}
	lacks := func(terms, in []int) bool {
		return slices.ContainsFunc(terms, func(n int) bool { return !slices.Contains(in, n) })
	}
	var ready []int
	for i, needs := range t.needs[:t.own] {
		if !slices.ContainsFunc(needs, func(n int) bool { return !holds[n] }) {
			ready = append(ready, i)
		}
	}
	var all []gapStep
	for _, i := range ready {
		if !slices.ContainsFunc(ready, func(j int) bool {
			return len(t.needs[j]) > len(t.needs[i]) && !lacks(t.needs[i], t.needs[j]) && !lacks(t.gives[i], t.gives[j])
		}) {
			all = append(all, gapStep{"", i, t.search(holds, gone, -1, i, depth)})
		}
	}
	far := make([]int, len(t.givers))
	if skip != nil {
		far = t.hops(holds, gone, skip, depth)
	}
	seen := map[string]bool{}
	for _, r := range t.rules {
		for _, need := range r.needs {
			n := t.terms[need]
			if len(r.needs) < 2 || seen[need] || holds[n] || gone[n] {
				continue
			}
			seen[need] = true
			ways := t.search(holds, gone, n, -1, depth)
			for g, set := range ways {
				if far[g] != 0 && far[g] <= bits.OnesCount64(set) {
					ways[g] = 0
				}
			}
			all = append(all, gapStep{need, -1, ways})
		}
	}
	return all
}

// evidence returns the newest node that shows a direct need of a rule giving term.
func (t *expTable) evidence(term string, held map[string]heldTerm) int64 {
	var newest int64
	for _, r := range t.rules {
		if slices.Contains(r.gives, term) {
			for _, n := range r.needs {
				newest = max(newest, held[n].id)
			}
		}
	}
	return newest
}

// heldTerm is a power or a gadget with the node that shows it. host is "" when nothing says
// where.
type heldTerm struct {
	id   int64
	host string
	term string
	lead string // the chain ID of the lead that unlocked_chains has for a finding, if any
}

// on reports whether h counts on host. Only a credential may open another host too.
func (h heldTerm) on(host string) bool {
	return h.host == "" || h.host == host || h.term == "know_credential"
}

// gapGoal is what a chain leads to, on every host when host is "".
type gapGoal struct {
	verb, host string
	required   int64 // the open requirement, 0 for a default goal
}

type gapInput struct {
	held     []heldTerm
	likely   []heldTerm // what the class of a finding usually gives (findingPowers), not shown yet
	required []capRef   // the open ones with a known verb, newest first
	closed   []heldTerm // recorded as out of reach
}

// gapHostRe is the form of a host that bracketedChainRe accepts in a chain ID.
var gapHostRe = regexp.MustCompile(`^[a-z0-9._:-]{1,253}$`)

// gapNamedRe finds what may be a chain ID in the summary of an intent, in lower case.
var gapNamedRe = regexp.MustCompile(`[a-z_]+@[a-z0-9._:-]*[a-z0-9]|capability_path#\d+:[a-z_]+-to-[a-z_]+`)

// namedChains returns the finished intents by the chain IDs that they may carry.
func namedChains(intents []*db.Node) map[string][]*db.Node {
	out := map[string][]*db.Node{}
	for _, n := range intents {
		if n == nil {
			continue
		}
		var p struct {
			Summary string `json:"summary"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		ids := gapNamedRe.FindAllString(strings.ToLower(p.Summary), -1)
		for _, c := range db.SteeredChains(n.Payload) {
			ids = append(ids, strings.ToLower(c.ID))
		}
		slices.Sort(ids)
		for _, id := range slices.Compact(ids) {
			out[id] = append(out[id], n)
		}
	}
	return out
}

// readGapInput collects what holds with the filters of perceiveUnlockedChains.
func readGapInput(facts, findings []*db.Node) gapInput {
	var in gapInput
	var held, required, closed []capRef
	var classed []classedNode
	for _, f := range facts {
		if isInactiveChainNode(f) {
			continue
		}
		if c, ok := isCapabilityNode(f); ok {
			ref := capRef{id: f.ID, cap: c}
			switch kind := capabilityKind(c.Verb); {
			case c.Status == "closed":
				closed = append(closed, ref)
				in.closed = append(in.closed, heldTerm{id: f.ID, host: ref.hostName(), term: kind})
			case c.Status == "held" && c.Verified:
				held = append(held, ref)
				if kind != "" {
					in.held = append(in.held, heldTerm{id: f.ID, host: ref.hostName(), term: kind})
				}
			case c.Status == "required" && kind != "":
				required = append(required, ref)
			}
			continue
		}
		if g, there, ok := gadgetOf(f); ok && there {
			in.held = append(in.held, g)
		} else if ok {
			in.closed = append(in.closed, g)
		}
		if p, summ, host, ok := observedFact(f); ok {
			if n, ok := classedFact(f, p, summ, host); ok {
				classed = append(classed, n)
			}
		}
	}
	in.held = slices.DeleteFunc(in.held, func(h heldTerm) bool { return isGadget(h.term) && in.closedOn(h.term, h.host, h.id) })
	for _, f := range findings {
		if n, _, ok := classedFinding(f); ok && n.power != nil {
			classed = append(classed, n)
		}
	}
	for _, n := range classed {
		if n.power.gadget {
			continue
		}
		lead := ""
		if n.power.action != "" {
			lead = n.power.rule() + "@" + chainHostLabel(n.host)
		}
		for _, verb := range n.power.verbs {
			if !in.closedOn(verb, n.host, n.id) {
				in.likely = append(in.likely, heldTerm{n.id, n.host, verb, lead})
			}
		}
	}
	for _, r := range required {
		if !capabilitySettled(r, held, closed) {
			in.required = append(in.required, r)
		}
	}
	slices.SortFunc(in.required, func(a, b capRef) int { return cmp.Compare(b.id, a.id) })
	return in
}

// gadgetOf reads a fact that the platform tied to recorded work and that says of one host
// that a function was seen working there, or, with there false, that it has none.
func gadgetOf(f *db.Node) (g heldTerm, there, ok bool) {
	var p map[string]any
	if json.Unmarshal(f.Payload, &p) != nil || p["subtype"] != db.FactSubtypeFunctionalGadget || !authenticatedFact(f) {
		return g, false, false
	}
	kind, _ := p["gadget_kind"].(string)
	outcome, _ := p["outcome"].(string)
	summ, _ := p["summary"].(string)
	// The summary of a login callback or a webhook often names the other side first.
	scope, _ := p["observation_scope"].(map[string]any)
	named, _ := scope["host"].(string)
	host := normalizeChainHost(named)
	if !strings.ContainsAny(host, ".:") && !containsWord(strings.ToLower(summ), host) {
		host = cmp.Or(extractFirstHost(summ), host) // it may be no host at all, such as n/a
	}
	g = heldTerm{id: f.ID, host: cmp.Or(host, extractFactHost(p, summ)), term: kind}
	if !isGadget(kind) || g.host == "" {
		return g, false, false
	}
	if strings.EqualFold(strings.TrimSpace(outcome), "negative") {
		// One that names what it did not test leaves that to do.
		untested, _ := scope["untested_dimensions"].([]any)
		return g, false, len(untested) == 0
	}
	return g, true, !isNonPositiveFactOutcome(outcome)
}

// closedOn reports whether term was recorded as out of reach on host after since.
func (in gapInput) closedOn(term, host string, since int64) bool {
	return slices.ContainsFunc(in.closed, func(c heldTerm) bool {
		return c.id > since && c.term == term && (c.host == "" || host == "" || c.host == host)
	})
}

// termsOn returns the terms of list that count on host, each with its newest node. A gadget
// has its oldest one: seeing the same function again is no new evidence.
func termsOn(list []heldTerm, host string) map[string]heldTerm {
	out := map[string]heldTerm{}
	for _, h := range list {
		if !h.on(host) {
			continue
		}
		if old, ok := out[h.term]; !ok || isGadget(h.term) && h.id < old.id || !isGadget(h.term) && h.id > old.id {
			out[h.term] = h
		}
	}
	return out
}

// hosts returns the hosts with something that holds, those with the newest evidence first.
func (in gapInput) hosts() []string {
	newest := map[string]int64{}
	for _, h := range in.held {
		if gapHostRe.MatchString(h.host) {
			newest[h.host] = max(newest[h.host], h.id)
		}
	}
	hosts := slices.SortedFunc(maps.Keys(newest), func(a, b string) int {
		return cmp.Or(cmp.Compare(newest[b], newest[a]), cmp.Compare(a, b))
	})
	return hosts[:min(len(hosts), expMaxHosts)]
}

// goals returns the open requirements, or the default goals when there is none. A power that
// is held where it is required leads to nothing new, whatever the words of the two objects.
func (in gapInput) goals() []gapGoal {
	var out []gapGoal
	for _, r := range in.required {
		g := gapGoal{capabilityKind(r.cap.Verb), capabilityHost(r.cap), r.id}
		if slices.ContainsFunc(in.held, func(h heldTerm) bool { return h.term == g.verb && (g.host == "" || h.on(g.host)) }) {
			continue
		}
		if !slices.ContainsFunc(out, func(o gapGoal) bool { return o.verb == g.verb && o.host == g.host }) && len(out) < expMaxGoals {
			out = append(out, g)
		}
	}
	if len(out) == 0 {
		return []gapGoal{{verb: "execute_command"}, {verb: "act_as_admin"}}
	}
	return out
}

// gapChain is an entry of gap_chains.
type gapChain struct {
	ID         string   `json:"chain_id"` // names the step, whatever goal it serves
	Goal       string   `json:"goal"`
	Host       string   `json:"host"`
	Have       []string `json:"have"`              // the preconditions that hold
	Missing    string   `json:"missing,omitempty"` // absent when all of them hold
	From       string   `json:"from,omitempty"`    // a held power, or a finding, that often gives the missing one
	Path       []string `json:"path"`              // one line per rule, in order
	NextAction string   `json:"next_action"`       // built from the tables, never from the text of a node
	// EvidenceNodeIDs are the nodes behind Have and From.
	EvidenceNodeIDs []int64 `json:"evidence_node_ids"`

	required bool
	next     string  // what the next action gives or finds
	finding  int64   // the one in From
	basis    []int64 // the nodes that the next action starts from: a newer one is a reason to try it again
}

// gapChainRule names the step that looks for missing or, when that is "", tries first.
func gapChainRule(missing string, first expRule) string {
	if missing != "" {
		return "gap_needs_" + missing
	}
	return "gap_try_" + strings.Join(first.needs, "_with_")
}

// isGapChainRule reports whether rule names a step that the table has.
func isGapChainRule(rule string) bool {
	return slices.ContainsFunc(expRules, func(r expRule) bool {
		return rule == gapChainRule("", r) || len(r.needs) > 1 && slices.ContainsFunc(r.needs, func(n string) bool { return rule == gapChainRule(n, r) })
	})
}

// termMeaning says in plain words what a power or a gadget is.
func termMeaning(term string) string {
	for _, k := range capabilityKinds {
		if k.verb == term {
			return k.meaning
		}
	}
	for _, g := range gadgetKinds {
		if g.kind == term {
			return g.meaning
		}
	}
	return ""
}

// newGapChain writes the chain from step to goal. tried says that a hop ended negative.
func newGapChain(goal gapGoal, host string, step gapStep, held, likely map[string]heldTerm, tried func(from heldTerm, hop capabilityHop) bool) gapChain {
	rules := expAllRules.path(step, goal.verb, held)
	c := gapChain{ID: gapChainRule(step.missing, rules[0]) + "@" + host, Goal: goal.verb, Host: host, Missing: step.missing, required: goal.required != 0, next: step.missing}
	// Of two powers that a rule gives, its line names the one that a later rule needs.
	gives := func(i int) string {
		for _, g := range rules[i].gives {
			if slices.ContainsFunc(rules[i+1:], func(later expRule) bool { return slices.Contains(later.needs, g) }) {
				return g
			}
		}
		return goal.verb
	}
	for i, r := range rules {
		c.Path = append(c.Path, fmt.Sprintf("%s -> %s: %s", strings.Join(r.needs, " + "), gives(i), r.how))
		for _, n := range r.needs {
			if h, ok := held[n]; ok && !slices.Contains(c.Have, n) {
				c.Have = append(c.Have, n)
				c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, h.id)
			}
		}
	}
	switch {
	case step.missing == "":
		for _, n := range rules[0].needs {
			c.basis = append(c.basis, held[n].id)
		}
		c.next = gives(0)
		c.NextAction = fmt.Sprintf("nothing is missing: check on this host that %s gives %s (%s); expected grant: %s", strings.Join(rules[0].needs, " with "), c.next, rules[0].how, c.next)
	case isGadget(step.missing):
		c.NextAction = fmt.Sprintf("find out whether this host has %s (%s) and record the answer with functional_gadget, outcome negative when it has none", step.missing, termMeaning(step.missing))
	default:
		if h, ok := likely[step.missing]; ok {
			c.From, c.finding = fmt.Sprintf("node #%d", h.id), h.id
			c.NextAction = fmt.Sprintf("get %s: %s is of a class that usually gives it, so show that and grant it; expected grant: %s", step.missing, c.From, step.missing)
			c.basis = []int64{h.id}
			c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, h.id)
			break
		}
		c.NextAction = fmt.Sprintf("find out whether %s (%s) can be had on this host; grant it when it is shown, or record a negative fact", step.missing, termMeaning(step.missing))
		for _, hop := range capabilityHops {
			if h, ok := held[hop.from]; ok && hop.to == step.missing && !tried(h, hop) {
				c.From = hop.from
				c.NextAction = fmt.Sprintf("get %s: with %s, %s; expected grant: %s", step.missing, hop.from, hop.how, step.missing)
				c.basis = []int64{h.id}
				c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, h.id)
				break
			}
		}
	}
	return c
}

// rank orders entries: nothing missing, then one hop away, then a missing power, then a
// missing function.
func (c gapChain) rank() int {
	switch {
	case c.Missing == "":
		return 0
	case c.From != "":
		return 1
	case capabilityKind(c.Missing) != "":
		return 2
	}
	return 3
}

func compareGapChains(a, b gapChain) int {
	flag := func(on bool) int {
		if on {
			return 0
		}
		return 1
	}
	return cmp.Or(
		cmp.Compare(a.rank(), b.rank()),
		cmp.Compare(flag(a.required), flag(b.required)),
		cmp.Compare(len(a.Path), len(b.Path)),
		cmp.Compare(len(b.Have), len(a.Have)),
		cmp.Compare(slices.Max(b.EvidenceNodeIDs), slices.Max(a.EvidenceNodeIDs)),
		cmp.Compare(a.ID, b.ID),
	)
}

// saidBy reports whether u, an entry of unlocked_chains, names the step of c already: it is
// a pair of findings that gives the same power on that host or, when c looks for a power,
// a path whose first hop gives it, or one that asks to show what the same finding gives.
func (c gapChain) saidBy(u UnlockedChain) bool {
	if u.Host != "" && u.Host != c.Host {
		return false
	}
	return c.Missing != "" && len(u.Path) > 1 && u.Path[1] == c.next ||
		c.finding != 0 && u.assumed && slices.Contains(u.EvidenceNodeIDs, c.finding) ||
		slices.ContainsFunc(findingPairs, func(p findingPair) bool { return p.rule == u.RuleID && p.to == c.next })
}

// samePair names the pair of findings whose lead is the same step as a rule.
var samePair = map[string]string{"gap_try_file_upload_with_read_file": "file_read_upload_to_exec"}

// offeredChains adds to leads, those of unlocked_chains in this round, the ones that it would
// have if no intent was open. Only the requirements that gap_chains serves are read again,
// since each of them is compared with every finding and every power.
func offeredChains(leads []UnlockedChain, facts, findings []*db.Node, history chainHistory) []UnlockedChain {
	goals := readGapInput(facts, findings).goals()
	facts = slices.DeleteFunc(slices.Clone(facts), func(n *db.Node) bool {
		c, ok := isCapabilityNode(n)
		return ok && c.Status == "required" && !slices.ContainsFunc(goals, func(g gapGoal) bool { return g.required == n.ID })
	})
	return slices.Concat(leads, perceiveUnlockedChains(facts, findings, nil, nil, history))
}

// assignCarriedHosts binds powers yielded by a gap_needs intent to the host that
// intent asked about, iterating a fixed snapshot of in.held and deduplicating
// by (term, host) so one capability node yielded by many intents never multiplies.
func (in *gapInput) assignCarriedHosts(carried map[string][]*db.Node, yieldsOf map[int64][]int64) {
	type termHost struct{ term, host string }
	base := in.held
	best := make(map[termHost]int, len(base))
	for i, h := range base {
		if isGadget(h.term) {
			continue
		}
		k := termHost{h.term, h.host}
		if cur, ok := best[k]; !ok || h.id > base[cur].id {
			best[k] = i
		}
	}
	added := map[termHost]heldTerm{}
	for id, intents := range carried {
		rest, ok := strings.CutPrefix(id, "gap_needs_")
		if !ok {
			continue
		}
		term, host, ok := strings.Cut(rest, "@")
		if !ok || host == "" || isGadget(term) {
			continue
		}
		for _, n := range intents {
			yields := yieldsOf[n.ID]
			if len(yields) == 0 || !intentCarriesChain(n, id) {
				continue
			}
			for _, h := range base {
				if isGadget(h.term) || h.term != term || !slices.Contains(yields, h.id) {
					continue
				}
				k := termHost{term, host}
				if idx, ok := best[k]; ok && h.id <= base[idx].id {
					continue
				}
				if prev, ok := added[k]; !ok || h.id > prev.id {
					added[k] = heldTerm{id: h.id, host: host, term: term}
				}
			}
		}
	}
	if len(added) == 0 {
		return
	}
	keys := slices.SortedFunc(maps.Keys(added), func(a, b termHost) int {
		return cmp.Or(cmp.Compare(a.term, b.term), cmp.Compare(a.host, b.host))
	})
	for _, k := range keys {
		h := added[k]
		if idx, ok := best[k]; ok {
			in.held[idx] = h
			continue
		}
		in.held = append(in.held, h)
	}
}

// gapChains returns the entries to show, at most maxGapChains. A step that offered
// (offeredChains) names is not repeated under another name, neither in this round nor while
// an intent takes it.
func gapChains(facts, findings, active []*db.Node, offered []UnlockedChain, history chainHistory) []gapChain {
	in := readGapInput(facts, findings)
	carried := namedChains(history.intents)
	closed := func(id string, evidence []int64) bool {
		h := chainHistory{intents: carried[id], yieldsOf: history.yieldsOf}
		return h.closedNegative(UnlockedChain{ID: id, EvidenceNodeIDs: evidence}, facts, findings)
	}
	// A power counts on the host it was looked for, also when its object names the place
	// where it was found.
	in.assignCarriedHosts(carried, history.yieldsOf)
	goals, hosts := in.goals(), in.hosts()
	// tried says that a hop on host ended negative toward a requirement there.
	tried := func(host string, from heldTerm, hop capabilityHop) bool {
		return slices.ContainsFunc(goals, func(g gapGoal) bool {
			return g.required != 0 && (g.host == "" || g.host == host) && closed(capabilityPathID(g.required, hop), []int64{from.id, g.required})
		})
	}
	// A finding whose own lead ended negative does not give what its class usually gives.
	in.likely = slices.DeleteFunc(in.likely, func(h heldTerm) bool {
		return h.lead != "" && closed(h.lead, []int64{h.id}) ||
			slices.ContainsFunc(capabilityHops, func(hop capabilityHop) bool { return hop.from == h.term && tried(h.host, h, hop) })
	})
	type state struct {
		held, likely map[string]heldTerm
		steps        []gapStep
	}
	states := map[string]state{}
	var all []gapChain
	for _, goal := range goals {
		on := hosts
		if goal.host != "" {
			on = []string{goal.host}
		}
		for _, host := range on {
			if !gapHostRe.MatchString(host) {
				continue
			}
			at, ok := states[host]
			if !ok {
				at.held, at.likely = termsOn(in.held, host), termsOn(in.likely, host)
				var skip func(rule int) bool
				if goal.required != 0 {
					skip = func(rule int) bool {
						hop := capabilityHops[rule-expAllRules.own]
						return tried(host, at.held[hop.from], hop)
					}
				}
				at.steps = expAllRules.steps(at.held, func(term string) bool {
					_, again := at.likely[term] // a finding since then
					return !again && in.closedOn(term, host, expAllRules.evidence(term, at.held)) && !slices.ContainsFunc(goals, func(g gapGoal) bool {
						return g.required != 0 && g.verb == term && (g.host == "" || g.host == host)
					})
				}, skip, expMaxDepth)
				states[host] = at
			}
			for _, step := range at.steps {
				if step.ways[expAllRules.terms[goal.verb]] != 0 {
					all = append(all, newGapChain(goal, host, step, at.held, at.likely, func(from heldTerm, hop capabilityHop) bool { return tried(host, from, hop) }))
				}
			}
		}
	}
	slices.SortFunc(all, compareGapChains)

	// One step is offered once, also when it serves two goals, and nothing is looked for that
	// a step before it gives.
	said, perTarget := map[string]bool{}, map[gapGoal]int{}
	var out []gapChain
	for _, c := range all {
		next, target := c.next+"@"+c.Host, gapGoal{verb: c.Goal, host: c.Host}
		if perTarget[target] >= maxGapsPerTarget || said[c.ID] || c.Missing != "" && said[next] ||
			slices.ContainsFunc(offered, c.saidBy) || closed(c.ID, c.basis) {
			continue
		}
		rule, _, _ := strings.Cut(c.ID, "@")
		if pair := samePair[rule]; pair != "" && closed(pair+"@"+c.Host, c.basis) {
			continue
		}
		said[c.ID], said[next] = true, true
		if slices.ContainsFunc(active, func(n *db.Node) bool { return !isInactiveChainNode(n) && intentCarriesChain(n, c.ID) }) {
			continue
		}
		perTarget[target]++
		if out = append(out, c); len(out) == maxGapChains {
			break
		}
	}
	return out
}

// withAllGadgets adds the gadget facts of the whole ledger to a window of facts: a
// function that was seen working stands however many facts followed it. loaded is the
// whole ledger by ID when the overview has it, else nil.
func (t *ToolSet) withAllGadgets(facts, loaded []*db.Node) []*db.Node {
	if loaded == nil {
		gadgets, err := t.ts.FactsBySubtype(db.FactSubtypeFunctionalGadget)
		if err != nil {
			slog.Warn("[overview] functional gadgets not read", "err", err)
		}
		return slices.Concat(facts, gadgets)
	}
	all := slices.Clone(facts)
	for _, n := range slices.Backward(loaded) {
		var p struct{ Subtype string }
		if n.Kind == db.KindFact && bytes.Contains(n.Payload, []byte(db.FactSubtypeFunctionalGadget)) &&
			json.Unmarshal(n.Payload, &p) == nil && p.Subtype == db.FactSubtypeFunctionalGadget {
			all = append(all, n)
		}
	}
	return all
}
