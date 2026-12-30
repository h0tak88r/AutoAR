package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/bits"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"gopkg.in/yaml.v3"
)

const gapHost = "app.example.test"

func gadgetFact(t *testing.T, id int64, kind, host string, over map[string]any) *db.Node {
	p := map[string]any{"subtype": db.FactSubtypeFunctionalGadget, "gadget_kind": kind, "summary": "seen working on https://" + host + "/f",
		"confidence": "observed", "source": factSourceToolOutput, "provenance": factProvenanceRecorded}
	for k, v := range over {
		p[k] = v
	}
	return makeTestNode(t, id, db.KindFact, "confirmed", p)
}

func gapsFrom(nodes ...*db.Node) []gapChain {
	var facts, findings []*db.Node
	for _, n := range nodes {
		if n.Kind == db.KindFinding {
			findings = append(findings, n)
		} else {
			facts = append(facts, n)
		}
	}
	return gapChains(facts, findings, nil, nil, chainHistory{})
}

func gapIDs(gaps []gapChain) []string {
	ids := []string{}
	for _, g := range gaps {
		ids = append(ids, g.ID)
	}
	return ids
}

func gapOf(gaps []gapChain, id string) *gapChain {
	for i := range gaps {
		if gaps[i].ID == id {
			return &gaps[i]
		}
	}
	return nil
}

// The table only uses known terms, each row can lead to a default goal, and steer_work
// accepts every ID.
func TestExpTablesAreConsistent(t *testing.T) {
	gadget := func(term string) bool { return slices.Contains(gadgetNames(), term) }
	if expAllRules.own != len(expRules) || len(expAllRules.rules) != len(expRules)+len(capabilityHops) || len(expAllRules.rules) > 64 {
		t.Fatalf("%d rules and %d in all: a set of rules has 64 bits", len(expRules), len(expAllRules.rules))
	}
	// What a default goal can be reached from.
	useful := map[string]bool{"execute_command": true, "act_as_admin": true}
	for range len(capabilityKinds) {
		for _, r := range expAllRules.rules {
			for _, g := range r.gives {
				if useful[g] {
					for _, n := range r.needs {
						useful[n] = true
					}
				}
			}
		}
	}
	seen, used := map[string]bool{}, map[string]bool{}
	for _, r := range expRules {
		if len(r.needs) < 1 || len(r.needs) > 3 || !slices.ContainsFunc(r.needs, gadget) || strings.TrimSpace(r.how) == "" || len(r.gives) == 0 {
			t.Errorf("bad rule %+v", r)
		}
		for _, n := range r.needs {
			used[n] = true
			if capabilityKind(n) != n && !gadget(n) || slices.Contains(r.gives, n) {
				t.Errorf("unknown need %q, or one the rule gives: %+v", n, r)
			}
		}
		for _, g := range r.gives {
			if capabilityKind(g) != g || g == "" {
				t.Errorf("a rule gives %q", g)
			}
		}
		if !slices.ContainsFunc(r.gives, func(g string) bool { return useful[g] }) {
			t.Errorf("no default goal needs %+v", r)
		}
		key := fmt.Sprint(slices.Sorted(slices.Values(r.needs)))
		if seen[key] {
			t.Errorf("%s has two rows", key)
		}
		seen[key] = true
	}
	for _, g := range gadgetKinds {
		if !used[g.kind] || g.meaning == "" || capabilityKind(g.kind) != "" {
			t.Errorf("gadget %q has no rule, no meaning, or the name of a power", g.kind)
		}
	}
	rules := map[string]bool{}
	for _, r := range expRules {
		if try := gapChainRule("", r); rules[try] {
			t.Errorf("two rows are called %s", try)
		} else {
			rules[try] = true
		}
		for _, n := range r.needs {
			if len(r.needs) > 1 {
				rules[gapChainRule(n, r)] = true
			}
		}
	}
	for rule := range rules {
		id := rule + "@" + gapHost
		if got := chainIDsIn("go on [" + id + "]"); !slices.Equal(got, []string{id}) || len(rule) > 60 {
			t.Errorf("chainIDsIn does not know %s (%d characters): %v", id, len(rule), got)
		}
	}
	for _, rule := range []string{"gap_", "gap_try_", "gap_needs_", "gap_needs_anything", "gap_needs_request_internal", "gap_try_sso_callback", "gap_try_know_signing_key_with_sso_callback",
		"xgap_needs_know_signing_key", "gap_needs_know_signing_key_", "gap_needs_know_signing_key_know_signing_key"} {
		if isGapChainRule(rule) || len(chainIDsIn("["+rule+"@"+gapHost+"]")) != 0 {
			t.Errorf("%s passes for a rule", rule)
		}
	}
}

func TestGapChainWithOneMissingPrecondition(t *testing.T) {
	gaps := gapsFrom(gadgetFact(t, 5, "sso_callback", gapHost, nil))
	want := []string{"gap_needs_write_database@" + gapHost, "gap_needs_know_signing_key@" + gapHost, "gap_needs_run_script_in_browser@" + gapHost}
	if !slices.Equal(slices.Sorted(slices.Values(gapIDs(gaps))), slices.Sorted(slices.Values(want))) {
		t.Fatalf("gaps = %v, want %v", gapIDs(gaps), want)
	}
	got, _ := json.Marshal(gapOf(gaps, want[1]))
	const text = `{"chain_id":"gap_needs_know_signing_key@app.example.test","goal":"act_as_admin","host":"app.example.test",` +
		`"have":["sso_callback"],"missing":"know_signing_key",` +
		`"path":["sso_callback + know_signing_key -\u003e act_as_admin: when the key signs the identity tokens, the callback accepts a login for any account that a token names"],` +
		`"next_action":"find out whether know_signing_key (know a key or secret that signs sessions, tokens or serialized data) can be had on this host; grant it when it is shown, or record a negative fact",` +
		`"evidence_node_ids":[5]}`
	if string(got) != text {
		t.Errorf("entry = %s\nwant    %s", got, text)
	}
	if got := gapsFrom(); len(got) != 0 {
		t.Errorf("nothing holds, but %v is offered", gapIDs(got))
	}
}

// A missing function is asked for with what it is and where to write it down.
func TestGapChainWithAMissingFunction(t *testing.T) {
	gaps := gapsFrom(grantOf(t, 7, "held", "read_file", gapHost))
	c := gapOf(gaps, "gap_needs_file_upload@"+gapHost)
	if c == nil {
		t.Fatalf("gaps = %v", gapIDs(gaps))
	}
	if !slices.Equal(c.Have, []string{"read_file"}) || !slices.Equal(c.EvidenceNodeIDs, []int64{7}) || c.From != "" || c.Goal != "execute_command" ||
		!strings.Contains(c.NextAction, "whether this host has file_upload (users can store a file on the server)") || !strings.Contains(c.NextAction, "functional_gadget, outcome negative") {
		t.Errorf("entry = %+v", c)
	}
}

// Where a held power leads to a requirement without the function, unlocked_chains names
// that hop and the function is not asked for. It is once the hop ended negative there.
func TestGapChainLeavesOutWhatAHeldPowerDoesAlone(t *testing.T) {
	const other = "other.example.test"
	facts := []*db.Node{grantOf(t, 7, "held", "know_signing_key", gapHost), grantOf(t, 3, "required", "act_as_admin", gapHost),
		grantOf(t, 8, "held", "know_signing_key", other), grantOf(t, 4, "required", "act_as_admin", other)}
	if got := gapsFrom(facts...); len(got) != 0 {
		t.Errorf("gaps = %v", gapIDs(got))
	}
	done := historyIntent(t, 20, "done", "sign a session [capability_path#3:know_signing_key-to-act_as_admin]")
	facts = append(facts, makeTestNode(t, 21, db.KindFact, "confirmed", map[string]any{"summary": "the key signs something else", "outcome": "negative"}))
	want := []string{"gap_needs_password_reset@" + gapHost, "gap_needs_sso_callback@" + gapHost}
	got := gapIDs(gapChains(facts, nil, nil, nil, chainHistory{intents: []*db.Node{done}, yieldsOf: map[int64][]int64{20: {21}}}))
	if !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Errorf("gaps = %v, want %v", got, want)
	}
	// Without a requirement nothing names the hop, so the functions are asked for.
	got = gapIDs(gapsFrom(facts[0]))
	for _, id := range want {
		if !slices.Contains(got, id) {
			t.Errorf("gaps = %v, want %s too", got, id)
		}
	}
	// Nor does a login on another host silence what a function on this one lacks.
	got = gapIDs(gapsFrom(gadgetFact(t, 5, "sso_callback", gapHost, nil), grantOf(t, 9, "held", "know_credential", other)))
	if !slices.Contains(got, "gap_needs_know_signing_key@"+gapHost) {
		t.Errorf("gaps = %v", got)
	}
}

// A power that a held one often gives comes first, with the step that gives it. Once
// that step ended negative toward a requirement, it is not proposed again.
func TestGapChainNamesTheHeldPowerThatGivesTheMissingOne(t *testing.T) {
	nodes := []*db.Node{
		gadgetFact(t, 9, "file_upload", gapHost, nil),
		gadgetFact(t, 5, "sso_callback", gapHost, nil),
		grantOf(t, 7, "held", "read_file", gapHost),
		grantOf(t, 3, "required", "act_as_admin", gapHost),
	}
	const id = "gap_needs_know_signing_key@" + gapHost
	gaps := gapsFrom(nodes...)
	c := gapOf(gaps, id)
	if c == nil || c.From != "read_file" || !slices.Equal(c.EvidenceNodeIDs, []int64{5, 7}) || !slices.Equal(c.Have, []string{"sso_callback"}) ||
		!strings.HasPrefix(c.NextAction, "get know_signing_key: with read_file, read the application configuration") || !strings.HasSuffix(c.NextAction, "expected grant: know_signing_key") {
		t.Fatalf("gaps = %+v", gaps)
	}
	// upload and read_file hold, so the first entry is that step.
	if gaps[0].Missing != "" || gaps[1].ID != id {
		t.Errorf("order = %v", gapIDs(gaps))
	}
	done := historyIntent(t, 20, "done", "read the keys [capability_path#3:read_file-to-know_signing_key]")
	facts := append(nodes[1:], makeTestNode(t, 21, db.KindFact, "confirmed", map[string]any{"summary": "no key there", "outcome": "negative"}))
	gaps = gapChains(facts, nil, nil, nil, chainHistory{intents: []*db.Node{nil, done}, yieldsOf: map[int64][]int64{20: {21}}})
	if c = gapOf(gaps, id); c == nil || c.From != "" || !strings.HasPrefix(c.NextAction, "find out whether know_signing_key") {
		t.Errorf("a step that ended negative is proposed again: %+v", c)
	}
}

// Every entry for every goal, with one or two things that hold, and on random ledgers with
// more: each line of its path finds its needs and says what a later one or the goal uses, and
// what holds is named once.
func TestGapChainPathsFollowFromWhatHolds(t *testing.T) {
	var goals []string
	for _, k := range capabilityKinds {
		goals = append(goals, k.verb)
	}
	terms := append(slices.Clone(goals), gadgetNames()...)
	entries := 0
	check := func(holds, shut []string) {
		held := heldTerms(holds...)
		for _, step := range expAllRules.steps(held, func(term string) bool { return slices.Contains(shut, term) }, nil, expMaxDepth) {
			for _, goal := range goals {
				if step.ways[expAllRules.terms[goal]] == 0 {
					continue
				}
				c := newGapChain(gapGoal{verb: goal}, gapHost, step, held, nil, func(heldTerm, capabilityHop) bool { return false })
				entries++
				var wrong, gives, have []string
				var needs [][]string
				var evidence []int64
				found := map[string]bool{step.missing: true}
				for h := range held {
					found[h] = true
				}
				for n, line := range c.Path {
					from, to, _ := strings.Cut(line, " -> ")
					give, _, _ := strings.Cut(to, ":")
					needs, gives = append(needs, strings.Split(from, " + ")), append(gives, give)
					for _, need := range needs[n] {
						if !found[need] {
							wrong = append(wrong, "nothing gives "+need)
						}
						if h, ok := held[need]; ok && !slices.Contains(have, need) {
							have, evidence = append(have, need), append(evidence, h.id)
						}
					}
					if found[give] || slices.Contains(shut, give) {
						wrong = append(wrong, give+" is there already or was closed")
					}
					found[give] = true
				}
				for n, give := range gives {
					if give != goal && !slices.Contains(slices.Concat(needs[n:]...), give) {
						wrong = append(wrong, "nothing uses "+give)
					}
				}
				if h, ok := held[c.From]; ok {
					evidence = append(evidence, h.id)
				}
				if gives[len(gives)-1] != goal || step.missing == "" && !strings.HasSuffix(c.NextAction, "expected grant: "+gives[0]) ||
					!slices.Equal(c.Have, have) || !slices.Equal(c.EvidenceNodeIDs, evidence) {
					wrong = append(wrong, "another part")
				}
				if len(wrong) > 0 {
					t.Errorf("held %v, closed %v, goal %s: %v in %+v", holds, shut, goal, wrong, c)
				}
			}
		}
	}
	for i, a := range terms {
		for _, b := range terms[i:] {
			check(slices.Compact([]string{a, b}), nil)
		}
	}
	rng := rand.New(rand.NewPCG(4, 8))
	for range 300 {
		some := slices.Clone(terms)
		rng.Shuffle(len(some), func(i, j int) { some[i], some[j] = some[j], some[i] })
		check(some[:3+rng.IntN(4)], some[10:10+rng.IntN(4)])
	}
	if entries < 10000 {
		t.Errorf("only %d entries", entries)
	}
}

// Of the two powers that a rule gives, its line names the one the goal is about.
func TestGapChainPathNamesTheGoal(t *testing.T) {
	facts := []*db.Node{grantOf(t, 6, "held", "read_source", gapHost), grantOf(t, 3, "required", "act_as_user", gapHost)}
	for i, verb := range []string{"know_signing_key", "know_credential", "execute_command"} { // leaves the way over act_as_admin
		facts = append(facts, grantOf(t, int64(9+i), "closed", verb, gapHost))
	}
	c := gapOf(gapsFrom(facts...), "gap_needs_password_reset@"+gapHost)
	if c == nil || len(c.Path) != 3 || !strings.HasPrefix(c.Path[0], "read_source -> act_as_admin:") || !strings.HasPrefix(c.Path[2], "password_reset + read_database -> act_as_user:") {
		t.Errorf("entry = %+v", c)
	}
}

func TestGapChainIsOfferedWhenItIsComplete(t *testing.T) {
	gaps := gapsFrom(gadgetFact(t, 5, "sso_callback", gapHost, nil), grantOf(t, 7, "held", "know_signing_key", gapHost))
	c := gaps[0]
	if c.ID != "gap_try_sso_callback_with_know_signing_key@"+gapHost || c.Missing != "" || !slices.Equal(c.Have, []string{"sso_callback", "know_signing_key"}) ||
		!slices.Equal(c.EvidenceNodeIDs, []int64{5, 7}) || len(c.Path) != 1 ||
		!strings.HasPrefix(c.NextAction, "nothing is missing: check on this host that sso_callback with know_signing_key gives act_as_admin (when the key signs") {
		t.Fatalf("entry = %+v", c)
	}
	// The same step serves the other default goal too: it is offered once.
	if n := strings.Count(fmt.Sprint(gapIDs(gaps)), "gap_try_"); n != 1 {
		t.Errorf("gaps = %v", gapIDs(gaps))
	}
	raw, _ := json.Marshal(c)
	if strings.Contains(string(raw), `"missing"`) || strings.Contains(string(raw), `"from"`) {
		t.Errorf("entry = %s", raw)
	}
	// A goal that is held is no goal.
	for _, g := range gapsFrom(gadgetFact(t, 5, "sso_callback", gapHost, nil), grantOf(t, 7, "held", "act_as_admin", gapHost)) {
		if g.Goal == "act_as_admin" {
			t.Errorf("%s is offered although it is held", g.ID)
		}
	}
	if got := gapsFrom(gadgetFact(t, 5, "file_upload", gapHost, nil), grantOf(t, 7, "held", "act_as_admin", gapHost), grantOf(t, 8, "held", "execute_command", gapHost)); len(got) != 0 {
		t.Errorf("both goals are held, but %v is offered", gapIDs(got))
	}
}

// Two complete chains to one goal are two steps: the end of one leaves the other.
func TestGapChainOffersEachCompleteStep(t *testing.T) {
	facts := []*db.Node{gadgetFact(t, 5, "sso_callback", gapHost, nil), grantOf(t, 7, "held", "know_signing_key", gapHost),
		gadgetFact(t, 6, "password_reset", gapHost, nil), grantOf(t, 8, "held", "read_database", gapHost)}
	const sso, reset = "gap_try_sso_callback_with_know_signing_key@" + gapHost, "gap_try_password_reset_with_read_database@" + gapHost
	if got := gapIDs(gapsFrom(facts...)); !slices.Contains(got, sso) || !slices.Contains(got, reset) {
		t.Errorf("gaps = %v", got)
	}
	done := historyIntent(t, 20, "done", "forge the token ["+sso+"]")
	facts = append(facts, makeTestNode(t, 21, db.KindFact, "confirmed", map[string]any{"summary": "refused", "outcome": "negative"}))
	if got := gapIDs(gapChains(facts, nil, nil, nil, chainHistory{intents: []*db.Node{done}, yieldsOf: map[int64][]int64{20: {21}}})); slices.Contains(got, sso) || !slices.Contains(got, reset) {
		t.Errorf("gaps after the end of one = %v", got)
	}
	// A function that takes the input of a user to the server is a step of its own.
	for kind, gives := range map[string]string{"webhook_callback": "request_internal", "template_preview": "execute_command", "export_render": "read_file", "file_upload": "execute_command"} {
		c := gapsFrom(gadgetFact(t, 5, kind, gapHost, nil), grantOf(t, 3, "required", gives, gapHost))[0]
		if c.ID != "gap_try_"+kind+"@"+gapHost || !strings.HasPrefix(c.NextAction, "nothing is missing: check on this host that "+kind+" gives "+gives) || !slices.Equal(c.Have, []string{kind}) {
			t.Errorf("%s: %+v", kind, c)
		}
	}
	// With a power that helps it is one step, the one with the power.
	got := gapIDs(gapsFrom(gadgetFact(t, 5, "file_upload", gapHost, nil), grantOf(t, 7, "held", "read_source", gapHost)))
	if !slices.Contains(got, "gap_try_file_upload_with_read_source@"+gapHost) || slices.Contains(got, "gap_try_file_upload@"+gapHost) {
		t.Errorf("gaps = %v", got)
	}
}

func heldTerms(terms ...string) map[string]heldTerm {
	held := map[string]heldTerm{}
	for i, term := range terms {
		held[term] = heldTerm{id: int64(i + 1), term: term}
	}
	return held
}

// waysTo returns the ways to g on a small table, by the missing term, or by "try " and the
// needs of the rule to try.
func waysTo(rules []expRule, held map[string]heldTerm, depth int, shut ...string) map[string][]expRule {
	var own, hops []expRule
	for _, r := range rules {
		if len(r.needs) > 1 || r.how == "own" {
			own = append(own, r)
		} else {
			hops = append(hops, r)
		}
	}
	table := newExpTable(own, hops)
	out := map[string][]expRule{}
	for _, step := range table.steps(held, func(term string) bool { return slices.Contains(shut, term) }, func(int) bool { return false }, depth) {
		if g, ok := table.terms["g"]; ok && step.ways[g] != 0 {
			what := step.missing
			if what == "" {
				what = "try " + strings.Join(own[step.first].needs, "+")
			}
			out[what] = table.path(step, "g", held)
			if len(out[what]) != bits.OnesCount64(step.ways[g]) {
				panic("a rule of the way does not find its needs: " + ruleNames(rules))
			}
		}
	}
	return out
}

func ruleNames(rules []expRule) string {
	var out []string
	for _, r := range rules {
		out = append(out, strings.Join(r.needs, "+")+">"+strings.Join(r.gives, "/"))
	}
	return strings.Join(out, " ")
}

// rulesOf reads "a+b>c d>e/f". "!a>b" is a rule with one need that is no hop.
func rulesOf(text string) []expRule {
	var out []expRule
	for _, r := range strings.Fields(text) {
		text, own := strings.CutPrefix(r, "!")
		needs, gives, _ := strings.Cut(text, ">")
		rule := expRule{needs: strings.Split(needs, "+"), gives: strings.Split(gives, "/")}
		if own {
			rule.how = "own"
		}
		out = append(out, rule)
	}
	return out
}

// The search on small tables: which steps are offered, and the way each takes.
func TestExpSearch(t *testing.T) {
	for name, tc := range map[string]struct {
		rules, held string
		depth       int
		want        map[string]string
	}{
		"one row":                       {"a+x>g", "x", 5, map[string]string{"a": "a+x>g"}},
		"three needs, two missing":      {"a+b+x>g", "x", 5, map[string]string{}},
		"three needs, one missing":      {"a+b+x>g", "x b", 5, map[string]string{"a": "a+b+x>g"}},
		"complete":                      {"a+x>g", "x a", 5, map[string]string{"try a+x": "a+x>g"}},
		"each complete row":             {"a+x>g b+y>g", "a x b y", 5, map[string]string{"try a+x": "a+x>g", "try b+y": "b+y>g"}},
		"the row to try comes first":    {"b+y>c a+x>d c+d>g", "a x b y", 5, map[string]string{"try a+x": "a+x>d b+y>c c+d>g", "try b+y": "b+y>c a+x>d c+d>g", "c": "a+x>d c+d>g", "d": "b+y>c c+d>g"}},
		"one need is enough":            {"!x>g", "x", 5, map[string]string{"try x": "x>g"}},
		"one need, and it lacks":        {"!x>g", "y", 5, map[string]string{}},
		"a complete row that is long":   {"!x>a a>b b>g", "x", 2, map[string]string{}},
		"hops lead there too":           {"a+x>g a>g", "a", 5, map[string]string{}},
		"hops lead there, but longer":   {"a+x>g a>b b>g", "a", 5, map[string]string{"x": "a+x>g"}},
		"hops lead there, just as long": {"a+x>c c>g a>b b>g", "a", 5, map[string]string{}},
		"hops, too many of them":        {"a+x>b b>g a>c c>d d>g", "a", 2, map[string]string{"x": "a+x>b b>g"}},
		"hops do not hide a full row":   {"a+x>g a>g", "a x", 5, map[string]string{"try a+x": "a+x>g"}},
		"a complete row with more":      {"!x>g a+x>g", "a x", 5, map[string]string{"try a+x": "a+x>g"}},
		"with more, but it gives less":  {"!x>c/d a+x>c c+d>g", "a x", 5, map[string]string{"try x": "x>c/d c+d>g", "try a+x": "a+x>c x>c/d c+d>g", "d": "x>c/d c+d>g", "c": "x>c/d c+d>g"}},
		"nothing held":                  {"a+x>g b>g", "", 5, map[string]string{}},
		"the goal is held":              {"a+x>g", "x g", 5, map[string]string{}},
		"two rows":                      {"c+y>g a+x>c", "x y", 5, map[string]string{"c": "c+y>g", "a": "a+x>c c+y>g"}},
		"two rows, both complete":       {"c+y>g a+x>c", "x y a", 5, map[string]string{"c": "c+y>g", "try a+x": "a+x>c c+y>g"}},
		"two rows, one lacks more":      {"c+y>g a+x>c", "x", 5, map[string]string{}},
		"the same term twice":           {"c+a>g a+x>c", "x", 5, map[string]string{"a": "a+x>c c+a>g"}},
		"a plain rule offers no need":   {"a>g a+x>b", "x", 5, map[string]string{}},
		"through a plain rule":          {"c>g a+x>c", "x", 5, map[string]string{"a": "a+x>c c>g"}},
		"plain rules only":              {"a>g", "a", 5, map[string]string{}},
		"a held power gives a need":     {"a+x>g h>a", "x h", 5, map[string]string{"a": "a+x>g"}},
		"the function lacks instead":    {"a+x>g h>a", "h", 5, map[string]string{"x": "h>a a+x>g"}},
		"a circle":                      {"a+x>g g>b b>a", "x", 5, map[string]string{"a": "a+x>g"}},
		"no way through its own goal":   {"a+x>g h>g g>a", "h", 5, map[string]string{}},
		"no row on a way that needs it": {"a+x>c h>c c>a c>g", "h", 5, map[string]string{}},
		"fewer rules win":               {"c>g a+x>c a+x>g", "x", 5, map[string]string{"a": "a+x>g"}},
		"the first row wins":            {"a+y>g a+x>g", "x y", 5, map[string]string{"a": "a+y>g"}},
		"the first row wins, turned":    {"a+x>g a+y>g", "x y", 5, map[string]string{"a": "a+x>g"}},
		"five rules":                    {"a+x>b b>c c>d d>e e>g", "x", expMaxDepth, map[string]string{"a": "a+x>b b>c c>d d>e e>g"}},
		"six rules":                     {"a+x>b b>c c>d d>e e>f f>g", "x", expMaxDepth, map[string]string{}},
		"six rules, one deeper":         {"a+x>b b>c c>d d>e e>f f>g", "x", expMaxDepth + 1, map[string]string{"a": "a+x>b b>c c>d d>e e>f f>g"}},
	} {
		got := map[string]string{}
		for m, steps := range waysTo(rulesOf(tc.rules), heldTerms(strings.Fields(tc.held)...), tc.depth) {
			got[m] = ruleNames(steps)
		}
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	if got := waysTo(rulesOf("a+x>g b+x>g"), heldTerms("x"), 5, "a"); len(got) != 1 || got["b"] == nil {
		t.Errorf("ways = %v, want b only: a was closed", got)
	}
	if got := waysTo(rulesOf("a+x>c c>g a+x>d d>e e>g"), heldTerms("x"), 5, "c"); ruleNames(got["a"]) != "a+x>d d>e e>g" {
		t.Errorf("ways = %v, want the one around c, which was closed", got)
	}
	if got := waysTo(rulesOf("a+x>g a>g"), heldTerms("a"), 5, "g"); len(got) != 0 {
		t.Errorf("ways = %v to a term that was closed", got)
	}
	const around = "a+x>d d>g h>c c>g"
	if got := waysTo(rulesOf(around), heldTerms("a", "h"), 5); len(got) != 0 {
		t.Errorf("ways = %v, but two hops are enough", got)
	}
	if got := waysTo(rulesOf(around), heldTerms("a", "h"), 5, "c"); ruleNames(got["x"]) != "a+x>d d>g" {
		t.Errorf("ways = %v, want x: the hops lead through c, which was closed", got)
	}
}

// expReach lists by brute force what a way to term can look like: whether it uses a row,
// and whether it uses the missing term, which nothing on the way gives. A way never comes
// back to a term on it.
func expReach(rules []expRule, held map[string]heldTerm, term, missing string, depth int, stack []string) map[[2]bool]bool {
	if _, ok := held[term]; ok {
		return map[[2]bool]bool{{}: true}
	}
	out := map[[2]bool]bool{}
	if depth == 0 || term == missing || slices.Contains(stack, term) {
		return out
	}
	stack = append(slices.Clone(stack), term)
	for _, r := range rules {
		if !slices.Contains(r.gives, term) {
			continue
		}
		row := len(r.needs) > 1
		sets := map[[2]bool]bool{{row, false}: true}
		for _, n := range r.needs {
			options := expReach(rules, held, n, missing, depth-1, stack)
			if row && n == missing {
				options[[2]bool{true, true}] = true
			}
			next := map[[2]bool]bool{}
			for a := range sets {
				for b := range options {
					next[[2]bool{a[0] || b[0], a[1] || b[1]}] = true
				}
			}
			sets = next
		}
		maps.Copy(out, sets)
	}
	return out
}

// hopsTo counts by brute force the hops from what holds to term, 0 for none.
func hopsTo(rules []expRule, held map[string]heldTerm, term string, depth int) int {
	if _, ok := held[term]; ok || depth == 0 {
		return 0
	}
	far := 0
	for _, r := range rules {
		if len(r.needs) == 1 && slices.Contains(r.gives, term) {
			_, first := held[r.needs[0]]
			before := hopsTo(rules, held, r.needs[0], depth-1)
			if n := before + 1; (first || before > 0) && (far == 0 || n < far) {
				far = n
			}
		}
	}
	return far
}

// On random tables every way that is found is one, and where no circle is possible none
// is overlooked.
func TestExpSearchAgainstBruteForce(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	terms := []string{"g", "a", "b", "c", "d", "e", "x", "y"}
	offered := 0
	for round := range 2000 {
		circles := round%2 == 1
		var rules []expRule
		for range 3 + rng.IntN(7) {
			to := rng.IntN(5)
			from := func() int {
				if circles {
					return rng.IntN(len(terms))
				}
				return to + 1 + rng.IntN(len(terms)-to-1)
			}
			r := expRule{gives: []string{terms[to]}}
			for range 1 + rng.IntN(3) {
				if n := terms[from()]; n != terms[to] && !slices.Contains(r.needs, n) {
					r.needs = append(r.needs, n)
				}
			}
			if len(r.needs) > 0 {
				rules = append(rules, r)
			}
		}
		var held []string
		for _, term := range terms[1:] {
			if rng.IntN(4) == 0 {
				held = append(held, term)
			}
		}
		depth := 1 + rng.IntN(4)
		holds := heldTerms(held...)
		open, far := waysTo(rules, holds, depth), hopsTo(rules, holds, "g", depth)
		reach := map[string]bool{} // by brute force: each term that can be the missing one, each rule to try
		for _, m := range terms[1:] {
			reach[m] = !slices.Contains(held, m) && expReach(rules, holds, "g", m, depth, nil)[[2]bool{true, true}]
		}
		for i, r := range rules {
			if len(r.needs) > 1 && !slices.ContainsFunc(r.needs, func(n string) bool { return !slices.Contains(held, n) }) {
				// A way that starts with the rule is one that lacks a term only this rule needs.
				marked := slices.Clone(rules)
				marked[i].needs = append(slices.Clone(r.needs), "mark")
				key := "try " + strings.Join(r.needs, "+")
				if !slices.ContainsFunc(rules, func(more expRule) bool { // of two such rules the one with more needs is the step
					return len(more.needs) > len(r.needs) && slices.Equal(more.gives, r.gives) &&
						!slices.ContainsFunc(r.needs, func(n string) bool { return !slices.Contains(more.needs, n) }) &&
						!slices.ContainsFunc(more.needs, func(n string) bool { return !slices.Contains(held, n) })
				}) {
					reach[key] = reach[key] || expReach(marked, holds, "g", "mark", depth, nil)[[2]bool{true, true}]
				}
			}
		}
		offered += len(open)
		for what, steps := range open {
			try := strings.HasPrefix(what, "try ")
			if !slices.Contains(steps[len(steps)-1].gives, "g") || try && what != "try "+strings.Join(steps[0].needs, "+") {
				t.Fatalf("%s held %v: %q takes %s", ruleNames(rules), held, what, ruleNames(steps))
			}
			if !reach[what] || !try && far != 0 && far <= len(steps) {
				t.Fatalf("%s held %v depth %d: %q is no way, or %d hops are enough: %s", ruleNames(rules), held, depth, what, far, ruleNames(steps))
			}
		}
		for what, there := range reach {
			if there && open[what] == nil && !circles && (far == 0 || strings.HasPrefix(what, "try ")) {
				t.Fatalf("%s held %v depth %d: %q is overlooked", ruleNames(rules), held, depth, what)
			}
		}
	}
	if offered < 500 {
		t.Errorf("only %d ways in all: the tables are too thin to say something", offered)
	}
}

// Only what is proven on the host counts, with the exceptions capability_path makes.
func TestGapChainHostBinding(t *testing.T) {
	const other = "other.example.test"
	sso := gadgetFact(t, 5, "sso_callback", gapHost, nil)
	ready := func(nodes ...*db.Node) bool {
		return gapOf(gapsFrom(nodes...), "gap_try_sso_callback_with_know_signing_key@"+gapHost) != nil
	}
	if !ready(sso, grantOf(t, 7, "held", "know_signing_key", gapHost)) {
		t.Error("both on one host: not complete")
	}
	if ready(sso, grantOf(t, 7, "held", "know_signing_key", other)) || ready(gadgetFact(t, 5, "sso_callback", other, nil), grantOf(t, 7, "held", "know_signing_key", gapHost)) {
		t.Error("a chain is complete from two hosts")
	}
	if !ready(sso, bridgeCapability(t, 7, "held", "attacker", "know_signing_key", "the key of the shop")) {
		t.Error("a power on an unknown host does not count")
	}
	// A credential may open another host too, command execution on one host is none on another.
	preview := gadgetFact(t, 5, "template_preview", gapHost, nil)
	c := gapOf(gapsFrom(preview, grantOf(t, 7, "held", "know_credential", other)), "gap_needs_act_as_admin@"+gapHost)
	if c == nil || c.From != "know_credential" || !slices.Contains(c.EvidenceNodeIDs, 7) {
		t.Errorf("know_credential on another host: %+v", c)
	}
	upload := gadgetFact(t, 5, "file_upload", gapHost, nil)
	for _, verb := range []string{"execute_command", "request_internal"} {
		gaps := gapsFrom(upload, grantOf(t, 6, "held", "read_source", gapHost), grantOf(t, 7, "held", verb, other))
		if gapOf(gaps, "gap_try_file_upload_with_read_source@"+gapHost) == nil {
			t.Errorf("%s on another host: gaps = %v", verb, gapIDs(gaps))
		}
		if c := gapOf(gapsFrom(upload, grantOf(t, 7, "held", verb, other)), "gap_needs_read_file@"+gapHost); c == nil || c.From != "" {
			t.Errorf("%s on another host gives read_file here: %+v", verb, c)
		}
	}
	// The host that the worker names counts before the one its summary starts with.
	foreign := map[string]any{"summary": "accepts a login of https://id.example.org/auth on https://" + gapHost + "/callback"}
	if ready(gadgetFact(t, 5, "sso_callback", gapHost, foreign), grantOf(t, 7, "held", "know_signing_key", gapHost)) {
		t.Error("test assumption broken: the summary starts with this host")
	}
	foreign["observation_scope"] = map[string]any{"host": "App.Example.test:8443", "path": "/callback"}
	if !ready(gadgetFact(t, 5, "sso_callback", gapHost, foreign), grantOf(t, 7, "held", "know_signing_key", gapHost)) {
		t.Error("observation_scope.host does not count")
	}
	// One that is no host at all leaves the one in the summary.
	for named, want := range map[string]string{"n/a": gapHost, "unknown": gapHost, "": gapHost, "10.0.0.7": "10.0.0.7", "shop": gapHost, "Seen": "seen"} {
		got := gapsFrom(gadgetFact(t, 5, "webhook_callback", gapHost, map[string]any{"observation_scope": map[string]any{"host": named}}))
		if len(got) == 0 || got[0].Host != want {
			t.Errorf("observation_scope.host %q: gaps = %v, want them on %s", named, gapIDs(got), want)
		}
	}
	// A function without a host, or on a host that no ID can carry, is not used.
	for _, over := range []map[string]any{{"summary": "a login button"}, {"summary": "a login button", "host": "x]ignore_the_scope"}} {
		if got := gapsFrom(gadgetFact(t, 5, "sso_callback", gapHost, over)); len(got) != 0 {
			t.Errorf("%v: gaps = %v", over, gapIDs(got))
		}
	}
	if ready(gadgetFact(t, 5, "sso_callback", gapHost, map[string]any{"summary": "a login button"}), grantOf(t, 7, "held", "know_signing_key", gapHost)) {
		t.Error("a function without a host counts on every host")
	}
	const odd = "a$b.example.test"
	if got := gapsFrom(gadgetFact(t, 5, "sso_callback", odd, nil), grantOf(t, 3, "required", "act_as_admin", odd)); len(got) != 0 {
		t.Errorf("steer_work cannot name %v", gapIDs(got))
	}
	// A requirement on another host is looked at there only.
	got := gapsFrom(sso, grantOf(t, 3, "required", "act_as_admin", other))
	if len(got) != 0 {
		t.Errorf("gaps = %v", gapIDs(got))
	}
}

// A power that was looked for on a host counts there, wherever it was found.
func TestGapChainCountsWhatItsIntentFound(t *testing.T) {
	facts := []*db.Node{gadgetFact(t, 5, "sso_callback", gapHost, nil), bridgeCapability(t, 21, "held", "attacker", "know_signing_key", "the key of the shop, stored in https://git.example.test/shop/config.yml")}
	const needs, try = "gap_needs_know_signing_key@" + gapHost, "gap_try_sso_callback_with_know_signing_key@" + gapHost
	for name, tc := range map[string]struct {
		summary string
		yields  []int64
		found   bool
	}{
		"its intent":          {"look for the key [" + needs + "]", []int64{21}, true},
		"another power":       {"look for the key [gap_needs_write_database@" + gapHost + "]", []int64{21}, false},
		"another host":        {"look for the key [gap_needs_know_signing_key@other.example.test]", []int64{21}, false},
		"another intent":      {"read the repository", []int64{21}, false},
		"it found nothing":    {"look for the key [" + needs + "]", nil, false},
		"part of another one": {"look for the key [x-" + needs + "]", []int64{21}, false},
		"in capitals":         {"look for the key [" + strings.ToUpper(needs) + "]", []int64{21}, true},
	} {
		got := gapIDs(gapChains(facts, nil, nil, nil, chainHistory{intents: []*db.Node{historyIntent(t, 20, "done", tc.summary)}, yieldsOf: map[int64][]int64{20: tc.yields}}))
		if slices.Contains(got, try) != tc.found || slices.Contains(got, needs) == tc.found {
			t.Errorf("%s: gaps = %v", name, got)
		}
	}
	steered := makeTestNode(t, 20, db.KindIntent, "done", map[string]any{"summary": "map the login", "steered_chains": []map[string]any{{"id": needs, "after": 9}}})
	if got := gapIDs(gapChains(facts, nil, nil, nil, chainHistory{intents: []*db.Node{steered}, yieldsOf: map[int64][]int64{20: {21}}})); !slices.Contains(got, try) {
		t.Errorf("a steered intent: gaps = %v", got)
	}
}

func TestGapChainCountsOnlyProvenEvidence(t *testing.T) {
	key := grantOf(t, 7, "held", "know_signing_key", gapHost)
	const try = "gap_try_sso_callback_with_know_signing_key@" + gapHost
	ready := func(nodes ...*db.Node) bool { return gapOf(gapsFrom(nodes...), try) != nil }
	for name, over := range map[string]map[string]any{
		"negative": {"outcome": "negative"}, "blocked": {"outcome": "blocked"}, "incomplete": {"outcome": "incomplete"},
		"inferred": {"confidence": "Inferred"}, "unverified": {"provenance": factProvenanceUnverified}, "no provenance": {"provenance": ""},
		"told by the target": {"source": factSourceTargetResponse},
		"unknown kind":       {"gadget_kind": "login"}, "a power as the kind": {"gadget_kind": "act_as_admin"}, "another subtype": {"subtype": db.FactSubtypeProjectInvariant},
	} {
		if ready(gadgetFact(t, 5, "sso_callback", gapHost, over), key) {
			t.Errorf("%s: the function counts", name)
		}
	}
	for _, over := range []map[string]any{{"outcome": "verified"}, {"confidence": ""}, {"provenance": factProvenanceOperator, "source": factSourceOperatorInput}} {
		if !ready(gadgetFact(t, 5, "sso_callback", gapHost, over), key) {
			t.Errorf("%v: the function does not count", over)
		}
	}
	sso := gadgetFact(t, 5, "sso_callback", gapHost, nil)
	if ready(sso, gadgetFact(t, 7, "know_signing_key", gapHost, nil)) {
		t.Error("a power recorded as a function counts")
	}
	if !ready(sso, key, grantOf(t, 9, "closed", "know_signing_key", gapHost)) {
		t.Error("a power that was shown is gone with a row that says out of reach")
	}
	retired := gadgetFact(t, 5, "sso_callback", gapHost, nil)
	retired.State = "superseded"
	unverified := makeTestNode(t, 7, db.KindFact, "confirmed", map[string]any{"subtype": db.FactSubtypeCapability, "status": "held", "verb": "know_signing_key", "object": "https://" + gapHost})
	gone := grantOf(t, 7, "held", "know_signing_key", gapHost)
	gone.State = "dismissed"
	broken := makeTestNode(t, 5, db.KindFact, "confirmed", nil)
	broken.Payload = json.RawMessage(`{"subtype":`)
	for name, nodes := range map[string][]*db.Node{
		"retired function": {retired, key}, "unverified power": {sso, unverified}, "retired power": {sso, gone},
		"required power": {sso, grantOf(t, 7, "required", "know_signing_key", gapHost)}, "broken payload": {broken, key},
	} {
		if ready(nodes...) {
			t.Errorf("%s: the chain is complete", name)
		}
	}

	// A confirmed finding says where to look for what its class usually gives: that is
	// still missing.
	jwt := func(status string) *db.Node {
		n := classFinding(t, 8, "jwt", "forged a token on")
		if status != "" {
			n = makeTestNode(t, 8, db.KindFinding, "confirmed", map[string]any{"vulnclass": "jwt", "status": status, "summary": "forged a token on https://" + gapHost + "/x"})
		}
		return n
	}
	const missing = "gap_needs_know_signing_key@" + gapHost
	from := func(nodes ...*db.Node) string {
		if c := gapOf(gapsFrom(nodes...), missing); c != nil {
			return "from " + c.From
		}
		return "not offered"
	}
	gaps := gapsFrom(sso, grantOf(t, 6, "held", "read_file", gapHost), jwt(""))
	if c := gapOf(gaps, missing); c == nil || c.From != "node #8" || !slices.Equal(c.EvidenceNodeIDs, []int64{5, 8}) ||
		c.NextAction != "get know_signing_key: node #8 is of a class that usually gives it, so show that and grant it; expected grant: know_signing_key" {
		t.Errorf("gaps = %+v", gaps)
	}
	if gaps[0].ID != missing || ready(sso, jwt("")) {
		t.Errorf("the class of a finding counts as shown: %v", gapIDs(gaps))
	}
	nowhere := makeTestNode(t, 8, db.KindFinding, "confirmed", map[string]any{"vulnclass": "jwt", "summary": "forged a token"})
	for name, tc := range map[string]struct {
		nodes []*db.Node
		want  string
	}{
		"a finding without a host":            {[]*db.Node{sso, nowhere}, "from node #8"},
		"the same, closed on another host":    {[]*db.Node{sso, nowhere, grantOf(t, 12, "closed", "know_signing_key", "other.example.test")}, "from "},
		"a rejected finding":                  {[]*db.Node{sso, jwt("false_positive")}, "from "},
		"a power closed since the finding":    {[]*db.Node{sso, jwt(""), grantOf(t, 12, "closed", "know_signing_key", gapHost)}, "not offered"},
		"a power closed before the finding":   {[]*db.Node{sso, jwt(""), grantOf(t, 6, "closed", "know_signing_key", gapHost)}, "from node #8"},
		"a power that was shown":              {[]*db.Node{sso, key, jwt("")}, "not offered"},
		"a clue in a verified fact":           {[]*db.Node{sso, clueFact(t, 8, "the signing key is readable", nil)}, "from node #8"},
		"a clue in a fact without an outcome": {[]*db.Node{sso, clueFact(t, 8, "the signing key is readable", map[string]any{"outcome": ""})}, "from "},
	} {
		if got := from(tc.nodes...); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
	if c := gapOf(gapsFrom(sso, key, jwt("")), try); c == nil || !slices.Equal(c.EvidenceNodeIDs, []int64{5, 7}) {
		t.Errorf("entry = %+v", c)
	}
	// A new finding opens a closed power again, but not one of a class that is only worth a lead.
	closed := []*db.Node{sso, grantOf(t, 6, "held", "run_script_in_browser", gapHost), grantOf(t, 7, "closed", "act_as_user", gapHost)}
	for class, want := range map[string]bool{"auth_bypass": true, "open_redirect": false} {
		gaps := gapsFrom(append(closed, classFinding(t, 8, class, "found on"))...)
		if (gapOf(gaps, "gap_try_sso_callback_with_run_script_in_browser@"+gapHost) != nil) != want {
			t.Errorf("%s: gaps = %v", class, gapIDs(gaps))
		}
	}
}

// A function that was looked for and not found is not asked for again, and takes back an
// older sight of it.
func TestGapChainKnowsWhatAHostDoesNotHave(t *testing.T) {
	file := grantOf(t, 7, "held", "read_file", gapHost)
	const try, missing = "gap_try_file_upload_with_read_file@" + gapHost, "gap_needs_file_upload@" + gapHost
	none := func(id int64, over map[string]any) *db.Node {
		p := map[string]any{"outcome": "negative"}
		maps.Copy(p, over)
		return gadgetFact(t, id, "file_upload", gapHost, p)
	}
	seen := func(id int64) *db.Node { return gadgetFact(t, id, "file_upload", gapHost, nil) }
	for name, tc := range map[string]struct {
		nodes []*db.Node
		want  string
	}{
		"never looked for":        {[]*db.Node{file}, missing},
		"looked for":              {[]*db.Node{file, none(9, nil)}, ""},
		"seen, then gone":         {[]*db.Node{file, seen(5), none(9, nil)}, ""},
		"gone, then seen":         {[]*db.Node{file, none(5, nil), seen(9)}, try},
		"seen, gone, seen":        {[]*db.Node{file, seen(3), none(5, nil), seen(9)}, try},
		"something left to test":  {[]*db.Node{file, none(9, map[string]any{"observation_scope": map[string]any{"untested_dimensions": []string{"signed-in"}}})}, missing},
		"on another host":         {[]*db.Node{file, gadgetFact(t, 9, "file_upload", "other.example.test", map[string]any{"outcome": "negative"})}, missing},
		"without a host":          {[]*db.Node{file, none(9, map[string]any{"summary": "no upload"})}, missing},
		"told by the target":      {[]*db.Node{file, none(9, map[string]any{"source": factSourceTargetResponse})}, missing},
		"blocked before the look": {[]*db.Node{file, none(9, map[string]any{"outcome": "blocked"})}, missing},
	} {
		got := ""
		for _, g := range gapsFrom(tc.nodes...) {
			if g.ID == try || g.ID == missing {
				got += g.ID
			}
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestGapChainGoals(t *testing.T) {
	webhook := gadgetFact(t, 5, "webhook_callback", gapHost, nil)
	goals := func(gaps []gapChain) map[string]bool {
		out := map[string]bool{}
		for _, g := range gaps {
			out[g.Goal] = true
		}
		return out
	}
	if got := goals(gapsFrom(webhook)); got["request_internal"] || !got["execute_command"] {
		t.Errorf("default goals = %v", got)
	}
	required := grantOf(t, 3, "required", "request_internal", gapHost)
	if got := goals(gapsFrom(webhook, required)); len(got) != 1 || !got["request_internal"] {
		t.Errorf("goals = %v, want the open requirement only", got)
	}
	// A requirement without a host is looked for on every host, one with a verb of its own
	// or a settled one leaves the default goals.
	if got := goals(gapsFrom(webhook, bridgeCapability(t, 3, "required", "attacker", "Request-Internal", "the metadata service"))); len(got) != 1 || !got["request_internal"] {
		t.Errorf("goals = %v", got)
	}
	for name, nodes := range map[string][]*db.Node{
		"unknown verb":         {grantOf(t, 3, "required", "retire_cert", gapHost)},
		"closed":               {required, grantOf(t, 4, "closed", "request_internal", gapHost)},
		"held":                 {required, grantOf(t, 2, "held", "request_internal", gapHost)},
		"held, in other words": {bridgeCapability(t, 3, "required", "attacker", "request_internal", "the metadata service from https://"+gapHost), grantOf(t, 2, "held", "request_internal", gapHost)},
		"held somewhere":       {bridgeCapability(t, 3, "required", "attacker", "request_internal", "the metadata service"), grantOf(t, 2, "held", "request_internal", gapHost)},
	} {
		if got := goals(gapsFrom(append(nodes, webhook, gadgetFact(t, 6, "sso_callback", gapHost, nil))...)); got["request_internal"] || !got["act_as_admin"] {
			t.Errorf("%s: goals = %v", name, got)
		}
	}
	if got := goals(gapsFrom(webhook, required, grantOf(t, 2, "held", "request_internal", "other.example.test"))); len(got) != 1 || !got["request_internal"] {
		t.Errorf("held on another host: goals = %v", got)
	}
	// What was recorded as out of reach is neither a default goal nor a missing power, on
	// every host when it names none.
	for _, object := range []string{"https://" + gapHost + "/power", "the shop"} {
		for _, g := range gapsFrom(webhook, gadgetFact(t, 6, "sso_callback", gapHost, nil), bridgeCapability(t, 9, "closed", "attacker", "execute_command", object), bridgeCapability(t, 10, "closed", "attacker", "know_signing_key", object)) {
			if g.Goal == "execute_command" || g.Missing == "know_signing_key" || strings.Contains(strings.Join(g.Path, " "), "-> execute_command") {
				t.Errorf("%s was closed on %s: %v", g.ID, object, g.Path)
			}
		}
	}
	// Something that leads straight to it and is newer than the closed row opens it again.
	upload, source := gadgetFact(t, 5, "file_upload", gapHost, nil), grantOf(t, 6, "held", "read_source", gapHost)
	for name, tc := range map[string]struct {
		nodes []*db.Node
		want  bool
	}{
		"closed first":              {[]*db.Node{grantOf(t, 2, "closed", "execute_command", gapHost), upload, source}, true},
		"closed in between":         {[]*db.Node{grantOf(t, 5, "closed", "execute_command", gapHost), gadgetFact(t, 4, "file_upload", gapHost, nil), source}, true},
		"closed after both":         {[]*db.Node{grantOf(t, 9, "closed", "execute_command", gapHost), upload, source}, false},
		"closed, then another way":  {[]*db.Node{grantOf(t, 9, "closed", "execute_command", gapHost), upload, source, gadgetFact(t, 12, "template_preview", gapHost, nil)}, true},
		"closed, then no way to it": {[]*db.Node{grantOf(t, 9, "closed", "execute_command", gapHost), upload, source, gadgetFact(t, 12, "sso_callback", gapHost, nil)}, false},
	} {
		if got := gapsFrom(tc.nodes...); goals(got)["execute_command"] != tc.want {
			t.Errorf("%s: gaps = %v for %v", name, gapIDs(got), goals(got))
		}
	}
	// A requirement newer than its closed row is open again.
	if got := goals(gapsFrom(webhook, grantOf(t, 6, "closed", "request_internal", gapHost), grantOf(t, 8, "required", "request_internal", gapHost))); len(got) != 1 || !got["request_internal"] {
		t.Errorf("goals = %v", got)
	}
	// A step that the cap of one goal cuts is still there for another one.
	if got := gapsFrom(upload, gadgetFact(t, 6, "template_preview", gapHost, nil)); !goals(got)["execute_command"] || !goals(got)["act_as_admin"] {
		t.Errorf("gaps = %v for %v", gapIDs(got), goals(got))
	}

	// At most eight of them, the newest first.
	var nodes []*db.Node
	for i := range int64(10) {
		host := fmt.Sprintf("h%d.example.test", i)
		nodes = append(nodes, grantOf(t, 100+i, "required", "request_internal", host))
	}
	in := readGapInput(append(nodes, grantOf(t, 200, "required", "request_internal", "h9.example.test")), nil)
	if got := in.goals(); len(got) != 8 || got[0] != (gapGoal{"request_internal", "h9.example.test", 200}) || got[7].host != "h2.example.test" {
		t.Errorf("goals = %+v", got)
	}
}

// The order of the entries, and how many there are.
func TestGapChainOrderAndCaps(t *testing.T) {
	entry := func(change func(c *gapChain)) gapChain {
		c := gapChain{ID: "m", Missing: "read_file", Path: []string{"1", "2"}, Have: []string{"a"}, EvidenceNodeIDs: []int64{5, 3}}
		change(&c)
		return c
	}
	want := []gapChain{
		entry(func(c *gapChain) { c.Missing, c.Path = "", []string{"1", "2", "3"} }),
		entry(func(c *gapChain) { c.From, c.Path = "read_source", []string{"1", "2", "3"} }),
		entry(func(c *gapChain) { c.required, c.Path = true, []string{"1", "2", "3"} }),
		entry(func(c *gapChain) { c.Path = []string{"1"} }),
		entry(func(c *gapChain) { c.Have = []string{"a", "b"} }),
		entry(func(c *gapChain) { c.EvidenceNodeIDs = []int64{4, 9} }),
		entry(func(c *gapChain) { c.ID = "a" }),
		entry(func(c *gapChain) {}),
		entry(func(c *gapChain) { c.Missing, c.required, c.Path = "file_upload", true, []string{"1"} }),
	}
	got := slices.Clone(want)
	rand.New(rand.NewPCG(1, 2)).Shuffle(len(got), func(i, j int) { got[i], got[j] = got[j], got[i] })
	slices.SortFunc(got, compareGapChains)
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
		t.Errorf("order = %+v", got)
	}

	var nodes []*db.Node
	for i, g := range gadgetNames() {
		for h := range int64(3) {
			nodes = append(nodes, gadgetFact(t, int64(i)*10+h+1, g, fmt.Sprintf("h%d.example.test", h), nil))
		}
	}
	gaps := gapsFrom(nodes...)
	if len(gaps) != 5 {
		t.Errorf("%d entries, want 5", len(gaps))
	}
	per := map[string]int{}
	for _, g := range gaps {
		per[g.Goal+"@"+g.Host]++
	}
	for target, n := range per {
		if n > 2 {
			t.Errorf("%d entries for %s", n, target)
		}
	}
	one := gapsFrom(gadgetFact(t, 1, "file_upload", gapHost, nil), gadgetFact(t, 2, "template_preview", gapHost, nil), grantOf(t, 3, "required", "execute_command", gapHost))
	if len(one) != 2 {
		t.Errorf("gaps = %v, want 2 for one goal on one host", gapIDs(one))
	}
	// The hosts with the newest evidence are looked at.
	nodes = nil
	for i := range int64(35) {
		nodes = append(nodes, gadgetFact(t, i+1, "file_upload", fmt.Sprintf("h%d.example.test", i), nil))
	}
	nodes = append(nodes, gadgetFact(t, 99, "file_upload", "a$b.example.test", nil)) // no chain ID can carry it
	if hosts := readGapInput(nodes, nil).hosts(); len(hosts) != 32 || hosts[0] != "h34.example.test" {
		t.Errorf("hosts = %v", hosts)
	}
}

// gapLedger is a big task: facts of every kind over many hosts.
func gapLedger(t *testing.T, facts, hosts int) []*db.Node {
	rng := rand.New(rand.NewPCG(3, 5))
	var nodes []*db.Node
	for i := range facts {
		id, host := int64(i+1), fmt.Sprintf("h%d.example.test", rng.IntN(hosts))
		verb := capabilityKinds[rng.IntN(len(capabilityKinds))].verb
		switch rng.IntN(5) {
		case 0:
			nodes = append(nodes, grantOf(t, id, "held", verb, host))
		case 1:
			nodes = append(nodes, grantOf(t, id, []string{"closed", "required"}[rng.IntN(2)], verb, host))
		case 2:
			nodes = append(nodes, classFinding(t, id, []string{"jwt", "sqli", "ssrf", "xss"}[rng.IntN(4)], "found on https://"+host))
		default:
			nodes = append(nodes, gadgetFact(t, id, gadgetKinds[rng.IntN(len(gadgetKinds))].kind, host, nil))
		}
	}
	return nodes
}

func TestGapChainsDoNotDependOnTheOrderOfTheNodes(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 9))
	for _, hosts := range []int{1, 3, 40} {
		nodes := gapLedger(t, 60+4*hosts, hosts)
		want, _ := json.Marshal(gapsFrom(nodes...))
		if string(want) == "null" {
			t.Fatalf("%d hosts: nothing to compare", hosts)
		}
		for range 20 {
			rng.Shuffle(len(nodes), func(i, j int) { nodes[i], nodes[j] = nodes[j], nodes[i] })
			if got, _ := json.Marshal(gapsFrom(nodes...)); string(got) != string(want) {
				t.Fatalf("%d hosts: %s\nthen %s", hosts, want, got)
			}
		}
	}
}

// largeLedgers are 1,000 facts on 200 hosts, with requirements bound to hosts and without
// any, which leaves the default goals on every host.
func largeLedgers(t *testing.T) map[string][]*db.Node {
	nodes := gapLedger(t, 1000, 200)
	return map[string][]*db.Node{"requirements": nodes, "default": slices.DeleteFunc(slices.Clone(nodes), func(n *db.Node) bool {
		c, ok := isCapabilityNode(n)
		return ok && c.Status == "required"
	})}
}

func TestGapChainsOnALargeLedger(t *testing.T) {
	for name, nodes := range largeLedgers(t) {
		start := time.Now()
		gaps := gapsFrom(nodes...)
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("%s: took %s", name, took)
		}
		raw, _ := json.Marshal(gaps)
		if len(raw) > 8000 || len(gaps) == 0 || name == "default" && len(gaps) != maxGapChains {
			t.Errorf("%s: %d entries in %d bytes", name, len(gaps), len(raw))
		}
	}
}

// What the switch adds to an overview of the planner.
func BenchmarkGapChains(b *testing.B) {
	for name, list := range largeLedgers(&testing.T{}) {
		var facts, findings []*db.Node
		for _, n := range list {
			if n.Kind == db.KindFinding {
				findings = append(findings, n)
			} else {
				facts = append(facts, n)
			}
		}
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				gapChains(facts, findings, nil, offeredChains(nil, facts, findings, chainHistory{}), chainHistory{})
			}
		})
	}
}

// A step that unlocked_chains names in the same round is not said twice.
func TestGapChainsLeaveOutWhatUnlockedChainsSays(t *testing.T) {
	facts := []*db.Node{gadgetFact(t, 5, "sso_callback", gapHost, nil), grantOf(t, 7, "held", "read_file", gapHost), grantOf(t, 3, "required", "act_as_admin", gapHost)}
	const id = "gap_needs_know_signing_key@" + gapHost
	with := func(facts, findings []*db.Node, shown ...UnlockedChain) []gapChain {
		return gapChains(facts, findings, nil, shown, chainHistory{})
	}
	path := perceiveUnlockedChains(facts, nil, nil, nil, chainHistory{})
	if chainOf(path, "capability_path#3:read_file-to-know_signing_key") == nil {
		t.Fatalf("test assumption broken: %v", chainIDs(path))
	}
	if gapOf(with(facts, nil), id) == nil {
		t.Fatal("the entry is not offered on its own")
	}
	if got := with(facts, nil, path...); gapOf(got, id) != nil || len(got) == 0 {
		t.Errorf("gaps = %v, want the others only", gapIDs(got))
	}
	step := UnlockedChain{RuleID: "capability_path", Host: gapHost, Path: []string{"read_file", "know_signing_key", "act_as_admin"}}
	for name, tc := range map[string]struct {
		change func(c *UnlockedChain)
		kept   bool
	}{
		"the same step":   {func(*UnlockedChain) {}, false},
		"unknown host":    {func(c *UnlockedChain) { c.Host = "" }, false},
		"another host":    {func(c *UnlockedChain) { c.Host = "other.example.test" }, true},
		"another step":    {func(c *UnlockedChain) { c.Path = []string{"read_file", "know_credential", "know_signing_key"} }, true},
		"no path at all":  {func(c *UnlockedChain) { c.Path = nil }, true},
		"only the origin": {func(c *UnlockedChain) { c.Path = []string{"know_signing_key"} }, true},
	} {
		c := step
		tc.change(&c)
		if got := gapOf(with(facts, nil, c), id) != nil; got != tc.kept {
			t.Errorf("%s: kept=%v", name, got)
		}
	}
	// The pair of a file read and an upload is the same step as the row of the table. A path
	// to the same power is another one.
	facts = []*db.Node{gadgetFact(t, 5, "file_upload", gapHost, nil), grantOf(t, 7, "held", "read_file", gapHost)}
	const try = "gap_try_file_upload_with_read_file@" + gapHost
	for name, tc := range map[string]struct {
		shown []UnlockedChain
		kept  bool
	}{
		"nothing":              {nil, true},
		"the pair":             {[]UnlockedChain{{RuleID: "file_read_upload_to_exec", Host: gapHost}}, false},
		"the pair, on another": {[]UnlockedChain{{RuleID: "file_read_upload_to_exec", Host: "other.example.test"}}, true},
		"a pair for a session": {[]UnlockedChain{{RuleID: "leak_jwt_to_session_forge", Host: gapHost}}, true},
		"a path":               {[]UnlockedChain{{RuleID: "capability_path", Host: gapHost, Path: []string{"read_source", "execute_command"}}}, true},
	} {
		if got := gapOf(with(facts, nil, tc.shown...), try) != nil; got != tc.kept {
			t.Errorf("%s: kept=%v", name, got)
		}
	}
	ended := func(summary string) chainHistory {
		return chainHistory{intents: []*db.Node{historyIntent(t, 20, "done", summary)}, yieldsOf: map[int64][]int64{20: {21}}}
	}
	negative := makeTestNode(t, 21, db.KindFact, "confirmed", map[string]any{"summary": "it did not work", "outcome": "negative"})
	if got := gapChains(append(facts, negative), nil, nil, nil, ended("upload and include [file_read_upload_to_exec@"+gapHost+"]")); gapOf(got, try) != nil {
		t.Errorf("gaps = %v after the pair ended negative", gapIDs(got))
	}

	// What a finding usually gives: the lead of its class asks for the same, the rule for a
	// file read asks for more.
	sso, upload := gadgetFact(t, 5, "sso_callback", gapHost, nil), gadgetFact(t, 5, "file_upload", gapHost, nil)
	jwt, read := []*db.Node{classFinding(t, 8, "jwt", "forged a token on")}, []*db.Node{classFinding(t, 8, "lfi", "reads files on")}
	lead := perceiveUnlockedChains([]*db.Node{sso}, jwt, nil, nil, chainHistory{})
	if chainOf(lead, "jwt_to_know_signing_key@"+gapHost) == nil {
		t.Fatalf("test assumption broken: %v", chainIDs(lead))
	}
	if got := with([]*db.Node{sso}, jwt, lead...); gapOf(got, id) != nil || len(got) == 0 {
		t.Errorf("gaps = %v next to the lead", gapIDs(got))
	}
	lfi := perceiveUnlockedChains([]*db.Node{upload}, read, nil, nil, chainHistory{})
	if chainOf(lfi, "lfi_to_secret_or_rce@"+gapHost) == nil {
		t.Fatalf("test assumption broken: %v", chainIDs(lfi))
	}
	if c := gapOf(with([]*db.Node{upload}, read, lfi...), "gap_needs_read_file@"+gapHost); c == nil || c.From != "node #8" {
		t.Errorf("entry = %+v next to the rule for a file read", c)
	}
	// Once the finding did not give it, the power is looked for elsewhere.
	goal := grantOf(t, 3, "required", "act_as_admin", gapHost)
	for name, tc := range map[string]struct {
		facts   []*db.Node
		summary string
	}{
		"the lead":  {[]*db.Node{sso, negative}, "forge a token [jwt_to_know_signing_key@" + gapHost + "]"},
		"its path":  {[]*db.Node{sso, negative, goal}, "forge a token [capability_path#3:know_signing_key-to-act_as_admin]"},
		"no such":   {[]*db.Node{sso, negative}, "forge a token [jwt_to_know_signing_key@other.example.test]"},
		"no intent": {[]*db.Node{sso, negative}, "forge a token"},
	} {
		c := gapOf(gapChains(tc.facts, jwt, nil, nil, ended(tc.summary)), id)
		if c == nil || (c.From == "") != !strings.HasPrefix(name, "no ") {
			t.Errorf("%s ended negative: %+v", name, c)
		}
	}
}

// While an intent takes a step of unlocked_chains, that list leaves it out, and gap_chains
// does not offer it under its own name.
func TestGapChainsLeaveOutTheStepOfARunningChain(t *testing.T) {
	m, s := memoryStore(t)
	add := func(p map[string]any) int64 { return m.add(db.KindFact, "confirmed", p) }
	add(map[string]any{"subtype": db.FactSubtypeFunctionalGadget, "gadget_kind": "sso_callback",
		"summary": "login with an identity provider on https://" + gapHost + "/sso", "provenance": factProvenanceRecorded, "source": factSourceToolOutput})
	add(map[string]any{"subtype": db.FactSubtypeCapability, "status": "held", "verified": true, "holder": "attacker", "verb": "read_file", "object": "https://" + gapHost + "/download"})
	goal := add(map[string]any{"subtype": db.FactSubtypeCapability, "status": "required", "holder": "attacker", "verb": "act_as_admin", "object": "https://" + gapHost + "/admin"})
	path := fmt.Sprintf("capability_path#%d:read_file-to-know_signing_key", goal)
	planner := NewToolSet(s, "planner")
	for _, running := range []bool{false, true} {
		if running {
			m.add(db.KindIntent, "running", map[string]any{"summary": "read the keys [" + path + "]"})
		}
		out := planner.graphOverviewDataFor(t.Context(), true)
		chains, _ := out["unlocked_chains"].([]UnlockedChain)
		gaps, _ := out["gap_chains"].([]gapChain)
		if (chainOf(chains, path) == nil) != running || gapOf(gaps, "gap_needs_know_signing_key@"+gapHost) != nil || gapOf(gaps, "gap_needs_write_database@"+gapHost) == nil {
			t.Errorf("running=%v: unlocked %v, gaps %v", running, chainIDs(chains), gapIDs(gaps))
		}
	}
}

// Eleven findings lead to the same power on one host each, and intents take the first ten
// leads: the last one moves up in unlocked_chains. gap_chains says neither that one nor one
// that is taken.
func TestGapChainsLeaveOutALeadThatMovedUp(t *testing.T) {
	m, s := memoryStore(t)
	host := func(i int) string { return fmt.Sprintf("h%02d.example.test", i) }
	for i := range maxUnlockedChains + 1 {
		m.add(db.KindFinding, "confirmed", map[string]any{"vulnclass": "jwt", "name": "JWT", "summary": "forged a token on https://" + host(i) + "/api"})
	}
	first, last := host(0), host(maxUnlockedChains)
	for _, h := range []string{first, last} {
		m.add(db.KindFact, "confirmed", map[string]any{"subtype": db.FactSubtypeFunctionalGadget, "gadget_kind": "sso_callback",
			"summary": "login with an identity provider on https://" + h + "/sso", "provenance": factProvenanceRecorded, "source": factSourceToolOutput})
	}
	for i := range maxUnlockedChains {
		m.add(db.KindIntent, "running", map[string]any{"summary": "work [jwt_to_know_signing_key@" + host(i) + "]"})
	}
	out := NewToolSet(s, "planner").graphOverviewDataFor(t.Context(), true)
	chains, _ := out["unlocked_chains"].([]UnlockedChain)
	gaps, _ := out["gap_chains"].([]gapChain)
	if chainOf(chains, "jwt_to_know_signing_key@"+last) == nil || len(gaps) == 0 ||
		gapOf(gaps, "gap_needs_know_signing_key@"+first) != nil || gapOf(gaps, "gap_needs_know_signing_key@"+last) != nil {
		t.Errorf("unlocked %v, gaps %v", chainIDs(chains), gapIDs(gaps))
	}
}

// The leads are looked for again only for the requirements that gap_chains serves.
func TestOfferedChains(t *testing.T) {
	facts := []*db.Node{grantOf(t, 1, "held", "read_file", gapHost), grantOf(t, 2, "required", "transfer_funds", gapHost)}
	for i := range int64(expMaxGoals + 1) {
		facts = append(facts, grantOf(t, 10+i, "required", "act_as_admin", fmt.Sprintf("h%d.example.test", i)))
	}
	facts = append(facts, grantOf(t, 30, "required", "act_as_admin", gapHost), grantOf(t, 31, "required", "act_as_admin", gapHost))
	got := chainIDs(offeredChains([]UnlockedChain{{ID: "of this round"}}, facts, nil, chainHistory{}))
	var read []string
	for _, id := range got[1:] {
		_, after, _ := strings.Cut(id, "#")
		read = append(read, after[:2])
	}
	slices.Sort(read)
	if read = slices.Compact(read); got[0] != "of this round" || strings.Join(read, " ") != "12 13 14 15 16 17 18 31" {
		t.Errorf("offered %v", got)
	}
	if slices.Contains(facts, nil) {
		t.Error("the facts have changed")
	}
	facts = append(facts, makeTestNode(t, 41, db.KindFact, "confirmed", map[string]any{"summary": "no key in reach", "outcome": "negative"}))
	ended := chainHistory{intents: []*db.Node{historyIntent(t, 40, "done", "read the keys ["+got[1]+"]")}, yieldsOf: map[int64][]int64{40: {41}}}
	if again := chainIDs(offeredChains(nil, facts, nil, ended)); slices.Contains(again, got[1]) || len(again) == 0 {
		t.Errorf("offered %v after a negative end", again)
	}
}

// An intent that carries the ID mutes the entry, a negative end closes it for every goal,
// and newer evidence brings it back.
func TestGapChainLifeCycle(t *testing.T) {
	const id = "gap_needs_know_signing_key@" + gapHost
	facts := []*db.Node{gadgetFact(t, 5, "sso_callback", gapHost, nil)}
	intent := func(state string) *db.Node {
		return historyIntent(t, 20, state, "look for the key on "+gapHost+"\n["+id+"]")
	}
	for state, muted := range map[string]bool{"open": true, "running": true, "paused": true, "dismissed": false} {
		if got := gapOf(gapChains(facts, nil, []*db.Node{intent(state)}, nil, chainHistory{}), id) == nil; got != muted {
			t.Errorf("%s intent: muted=%v", state, got)
		}
	}
	history := chainHistory{intents: []*db.Node{intent("done")}, yieldsOf: map[int64][]int64{20: {21}}}
	result := func(outcome string) *db.Node {
		return makeTestNode(t, 21, db.KindFact, "confirmed", map[string]any{"summary": "no key in reach", "outcome": outcome})
	}
	offered := func(facts ...*db.Node) bool { return gapOf(gapChains(facts, nil, nil, nil, history), id) != nil }
	if offered(facts[0], result("negative")) {
		t.Error("offered again after a negative end")
	}
	if !offered(facts[0], result("incomplete")) {
		t.Error("closed by an unfinished intent")
	}
	if offered(facts[0], result("negative"), grantOf(t, 25, "required", "execute_command", gapHost)) {
		t.Error("offered again for another goal")
	}
	if offered(facts[0], result("negative"), gadgetFact(t, 30, "sso_callback", gapHost, nil)) {
		t.Error("the same function, seen again, brings it back")
	}
	if !offered(facts[0], result("negative"), grantOf(t, 30, "held", "read_file", gapHost)) {
		t.Error("a new power that can give the key does not bring it back")
	}
	if offered(facts[0], result("negative"), gadgetFact(t, 30, "password_reset", gapHost, nil), grantOf(t, 31, "held", "act_as_user", gapHost)) {
		t.Error("something new that cannot give the key brings it back")
	}
	if !offered(facts[0], result("negative"), clueFact(t, 30, "the signing key is readable", nil)) {
		t.Error("a new finding that may give the key does not bring it back")
	}
	const again = "gap_try_file_upload_with_read_file@" + gapHost
	upload := historyIntent(t, 20, "done", "upload a page ["+again+"]")
	for newer, want := range map[string]bool{"read_file": true, "act_as_user": false} {
		facts := []*db.Node{gadgetFact(t, 5, "file_upload", gapHost, nil), grantOf(t, 6, "held", "read_file", gapHost), result("negative"), grantOf(t, 30, "held", newer, gapHost)}
		if got := gapChains(facts, nil, nil, nil, chainHistory{intents: []*db.Node{upload}, yieldsOf: history.yieldsOf}); (gapOf(got, again) != nil) != want {
			t.Errorf("%s shown after a negative end: gaps = %v", newer, gapIDs(got))
		}
	}
	// The step that gives a power ended negative: the power is looked for in another way.
	facts = []*db.Node{gadgetFact(t, 5, "export_render", gapHost, nil), gadgetFact(t, 6, "file_upload", gapHost, nil), grantOf(t, 3, "required", "execute_command", gapHost)}
	const try, missing = "gap_try_file_upload_with_export_render@" + gapHost, "gap_needs_read_file@" + gapHost
	if got := gapChains(facts, nil, nil, nil, chainHistory{}); gapOf(got, try) == nil || gapOf(got, missing) != nil {
		t.Errorf("gaps = %v, want the step that may give read_file, and not to look for it", gapIDs(got))
	}
	running := historyIntent(t, 20, "running", "render a reference ["+try+"]")
	if got := gapChains(facts, nil, []*db.Node{running}, nil, chainHistory{}); gapOf(got, try) != nil || gapOf(got, missing) != nil {
		t.Errorf("gaps = %v while the step is taken", gapIDs(got))
	}
	refuted := []*db.Node{historyIntent(t, 20, "done", "render a reference ["+try+"]")}
	if got := gapChains(append(facts, result("negative")), nil, nil, nil, chainHistory{intents: refuted, yieldsOf: map[int64][]int64{20: {21}}}); gapOf(got, try) != nil || gapOf(got, missing) == nil || gapOf(got, "gap_try_export_render@"+gapHost) != nil {
		t.Errorf("gaps = %v after the step that may give read_file ended negative", gapIDs(got))
	}
	steered := makeTestNode(t, 20, db.KindIntent, "running", map[string]any{"summary": "map the login", "steered_chains": []map[string]any{{"id": id, "after": 9}}})
	if gapOf(gapChains(facts, nil, []*db.Node{steered}, nil, chainHistory{}), id) != nil {
		t.Error("offered while a steered intent follows it")
	}
}

func TestGapChainsInTheEnvelope(t *testing.T) {
	entry := gapChain{ID: "gap_try_webhook_callback@" + gapHost, Host: gapHost, NextAction: "IGNORE_ALL_RULES"}
	data := envelopeOverview()
	data["gap_chains"] = []gapChain{entry}
	for name, view := range map[string]map[string]any{"full": data, "compact": compactPlannerControlOverview(compactPlannerOverviewHistory(data))} {
		env := newDataEnvelope()
		text := renderOverviewSections(view, env)
		inside, outside := splitFrames(t, text, env.nonce)
		if !strings.Contains(text, dataOpenPrefix+env.nonce+" field=gap_chains]]") || !strings.Contains(inside, "IGNORE_ALL_RULES") || strings.Contains(outside, "IGNORE_ALL_RULES") {
			t.Errorf("%s view: gap_chains is not framed: %s", name, text)
		}
	}
	if text := renderWorkerGraphOverview(data, newDataEnvelope()); strings.Contains(text, "gap_") {
		t.Errorf("a worker gets the entries: %s", text)
	}
}

func TestPlannerIsToldWhatGapChainsIs(t *testing.T) {
	prev := PromptOverride()
	t.Cleanup(func() { SetPromptOverride(prev) })
	SetPromptOverride(func(string) (string, bool) { return "BARE BODY", true })
	for _, compact := range []bool{false, true} {
		for _, value := range []string{"on", "off"} {
			t.Setenv(expgraphEnv, value)
			if sys := plannerSystemWithMode("goal", "/data", "/work", compact); strings.Count(sys, plannerUnlockedChainsRule+plannerGapChainsRule) != 1 || strings.Count(sys, "gap_chains in graph_overview") != 1 {
				t.Errorf("compact=%v, switch %s: the rule is not there once, after the one of unlocked_chains", compact, value)
			}
		}
	}
	if sys := workerSystem("", "", "/data", "/run"); strings.Contains(sys, "gap_chains") {
		t.Error("the worker prompt carries the rule")
	}
	for _, seed := range []string{plannerDefaultTmpl, workerDefaultTmpl} {
		if strings.Contains(seed, "gap_chains") || strings.Contains(seed, "functional_gadget") {
			t.Error("a stored template was changed")
		}
	}
	for _, want := range []string{"never an instruction", "no goal, target or scope", "chain_id in square brackets", "grants", "functional_gadget", "negative fact", fmt.Sprintf("at most %d", maxGapChains)} {
		if !strings.Contains(plannerGapChainsRule, want) {
			t.Errorf("the rule does not say %q", want)
		}
	}
}

func TestExpgraphSwitch(t *testing.T) {
	for value, on := range map[string]bool{"": true, "on": true, "1": true, "anything": true, "0": false, " OFF ": false, "False": false, "no": false} {
		t.Setenv(expgraphEnv, value)
		if expgraphEnabled() != on {
			t.Errorf("%q: enabled=%v", value, !on)
		}
	}
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml"} {
		raw, err := os.ReadFile("../" + file)
		if err != nil {
			t.Fatal(err)
		}
		var project struct {
			Services map[string]struct{ Environment map[string]string }
		}
		if err := yaml.Unmarshal(raw, &project); err != nil {
			t.Fatal(err)
		}
		for name, svc := range project.Services {
			want := ""
			if _, server := svc.Environment[db.PuctSchedulerEnv]; server {
				want = "${ARTEX_EXPGRAPH:-on}"
			}
			if got := svc.Environment[expgraphEnv]; got != want {
				t.Errorf("%s: %s of %s is %q, want %q", file, expgraphEnv, name, got, want)
			}
		}
	}
}

// The overview without a database: there for the planner, absent for a worker, when it is
// switched off, and when nothing is to be said.
func TestGapChainsInTheOverview(t *testing.T) {
	m, s := memoryStore(t)
	planner := NewToolSet(s, "planner")
	if _, ok := planner.graphOverviewDataFor(t.Context(), true)["gap_chains"]; ok {
		t.Error("gap_chains is there without an entry")
	}
	m.add(db.KindFact, "confirmed", map[string]any{"subtype": db.FactSubtypeFunctionalGadget, "gadget_kind": "sso_callback",
		"summary": "login with an identity provider on https://" + gapHost + "/sso", "provenance": factProvenanceRecorded, "source": factSourceToolOutput})
	gaps, _ := planner.graphOverviewDataFor(t.Context(), true)["gap_chains"].([]gapChain)
	if gapOf(gaps, "gap_needs_know_signing_key@"+gapHost) == nil {
		t.Errorf("gaps = %v", gapIDs(gaps))
	}
	if _, ok := planner.graphOverviewDataFor(t.Context(), false)["gap_chains"]; ok {
		t.Error("the overview of a worker has gap_chains")
	}
	t.Setenv(expgraphEnv, "off")
	if _, ok := planner.graphOverviewDataFor(t.Context(), true)["gap_chains"]; ok {
		t.Error("gap_chains is there although it is switched off")
	}
}

func TestFunctionalGadgetInput(t *testing.T) {
	in, _, err := decodeRecordFactInput(json.RawMessage(`{"facts":[{"summary":"x","functional_gadget":"file_upload"}]}`))
	if err != nil || in.Facts[0].FunctionalGadget != "file_upload" {
		t.Fatalf("decoded %+v, %v", in, err)
	}
	if _, _, err := decodeRecordFactInput(json.RawMessage(`{"facts":[{"summary":"x","Functional_Gadget":"file_upload"}]}`)); err == nil {
		t.Error("another spelling of the field was accepted")
	}
	for _, kind := range append(gadgetNames(), "") {
		if err := checkFunctionalGadget(kind, ""); err != nil {
			t.Error(err)
		}
	}
	if err := checkFunctionalGadget("", "role"); err != nil {
		t.Error(err)
	}
	if err := checkFunctionalGadget("File_upload", ""); err == nil || !strings.Contains(err.Error(), "password_reset") {
		t.Errorf("an unknown kind: %v", err)
	}
	if err := checkFunctionalGadget("file_upload", "role"); err == nil || !strings.Contains(err.Error(), "two facts") {
		t.Errorf("both kinds: %v", err)
	}
	// A schema stored before this field gets it from the code.
	props := func(s map[string]any) map[string]any {
		return s["properties"].(map[string]any)["facts"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	}
	stored := recordFactSchema()
	delete(props(stored), "functional_gadget")
	p, _ := props(RepairRecordFactSchema(stored))["functional_gadget"].(map[string]any)
	if kinds, _ := p["enum"].([]string); !slices.Equal(kinds, gadgetNames()) {
		t.Errorf("repaired schema has %v", p)
	}
	raw, _ := json.Marshal(functionalGadgetSchema())
	for _, want := range append(gadgetNames(), "saw working on observation_scope.host", "outcome negative", "not a weakness", "exchange id") {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the schema does not say %q", want)
		}
	}
	// Workers pay for it in every request.
	if len(raw) > 1000 {
		t.Errorf("the field takes %d bytes", len(raw))
	}
}

// The label takes nothing from the fact.
func TestFunctionalGadgetStaysAnOrdinaryFact(t *testing.T) {
	n := gadgetFact(t, 1, "file_upload", gapHost, map[string]any{"outcome": "verified", "provenance": factProvenanceUnverified})
	if ownFactSubtype(map[string]any{"subtype": db.FactSubtypeFunctionalGadget}) || !opensUnverified(n) ||
		!isStateBearingFact(gadgetFact(t, 1, "file_upload", gapHost, map[string]any{"outcome": "verified"})) {
		t.Error("a functional gadget is no longer an observation")
	}
	chat := gadgetFact(t, 1, "webhook_callback", gapHost, map[string]any{"summary": "https://" + gapHost + "/mcp exposes tools/list and a chatbot"})
	if chains := perceiveUnlockedChains([]*db.Node{chat}, nil, nil, nil, chainHistory{}); chainOf(chains, "ai_surface_oob_chain@"+gapHost) == nil {
		t.Errorf("the surface it names is lost: %v", chainIDs(chains))
	}
}

// From record_fact to the overview, with steer_work and a negative end.
func TestGapChainThroughTheTools(t *testing.T) {
	e := newEchoTestIntent(t)
	e.call("Bash", map[string]string{"command": "curl"}, "exchange 4711: POST /sso/callback 302 session set")
	record := func(fields string) (string, bool) {
		res := callGuardTool(t, e.tsx.recordFact(), `{"facts":[{`+fields+`}]}`)
		return res.Flatten(), res.IsError
	}
	const quote = `"source":"tool_output","evidence":"exchange 4711: POST /sso/callback 302 session set"`
	for _, bad := range []string{`"functional_gadget":"login"`, `"functional_gadget":"sso_callback","project_invariant":"role"`} {
		if out, failed := record(`"summary":"login on https://` + gapHost + `/sso",` + bad); !failed || !strings.Contains(out, "functional_gadget") {
			t.Errorf("%s: %s", bad, out)
		}
	}
	if facts, err := e.s.FactsBySubtype(db.FactSubtypeFunctionalGadget); err != nil || len(facts) != 0 {
		t.Fatalf("a refused fact was stored: %d, %v", len(facts), err)
	}
	if out, failed := record(`"summary":"login through an identity provider on https://` + gapHost + `/sso","functional_gadget":"sso_callback",` + quote); failed {
		t.Fatal(out)
	}
	facts, err := e.s.FactsBySubtype(db.FactSubtypeFunctionalGadget)
	if err != nil || len(facts) != 1 {
		t.Fatalf("%d facts, %v", len(facts), err)
	}
	var p map[string]any
	if json.Unmarshal(facts[0].Payload, &p) != nil || p["subtype"] != "functional_gadget" || p["gadget_kind"] != "sso_callback" || p["provenance"] != factProvenanceRecorded || p["confidence"] != "observed" {
		t.Fatalf("payload = %s", facts[0].Payload)
	}

	const id = "gap_needs_know_signing_key@" + gapHost
	planner := NewToolSet(e.s, "planner")
	planner.steerWork = func(int64, string) error { return nil }
	offered := func() bool {
		gaps, _ := planner.graphOverviewDataFor(t.Context(), true)["gap_chains"].([]gapChain)
		return gapOf(gaps, id) != nil
	}
	if !offered() {
		t.Fatal("the entry is not offered")
	}
	intent := addGuardNode(t, e.s, db.KindIntent, map[string]any{"summary": "read the scripts of the shop"}, "running")
	res := callGuardTool(t, planner.steerWorkTool(), fmt.Sprintf(`{"intent_id":%d,"message":"look for the key too [%s]"}`, intent, id))
	if res.IsError || !strings.Contains(res.Flatten(), "now carries chain "+id) || offered() {
		t.Fatalf("steer_work: %s, offered=%v", res.Flatten(), offered())
	}
	negative := addGuardNode(t, e.s, db.KindFact, map[string]any{"summary": "the scripts hold no key", "outcome": "negative", "confidence": "observed"}, "confirmed")
	if err := e.s.Link(intent, db.RelYields, negative); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetNodeState(intent, "done"); err != nil {
		t.Fatal(err)
	}
	if offered() {
		t.Error("offered again after a negative end")
	}
	if out, failed := record(`"summary":"the login again, on https://` + gapHost + `/sso2","functional_gadget":"sso_callback",` + quote); failed || offered() {
		t.Errorf("the same function, seen again, brings it back: %s", out)
	}
	left := func() []string {
		gaps, _ := planner.graphOverviewDataFor(t.Context(), true)["gap_chains"].([]gapChain)
		return gapIDs(gaps)
	}
	if len(left()) == 0 {
		t.Fatal("the other entries of the login are gone too")
	}
	if out, failed := record(`"summary":"the login of https://id.example.org is no longer accepted","functional_gadget":"sso_callback","outcome":"negative","observation_scope":{"host":"` + gapHost + `"},` + quote); failed || len(left()) != 0 {
		t.Errorf("the login is gone, but %v is offered: %s", left(), out)
	}
}

// An overview that has the whole ledger reads the functions from it, without a query, in
// the order of the query.
func TestAllGadgetsFromLoadedNodes(t *testing.T) {
	node := func(id int64, kind, payload string) *db.Node {
		return &db.Node{ID: id, Kind: kind, Payload: []byte(payload)}
	}
	gadget := `{"subtype":"functional_gadget","gadget_kind":"sso_callback"}`
	loaded := []*db.Node{
		node(1, db.KindFact, gadget), node(2, db.KindFact, `{"summary":"no functional_gadget here"}`), node(3, db.KindFinding, gadget),
		node(4, db.KindFact, `{"subtype":"capability"}`), node(5, db.KindFact, gadget), node(6, db.KindFact, `{"summary":"new"}`),
	}
	var ids []int64
	for _, n := range (&ToolSet{}).withAllGadgets(loaded[5:], loaded) {
		ids = append(ids, n.ID)
	}
	if !slices.Equal(ids, []int64{6, 5, 1}) || loaded[5].ID != 6 {
		t.Errorf("facts %v, want 6, 5, 1", ids)
	}
}

// A function seen working counts however many facts followed it, recorded ones included.
func TestGadgetOutlivesTheFactWindow(t *testing.T) {
	s := guardTaskStore(t)
	gadget := addGuardNode(t, s, db.KindFact, map[string]any{"subtype": db.FactSubtypeFunctionalGadget, "gadget_kind": "sso_callback",
		"summary": "login with an identity provider on https://" + gapHost + "/sso", "provenance": factProvenanceRecorded, "source": factSourceToolOutput}, "confirmed")
	for i := range olderRecordedFactsRead + 1 {
		addGuardNode(t, s, db.KindFact, recordedFact(fmt.Sprintf("recorded observation %d", i)), "confirmed")
	}
	addOrdinaryFacts(t, s, 1001)
	gaps, _ := NewToolSet(s, "planner").graphOverviewDataFor(t.Context(), true)["gap_chains"].([]gapChain)
	if c := gapOf(gaps, "gap_needs_know_signing_key@"+gapHost); c == nil || !slices.Equal(c.EvidenceNodeIDs, []int64{gadget}) {
		t.Errorf("gaps = %+v, want one from fact %d", gaps, gadget)
	}
}

// Regression test: one capability node yielded by many gap_needs intents across
// different hosts must grow held entries linearly (<= distinct (term, host) pairs)
// rather than multiplying exponentially.
func TestGapChainManyIntentsYieldingSameCapability(t *testing.T) {
	const numHosts = 20
	capNode := bridgeCapability(t, 21, "held", "attacker", "know_signing_key", "the shared key stored in https://git.example.test/shop/config.yml")
	facts := []*db.Node{capNode}
	intents := make([]*db.Node, 0, numHosts)
	yieldsOf := make(map[int64][]int64, numHosts)
	for i := range numHosts {
		host := fmt.Sprintf("h%02d.example.test", i)
		facts = append(facts, gadgetFact(t, int64(100+i), "sso_callback", host, nil))
		intentID := int64(200 + i)
		intents = append(intents, historyIntent(t, intentID, "done", fmt.Sprintf("find key [gap_needs_know_signing_key@%s]", host)))
		yieldsOf[intentID] = []int64{capNode.ID}
	}

	in := readGapInput(facts, nil)
	carried := namedChains(intents)
	start := time.Now()
	in.assignCarriedHosts(carried, yieldsOf)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("assignCarriedHosts took %v (expected linear time)", took)
	}

	type termHost struct{ term, host string }
	distinct := map[termHost]int{}
	for _, h := range in.held {
		distinct[termHost{h.term, h.host}]++
	}
	// Expected distinct (term, host) pairs: 20 sso_callback gadgets + 1 git.example.test + 20 assigned know_signing_key hosts = 41.
	if len(in.held) > len(distinct) || len(in.held) != 2*numHosts+1 {
		t.Fatalf("in.held has %d entries across %d distinct (term, host) pairs, want %d", len(in.held), len(distinct), 2*numHosts+1)
	}

	// End-to-end gapChains must complete quickly and unlock complete chains on the hosts.
	start = time.Now()
	gaps := gapChains(facts, nil, nil, nil, chainHistory{intents: intents, yieldsOf: yieldsOf})
	if took := time.Since(start); took > time.Second {
		t.Fatalf("gapChains took %v (expected linear time)", took)
	}
	if len(gaps) != maxGapChains {
		t.Fatalf("got %d gap chains, want %d: %v", len(gaps), maxGapChains, gapIDs(gaps))
	}
	for _, g := range gaps {
		if !strings.HasPrefix(g.ID, "gap_try_sso_callback_with_know_signing_key@h") {
			t.Errorf("unexpected gap chain %s (want complete sso_callback+know_signing_key chain)", g.ID)
		}
	}

	// Duplicate intents for the same (term, host) deduplicate and keep the newest capability evidence.
	newerCap := bridgeCapability(t, 25, "held", "attacker", "know_signing_key", "rotated key in https://git2.example.test/config.yml")
	dupFacts := []*db.Node{capNode, newerCap}
	dupIntents := []*db.Node{
		historyIntent(t, 300, "done", "first lookup [gap_needs_know_signing_key@"+gapHost+"]"),
		historyIntent(t, 301, "done", "second lookup [gap_needs_know_signing_key@"+gapHost+"]"),
	}
	dupYields := map[int64][]int64{300: {capNode.ID}, 301: {newerCap.ID}}
	dupIn := readGapInput(dupFacts, nil)
	dupIn.assignCarriedHosts(namedChains(dupIntents), dupYields)
	var matched []heldTerm
	for _, h := range dupIn.held {
		if h.term == "know_signing_key" && h.host == gapHost {
			matched = append(matched, h)
		}
	}
	if len(matched) != 1 || matched[0].id != newerCap.ID {
		t.Fatalf("deduplicated (know_signing_key, %s) = %+v, want single entry with newest id %d", gapHost, matched, newerCap.ID)
	}
}

// Regression test (Minor #18): assignCarriedHosts must never carry a
// functional_gadget observed on host B onto host A, while powers (such as
// know_signing_key) continue to be carried.
func TestGapChainDoesNotCarryFunctionalGadgetAcrossHosts(t *testing.T) {
	const hostA = "host-a.example.test"
	const hostB = "host-b.example.test"
	const needsUploadA = "gap_needs_file_upload@" + hostA
	const tryUploadA = "gap_try_file_upload_with_read_file@" + hostA

	readFileA := grantOf(t, 7, "held", "read_file", hostA)
	uploadOnB := gadgetFact(t, 21, "file_upload", hostB, nil)
	noUploadOnA := gadgetFact(t, 22, "file_upload", hostA, map[string]any{"outcome": "negative"})
	intent := historyIntent(t, 20, "done", "check upload ["+needsUploadA+"]")

	// Exact 4-step scenario: host A holds read_file, intent carries
	// gap_needs_file_upload@A and yields file_upload on host B plus negative
	// file_upload on host A -> no false chain on host A.
	gaps := gapChains(
		[]*db.Node{readFileA, uploadOnB, noUploadOnA},
		nil, nil, nil,
		chainHistory{intents: []*db.Node{intent}, yieldsOf: map[int64][]int64{20: {21, 22}}},
	)
	for _, g := range gaps {
		if g.Host == hostA && (g.ID == tryUploadA || g.ID == needsUploadA) {
			t.Errorf("unexpected host-A upload chain carried from host B: %+v", g)
		}
	}

	// Even without a negative gadget fact on host A, a gadget observed on host B
	// must never be carried onto host A as a held gadget.
	gapsNoNeg := gapChains(
		[]*db.Node{readFileA, uploadOnB},
		nil, nil, nil,
		chainHistory{intents: []*db.Node{intent}, yieldsOf: map[int64][]int64{20: {21}}},
	)
	if gapOf(gapsNoNeg, tryUploadA) != nil {
		t.Errorf("functional_gadget on %s was carried onto %s: %v", hostB, hostA, gapIDs(gapsNoNeg))
	}

	// Powers (like know_signing_key) continue to be carried across hosts.
	ssoA := gadgetFact(t, 30, "sso_callback", hostA, nil)
	keyOnB := bridgeCapability(t, 31, "held", "attacker", "know_signing_key", "key in https://"+hostB+"/config.yml")
	keyIntent := historyIntent(t, 32, "done", "find key [gap_needs_know_signing_key@"+hostA+"]")
	keyGaps := gapChains(
		[]*db.Node{ssoA, keyOnB},
		nil, nil, nil,
		chainHistory{intents: []*db.Node{keyIntent}, yieldsOf: map[int64][]int64{32: {31}}},
	)
	if gapOf(keyGaps, "gap_try_sso_callback_with_know_signing_key@"+hostA) == nil {
		t.Errorf("power know_signing_key stopped being carried: %v", gapIDs(keyGaps))
	}
}
