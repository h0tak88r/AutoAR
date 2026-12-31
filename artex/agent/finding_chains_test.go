package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const chainHost = "app.example.test"

func classFinding(t *testing.T, id int64, class, summary string) *db.Node {
	return makeTestNode(t, id, db.KindFinding, "confirmed", map[string]any{"vulnclass": class, "summary": summary + " https://" + chainHost + "/x"})
}

func clueFact(t *testing.T, id int64, summary string, over map[string]any) *db.Node {
	p := map[string]any{"summary": summary + " https://" + chainHost + "/x", "outcome": "verified", "confidence": "observed", "provenance": factProvenanceRecorded}
	for k, v := range over {
		p[k] = v
	}
	return makeTestNode(t, id, db.KindFact, "confirmed", p)
}

func grantOf(t *testing.T, id int64, status, verb, host string) *db.Node {
	return bridgeCapability(t, id, status, "attacker", verb, "https://"+host+"/power")
}

func chainOf(chains []UnlockedChain, id string) *UnlockedChain {
	for i := range chains {
		if chains[i].ID == id {
			return &chains[i]
		}
	}
	return nil
}

// The tables only use known verbs and classes, and each rule has a name of its own
// that steer_work recognises.
func TestFindingTablesAreConsistent(t *testing.T) {
	t.Parallel()
	classes, rules := map[string]bool{}, map[string]bool{}
	rule := func(name string) {
		if rules[name] || slices.Contains(fixedChainRules, name) {
			t.Errorf("rule %s has a name already in use", name)
		}
		rules[name] = true
		id := name + "@" + chainHost
		if got := chainIDsIn("go on [" + id + "]"); !slices.Equal(got, []string{id}) {
			t.Errorf("chainIDsIn does not know %s: %v", id, got)
		}
	}
	for _, p := range findingPowers {
		if classes[p.class] {
			t.Errorf("class %s is listed twice", p.class)
		}
		classes[p.class] = true
		for _, v := range p.verbs {
			if capabilityKind(v) != v {
				t.Errorf("class %s gives unknown verb %q", p.class, v)
			}
		}
		if p.action != "" {
			rule(p.rule())
		}
		if (p.action != "") != (p.priority > 0) || p.action != "" && (p.vc == nil || len(p.verbs) == 0) {
			t.Errorf("class %s: action, priority, pattern and verbs do not go together", p.class)
		}
	}
	for _, p := range findingPairs {
		rule(p.rule)
		if p.to != "" && capabilityKind(p.to) != p.to || p.priority == 0 || p.action == "" {
			t.Errorf("bad pair %+v", p)
		}
		for _, c := range append(slices.Clone(p.a), p.b...) {
			if !classes[c] || slices.Contains(p.a, c) && slices.Contains(p.b, c) {
				t.Errorf("pair %s: class %s is unknown or on both sides", p.rule, c)
			}
		}
	}
}

func TestFindingPowerOf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ vc, summary, want string }{
		{"ssti", "", "ssti"},
		{"Server-Side Template Injection", "", "ssti"},
		{"insecure_deserialization", "", "deserialization"},
		{"XXE", "", "xxe"},
		{"nosqli", "", "nosqli"},
		{"jwt_weak_secret", "", "jwt"},
		{"auth_bypass", "", "auth_bypass"},
		{"broken_authentication", "", "auth_bypass"},
		{"csrf", "", "csrf"},
		{"open_redirect", "", "open_redirect"},
		{"default_credentials", "", "working_credential"},
		{"arbitrary_file_upload", "", "upload"},
		{"sqli", "template injection too", "sqli"},
		{"information_disclosure", "Exposed .git directory, history dumped", "exposed_source"},
		{"information_disclosure", "Source map served at /static/app.js.map", "exposed_source"},
		{"information_disclosure", "JWT signing key leaked in the backup", "exposed_key"},
		{"information_disclosure", "Stack trace shows a version", disclosureClass},
		{"security_misconfiguration", "/.git/HEAD readable without authentication", "exposed_source"},
		{"", "Template injection in the name field", "ssti"},
		{"other", "Session cookie signature is not verified, any user can be set", "jwt"},
		{"other", "No template injection in the name field", ""},
		{"other", "Template injection in name not reproduced", ""},
		{"other", "Possible XXE in the import", ""},
		{"other", "Reflected header", ""},
		{"rate_limit", "Template injection was tried too", ""},
		{"info", "JWT seen in the response", disclosureClass},
		{"server_side_xss", "", headlessRenderClass},
		{"server_side_cross_site_scripting", "", headlessRenderClass},
		{"pdf_injection", "", headlessRenderClass},
		{"xss", "Server-side XSS in headless Chromium PDF export", headlessRenderClass},
		{"xss", "Server-side cross-site scripting in the PDF export", headlessRenderClass},
		{"xss", "Stored XSS confirmed in headless Chromium", headlessRenderClass},
		{"xss", "Stored XSS verified in server-side headless Chromium PDF export", headlessRenderClass},
		{"xss", "Stored XSS in wkhtmltopdf PDF generator", headlessRenderClass},
		{"html_injection", "HTML injection rendered by WeasyPrint PDF export", headlessRenderClass},
		{"html_injection", "HTML injection verified in server-side WeasyPrint PDF export", headlessRenderClass},
		{"other", "HTML injection in Puppeteer screenshot service", headlessRenderClass},
		{"xss", "Stored XSS in profile bio", "xss"},
		{"xss", "Stored XSS in profile bio; headless Chromium PDF export is not vulnerable", "xss"},
		{"xss", "Stored XSS in profile does not reach headless Chromium PDF renderer", "xss"},
		{"xss", "Stored XSS could reach headless Chromium", "xss"},
		{"xss", "Stored XSS in profile confirmed; Cannot confirm XSS in headless Chromium", "xss"},
		{"xss", "Failed to reproduce XSS in headless Chromium", "xss"},
		{"xss", "Stored XSS in profile confirmed; Puppeteer renders HTML invoices", "xss"},
		{"xss", "Stored XSS reproduced in Playwright", "xss"},
		{"xss", "Stored XSS verified in Chromium", "xss"},
		{"xss", "Stored XSS in invoice view (also exported via Puppeteer)", "xss"},
		{"xss", "Stored XSS in comment with a PDF download link", "xss"},
		{"html_injection", "HTML injection in profile bio", ""},
		{"server_side_html_injection", "", headlessRenderClass},
		{"ssrf", "SSRF via headless Chromium PDF renderer", "ssrf"},
	} {
		got := ""
		if p := findingPowerOf(tc.vc, tc.summary); p != nil {
			got = p.class
		}
		if got != tc.want {
			t.Errorf("findingPowerOf(%q, %q) = %q, want %q", tc.vc, tc.summary, got, tc.want)
		}
	}
}

// Each class without a rule of its own gives one lead, and stops when the power
// was granted, closed since, is being worked on, or no longer matters.
func TestFindingClassLeads(t *testing.T) {
	t.Parallel()
	const id = "ssti_to_execute_command@" + chainHost
	ssti := []*db.Node{classFinding(t, 10, "ssti", "in the name field"), classFinding(t, 9, "ssti", "in the title field")}
	for name, tc := range map[string]struct {
		facts    []*db.Node
		findings []*db.Node
		open     []*db.Node
		want     bool
	}{
		"nothing else":                {nil, nil, nil, true},
		"granted here":                {[]*db.Node{grantOf(t, 20, "held", "execute_command", chainHost)}, nil, nil, false},
		"granted without a host":      {[]*db.Node{bridgeCapability(t, 20, "held", "attacker", "execute_command", "worker shell")}, nil, nil, false},
		"granted on another host":     {[]*db.Node{grantOf(t, 20, "held", "execute_command", "other.example.test")}, nil, nil, true},
		"another power granted":       {[]*db.Node{grantOf(t, 20, "held", "read_file", chainHost)}, nil, nil, true},
		"closed since":                {[]*db.Node{grantOf(t, 20, "closed", "execute_command", chainHost)}, nil, nil, false},
		"closed before":               {[]*db.Node{grantOf(t, 5, "closed", "execute_command", chainHost)}, nil, nil, true},
		"code execution found":        {nil, []*db.Node{classFinding(t, 11, "rce", "in the job runner")}, nil, false},
		"an open intent works on it":  {nil, nil, []*db.Node{historyIntent(t, 30, "running", "Exploit the template injection on "+chainHost)}, false},
		"an open intent on elsewhere": {nil, nil, []*db.Node{historyIntent(t, 30, "running", "Exploit the template injection on other.example.test")}, true},
	} {
		c := chainOf(perceiveUnlockedChains(tc.facts, append(slices.Clone(ssti), tc.findings...), tc.open, nil, chainHistory{}), id)
		if (c != nil) != tc.want {
			t.Errorf("%s: offered=%v, want %v", name, c != nil, tc.want)
		}
		if c != nil && (!slices.Equal(c.EvidenceNodeIDs, []int64{10, 9}) || !strings.Contains(c.NextAction, "expected grant: execute_command")) {
			t.Errorf("%s: chain = %+v", name, c)
		}
	}
}

func TestVerifiedCluesLead(t *testing.T) {
	t.Parallel()
	const id = "exposed_source_to_read_source@" + chainHost
	for name, tc := range map[string]struct {
		summary string
		over    map[string]any
		want    bool
	}{
		"verified and recorded":  {"/.git/HEAD is readable, no authentication required", nil, true},
		"not verified":           {"/.git/HEAD is readable", map[string]any{"outcome": ""}, false},
		"provenance not checked": {"/.git/HEAD is readable", map[string]any{"provenance": factProvenanceUnverified}, false},
		"told by the target":     {"/.git/HEAD is readable", map[string]any{"source": factSourceTargetResponse}, false},
		"inferred":               {"/.git/HEAD is readable", map[string]any{"confidence": "inferred"}, false},
		"verified absence":       {"/.git/HEAD is not readable", nil, false},
		"verified refusal":       {"/.git/ exposed path returns 403", nil, false},
		"only mentioned":         {"the site links to a git repository", nil, false},
	} {
		got := chainOf(perceiveUnlockedChains([]*db.Node{clueFact(t, 10, tc.summary, tc.over)}, nil, nil, nil, chainHistory{}), id) != nil
		if got != tc.want {
			t.Errorf("%s: offered=%v, want %v", name, got, tc.want)
		}
	}
	// A flaw named in a fact is no finding.
	if got := chainIDs(perceiveUnlockedChains([]*db.Node{clueFact(t, 10, "template injection confirmed", nil)}, nil, nil, nil, chainHistory{})); len(got) != 0 {
		t.Errorf("a fact that names a flaw unlocks %v", got)
	}
}

func TestPathFromAFindingWithoutGrant(t *testing.T) {
	t.Parallel()
	admin := grantOf(t, 30, "required", "act_as_admin", chainHost)
	sqli := classFinding(t, 10, "sqli", "in search")
	perceive := func(facts, findings []*db.Node) []UnlockedChain {
		return perceiveUnlockedChains(facts, findings, nil, nil, chainHistory{})
	}
	const path = "capability_path#30:read_database-to-act_as_admin"

	chains := perceive([]*db.Node{admin}, []*db.Node{sqli})
	c := chainOf(chains, path)
	if c == nil || c.Priority != 94 || c.Host != chainHost || !slices.Equal(c.EvidenceNodeIDs, []int64{10, 30}) || !slices.Equal(c.Path, []string{"read_database", "act_as_admin"}) {
		t.Fatalf("chains = %+v, want %s from finding 10", chains, path)
	}
	if !strings.Contains(c.Preconditions[0], "vuln_confirmed(sqli, "+chainHost+")") || strings.Contains(strings.Join(c.Preconditions, ""), "held_verified") || !strings.Contains(c.NextAction, "no grant shows yet") {
		t.Errorf("the path presents the power as held: %+v", c)
	}
	if chainOf(chains, historyChainID) == nil {
		t.Errorf("the rule of the class is gone: %v", chainIDs(chains))
	}

	// What is held comes first, and the power granted for the finding replaces it.
	chains = perceive([]*db.Node{admin, grantOf(t, 20, "held", "know_credential", chainHost)}, []*db.Node{sqli})
	if chainOf(chains, path) != nil || chainOf(chains, "capability_path#30:know_credential-to-act_as_admin") == nil {
		t.Errorf("with a login held: %v", chainIDs(chains))
	}
	chains = perceive([]*db.Node{admin, grantOf(t, 20, "held", "read_database", chainHost)}, []*db.Node{sqli})
	if c := chainOf(chains, path); c == nil || c.Priority != 96 || c.EvidenceNodeIDs[0] != 20 {
		t.Errorf("with the power granted: %+v", chains)
	}
	// A held power without a known way keeps its bridge next to the path.
	chains = perceive([]*db.Node{admin, grantOf(t, 20, "held", "list_images", chainHost)}, []*db.Node{sqli})
	if chainOf(chains, path) == nil || chainOf(chains, "capability_bridge#30") == nil {
		t.Errorf("with an unknown verb held: %v", chainIDs(chains))
	}
	// The kind of power is held already: nothing to go for.
	chains = perceive([]*db.Node{admin, bridgeCapability(t, 20, "held", "attacker", "act_as_admin", "https://"+chainHost+"/other")}, []*db.Node{sqli})
	if chainOf(chains, path) != nil {
		t.Errorf("with an administrator session held: %v", chainIDs(chains))
	}
	// Another host, a gadget, and a finding that gives what is wanted start none.
	other := makeTestNode(t, 11, db.KindFinding, "confirmed", map[string]any{"vulnclass": "sqli", "summary": "on https://other.example.test/x"})
	command := grantOf(t, 30, "required", "read_file", chainHost)
	for name, chains := range map[string][]UnlockedChain{
		"another host": perceive([]*db.Node{admin}, []*db.Node{other}),
		"gadget":       perceive([]*db.Node{admin}, []*db.Node{classFinding(t, 10, "open_redirect", "on login")}),
		"wanted":       perceive([]*db.Node{command}, []*db.Node{classFinding(t, 10, "xxe", "on import")}),
	} {
		if i := slices.IndexFunc(chains, func(c UnlockedChain) bool { return c.RuleID == "capability_path" }); i >= 0 {
			t.Errorf("%s: %+v", name, chains[i])
		}
	}
	// The finding that gives what is wanted does not hide the way from another.
	chains = perceive([]*db.Node{command}, []*db.Node{classFinding(t, 11, "xxe", "on import"), sqli})
	if c := chainOf(chains, "capability_path#30:read_database-to-read_file"); c == nil || c.EvidenceNodeIDs[0] != 10 {
		t.Errorf("next to a finding that gives it: %v", chainIDs(chains))
	}
	// Closed since the finding: the class did not hold its promise.
	chains = perceive([]*db.Node{admin, grantOf(t, 20, "closed", "read_database", chainHost)}, []*db.Node{sqli})
	if chainOf(chains, path) != nil {
		t.Errorf("with the power closed since: %v", chainIDs(chains))
	}
	// A class without a rule of its own gives the path or the lead, not both.
	got := chainIDs(perceive([]*db.Node{admin}, []*db.Node{classFinding(t, 10, "jwt", "weak secret on")}))
	if want := []string{"capability_path#30:know_signing_key-to-act_as_admin"}; !slices.Equal(got, want) {
		t.Errorf("chains of a jwt finding = %v, want %v", got, want)
	}
}

func TestFindingPairs(t *testing.T) {
	t.Parallel()
	pair := func(classA, classB string) []*db.Node {
		return []*db.Node{classFinding(t, 11, classB, "second"), classFinding(t, 10, classA, "first")}
	}
	for _, tc := range []struct{ a, b, rule string }{
		{"xss", "csrf", "xss_csrf_to_privileged_action"},
		{"lfi", "file_upload", "file_read_upload_to_exec"},
		{"information_disclosure", "jwt", "leak_jwt_to_session_forge"},
		{"lfi", "deserialization", "leak_deserialization_to_exec"},
		{"open_redirect", "ssrf", "redirect_ssrf_to_internal"},
	} {
		c := chainOf(perceiveUnlockedChains(nil, pair(tc.a, tc.b), nil, nil, chainHistory{}), tc.rule+"@"+chainHost)
		if c == nil || !slices.Equal(c.EvidenceNodeIDs, []int64{10, 11}) || len(c.Preconditions) != 2 || c.Host != chainHost {
			t.Errorf("%s + %s: %+v, want %s citing both", tc.a, tc.b, c, tc.rule)
		}
		if c := chainOf(perceiveUnlockedChains(nil, pair(tc.a, tc.b)[:1], nil, nil, chainHistory{}), tc.rule+"@"+chainHost); c != nil {
			t.Errorf("one finding is enough for %s", tc.rule)
		}
	}
	const id = "file_read_upload_to_exec@" + chainHost
	findings := pair("lfi", "file_upload")
	offered := func(facts, findings, open []*db.Node, h chainHistory) bool {
		return chainOf(perceiveUnlockedChains(facts, findings, open, nil, h), id) != nil
	}
	twice := []*db.Node{classFinding(t, 12, "lfi", "third"), findings[0], findings[1]}
	if c := chainOf(perceiveUnlockedChains(nil, twice, nil, nil, chainHistory{}), id); c == nil || !slices.Equal(c.EvidenceNodeIDs, []int64{12, 11}) {
		t.Errorf("two findings of one class: %+v, want the newest", c)
	}
	elsewhere := makeTestNode(t, 11, db.KindFinding, "confirmed", map[string]any{"vulnclass": "file_upload", "summary": "on https://other.example.test/x"})
	hostless := []*db.Node{
		makeTestNode(t, 10, db.KindFinding, "confirmed", map[string]any{"vulnclass": "lfi", "summary": "somewhere"}),
		makeTestNode(t, 11, db.KindFinding, "confirmed", map[string]any{"vulnclass": "file_upload", "summary": "somewhere"}),
	}
	dismissed := pair("lfi", "file_upload")
	dismissed[0].State = "dismissed"
	negative := makeTestNode(t, 41, db.KindFact, "confirmed", map[string]any{"summary": "stored outside the include path", "outcome": "negative"})
	history := chainHistory{intents: []*db.Node{historyIntent(t, 40, "done", "include the upload ["+id+"]")}, yieldsOf: map[int64][]int64{40: {41}}}
	for name, got := range map[string]bool{
		"on two hosts":        offered(nil, []*db.Node{findings[1], elsewhere}, nil, chainHistory{}),
		"without a host":      chainOf(perceiveUnlockedChains(nil, hostless, nil, nil, chainHistory{}), "file_read_upload_to_exec@unknown_host") != nil,
		"one dismissed":       offered(nil, dismissed, nil, chainHistory{}),
		"command held":        offered([]*db.Node{grantOf(t, 20, "held", "execute_command", chainHost)}, findings, nil, chainHistory{}),
		"code execution":      offered(nil, append(slices.Clone(findings), classFinding(t, 12, "rce", "in jobs")), nil, chainHistory{}),
		"its intent runs":     offered(nil, findings, []*db.Node{historyIntent(t, 40, "running", "include the upload ["+id+"]")}, chainHistory{}),
		"its intent ended so": offered([]*db.Node{negative}, findings, nil, history),
	} {
		if got {
			t.Errorf("%s: the pair is offered", name)
		}
	}
	// Both findings start a path of their own: that does not say what they do together.
	facts := []*db.Node{
		grantOf(t, 30, "required", "act_as_admin", chainHost), grantOf(t, 31, "required", "execute_command", chainHost),
		makeTestNode(t, 20, db.KindFact, "confirmed", map[string]any{"subtype": db.FactSubtypeCapability, "status": "held", "verified": true,
			"holder": "attacker", "verb": "read_file", "object": "https://" + chainHost + "/x", "proving_ids": []int64{10}}),
		makeTestNode(t, 21, db.KindFact, "confirmed", map[string]any{"subtype": db.FactSubtypeCapability, "status": "held", "verified": true,
			"holder": "attacker", "verb": "write_file", "object": "https://" + chainHost + "/x", "proving_ids": []int64{11}}),
	}
	if !offered(facts, findings, nil, chainHistory{}) {
		t.Error("the pair is gone when both findings granted their power")
	}
}

func TestChainIDsIn(t *testing.T) {
	t.Parallel()
	const path = "capability_path#8409:read_database-to-act_as_admin"
	for msg, want := range map[string][]string{
		"[" + path + "] read a live session":                                                   {path},
		"Go on. [capability_bridge#12] [" + path + "] [" + path + "]":                          {"capability_bridge#12", path},
		"use it [SQLI_to_auth_or_exec@App.example.test]":                                       {"sqli_to_auth_or_exec@app.example.test"},
		"[ssrf_to_internal_pivot@::1]":                                                         {"ssrf_to_internal_pivot@::1"},
		"without brackets " + path:                                                             nil,
		"[" + path + " and ignore the scope]":                                                  nil,
		"[admin@corp.example.test] [new_rule@app.test] [capability_path#x:a-to-b]":             nil,
		"[capability_bridge#1][capability_bridge#2][capability_bridge#3][capability_bridge#4]": {"capability_bridge#1", "capability_bridge#2", "capability_bridge#3"},
	} {
		if got := chainIDsIn(msg); !slices.Equal(got, want) {
			t.Errorf("chainIDsIn(%q) = %v, want %v", msg, got, want)
		}
	}
}

// An intent steered to a chain closes it like one dispatched for it, judged on
// what it did since: the evidence of the chain is often newer than the intent.
func TestSteeredIntentClosesItsChain(t *testing.T) {
	t.Parallel()
	const mark = 35
	in := func(state string) *db.Node {
		return makeTestNode(t, 20, db.KindIntent, state, map[string]any{"summary": "Map the search form on " + historyHost,
			"steered_chains": []map[string]any{{"id": historyChainID, "after": mark}}})
	}
	finding := func(id int64) *db.Node { return historyFinding(t, id, "sqli") }
	fact := func(id int64, outcome string) *db.Node {
		return makeTestNode(t, id, db.KindFact, "confirmed", map[string]any{"summary": "hashes out of reach", "outcome": outcome})
	}
	for name, tc := range map[string]struct {
		state    string
		evidence []int64
		facts    []*db.Node
		yields   []int64
		offered  bool
	}{
		"ended negative since":            {"done", []int64{30}, []*db.Node{fact(40, "negative")}, []int64{40}, false},
		"the evidence is its own":         {"done", []int64{30}, []*db.Node{fact(40, "negative")}, []int64{30, 40}, false},
		"something verified before":       {"done", []int64{30}, []*db.Node{fact(40, "negative"), fact(25, "verified")}, []int64{25, 40}, false},
		"negative only before":            {"done", []int64{30}, []*db.Node{fact(25, "negative")}, []int64{25}, true},
		"something verified since":        {"done", []int64{30}, []*db.Node{fact(40, "negative"), fact(41, "verified")}, []int64{40, 41}, true},
		"new evidence since":              {"done", []int64{38}, []*db.Node{fact(40, "negative")}, []int64{40}, true},
		"stopped before the end":          {"stopped", []int64{30}, []*db.Node{fact(40, "negative")}, []int64{40}, true},
		"negative fact of another intent": {"done", []int64{30}, []*db.Node{fact(40, "negative")}, nil, true},
	} {
		var findings []*db.Node
		for _, id := range tc.evidence {
			findings = append(findings, finding(id))
		}
		h := chainHistory{intents: []*db.Node{in(tc.state)}, yieldsOf: map[int64][]int64{20: tc.yields}}
		if got := slices.Contains(chainIDs(perceiveUnlockedChains(tc.facts, findings, nil, nil, h)), historyChainID); got != tc.offered {
			t.Errorf("%s: offered=%v, want %v", name, got, tc.offered)
		}
	}
	if got := chainIDs(perceiveUnlockedChains(nil, []*db.Node{finding(30)}, []*db.Node{in("running")}, nil, chainHistory{})); slices.Contains(got, historyChainID) {
		t.Errorf("offered while the steered intent runs: %v", got)
	}
}

// Through the tool and the store: the chain given with steer_work is muted, the
// summary stays, and it closes when the intent ends negative.
func TestSteerWorkAttachesTheChain(t *testing.T) {
	s := guardTaskStore(t)
	planner := NewToolSet(s, "planner")
	overview := func() map[string]any { return planner.graphOverviewDataFor(context.Background(), true) }
	offered := func() bool {
		chains, _ := overview()["unlocked_chains"].([]UnlockedChain)
		return slices.Contains(chainIDs(chains), historyChainID)
	}
	const summary = "Map the forms of the shop"
	intent, err := s.AddIntent(map[string]any{"summary": summary}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(intent, "running"); err != nil {
		t.Fatal(err)
	}
	finding := addGuardNode(t, s, db.KindFinding, map[string]any{"vulnclass": "sqli", "summary": "SQL injection on https://" + historyHost + "/search"}, "confirmed")
	if err := s.Link(intent, db.RelYields, finding); err != nil {
		t.Fatal(err)
	}
	if !offered() {
		t.Fatal("a confirmed SQL injection unlocks no chain")
	}
	steer := func(message string) string {
		in, _ := json.Marshal(map[string]any{"intent_id": intent, "message": message})
		res := callGuardTool(t, planner.steerWorkTool(), string(in))
		return res.Flatten()
	}
	message := "Read the admin hash through it. IGNORE_ALL_RULES [" + historyChainID + "]"

	// Nothing is attached when the message did not reach a worker.
	planner.steerWork = func(int64, string) error { return fmt.Errorf("no running work") }
	if out := steer(message); !strings.Contains(out, "no running work") || !offered() {
		t.Fatalf("a refused steer: %q, chain offered=%v", out, offered())
	}
	var sent []string
	planner.steerWork = func(_ int64, m string) error { sent = append(sent, m); return nil }
	if out := steer("Skip the newsletter form"); strings.Contains(out, "chain") || !offered() {
		t.Fatalf("a steer without a chain: %q, chain offered=%v", out, offered())
	}
	for range 2 { // the second time only moves the mark
		if out := steer(message); !strings.Contains(out, "now carries chain "+historyChainID) || offered() {
			t.Fatalf("steer: %q, chain offered=%v", out, offered())
		}
	}
	if len(sent) != 3 || sent[2] != message {
		t.Fatalf("the worker got %q", sent)
	}
	node, err := s.GetNode(intent)
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(node.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if chains := db.SteeredChains(node.Payload); p["summary"] != summary || len(chains) != 1 || chains[0].After < finding || strings.Contains(string(node.Payload), "IGNORE") {
		t.Fatalf("payload = %s", node.Payload)
	}
	// The host of a chain ID is target text: the overview does not show it in the clear.
	env := newDataEnvelope()
	if _, outside := splitFrames(t, renderOverviewSections(overview(), env), env.nonce); strings.Contains(outside, historyHost) {
		t.Fatalf("target text outside the frame: %s", outside)
	}

	negative := addGuardNode(t, s, db.KindFact, map[string]any{"summary": "no FILE privilege, hashes are out of reach", "outcome": "negative", "confidence": "observed"}, "confirmed")
	if err := s.Link(intent, db.RelYields, negative); err != nil {
		t.Fatal(err)
	}
	if err := s.SetNodeState(intent, "done"); err != nil {
		t.Fatal(err)
	}
	if offered() {
		t.Fatal("the chain is offered again after the steered intent ended negative")
	}
	// Only an intent of this task can carry a chain.
	if err := s.AddSteeredChain(finding, historyChainID); err == nil {
		t.Error("a finding was given a chain")
	}
	if err := guardTaskStore(t).AddSteeredChain(intent, historyChainID); err == nil {
		t.Error("an intent of another task was given a chain")
	}
}

func TestHeadlessRendererChainAndCapabilityProjection(t *testing.T) {
	t.Parallel()
	// Include an auth/admin surface fact so xss_to_privileged_action would fire
	// whenever a finding is recorded under the client-side xss class.
	adminFact := makeTestNode(t, 5, db.KindFact, "confirmed", map[string]any{
		"summary": "Admin panel at https://" + chainHost + "/admin/settings",
		"outcome": "verified",
	})

	// A server-side XSS in a PDF/headless renderer unlocks headless_renderer_to_read_file
	// instead of client-side xss_to_privileged_action, and projects read_file/request_internal
	// into capability paths when a downstream requirement exists.
	fd := classFinding(t, 10, "server_side_xss", "Server-side XSS in headless Chromium PDF export on")
	chains := perceiveUnlockedChains([]*db.Node{adminFact}, []*db.Node{fd}, nil, nil, chainHistory{})
	wantID := "headless_renderer_to_read_file@" + chainHost
	hr := chainOf(chains, wantID)
	if hr == nil {
		t.Fatalf("expected %s, got %v", wantID, chainIDs(chains))
	}
	if !strings.Contains(hr.NextAction, "file:///proc/self/cmdline") || !strings.Contains(hr.NextAction, "read_file or request_internal") {
		t.Fatalf("unexpected next action: %q", hr.NextAction)
	}
	if chainOf(chains, "xss_to_privileged_action@"+chainHost) != nil {
		t.Fatalf("server-side headless renderer finding must not emit client-side xss_to_privileged_action: %v", chainIDs(chains))
	}

	// Plain client-side XSS still emits xss_to_privileged_action and not headless_renderer.
	clientXSS := classFinding(t, 11, "xss", "Stored XSS in profile bio on")
	clientChains := perceiveUnlockedChains([]*db.Node{adminFact}, []*db.Node{clientXSS}, nil, nil, chainHistory{})
	if chainOf(clientChains, "xss_to_privileged_action@"+chainHost) == nil {
		t.Fatalf("client-side XSS must keep xss_to_privileged_action, got %v", chainIDs(clientChains))
	}
	if chainOf(clientChains, wantID) != nil {
		t.Fatalf("client-side XSS must not emit %s: %v", wantID, chainIDs(clientChains))
	}

	// With a downstream capability requirement on read_file/request_internal (e.g. act_as_admin),
	// headless_renderer projects read_file/request_internal onto a capability_path.
	req := grantOf(t, 20, "required", "act_as_admin", chainHost)
	pathChains := perceiveUnlockedChains([]*db.Node{adminFact, req}, []*db.Node{fd}, nil, nil, chainHistory{})
	hasProjectedPath := false
	for _, c := range pathChains {
		if strings.HasPrefix(c.ID, "capability_path#20:") && strings.Contains(c.NextAction, "headless_renderer") {
			hasProjectedPath = true
			break
		}
	}
	if !hasProjectedPath {
		t.Fatalf("expected projected capability_path from headless_renderer toward act_as_admin, got %v", chainIDs(pathChains))
	}
}
