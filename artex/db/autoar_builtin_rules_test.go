package db

import (
	"slices"
	"testing"
)

// govHunt is a hunt whose scope names some government and education hosts.
func govHunt(t *testing.T, d *DB) int64 {
	t.Helper()
	task, err := d.CreateTaskWithOptions("built-in rules", "goal", TaskCreateOptions{InterceptRules: []TaskInterceptRuleInput{
		{Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "*.Agency.gov"},
		{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "www.college.edu"},
		{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "shop.example.com"},
		{Enabled: false, Action: "allow", Kind: "domain_suffix", Pattern: "off.gov"},
		{Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "*.gov"},
		{Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "gov.cn"},
		{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "edu.cn"},
		{Enabled: true, Action: "allow", Kind: "fuzzy_domain", Pattern: ".fuzzy.gov"},
		{Enabled: true, Action: "allow", Kind: "exact_url", Pattern: "https://page.gov/"},
		{Enabled: true, Action: "block", Kind: "domain_suffix", Pattern: "secret.agency.gov"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return task.ID
}

// A built-in rule yields for the hosts that the hunt's own allow rules name, everywhere the
// database decides. No other rule does.
func TestBuiltInRulesYieldToTheHuntsScope(t *testing.T) {
	d, err := Open(scratchDSN(t, "builtin_rules"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	as := d.Assets()
	hunt := govHunt(t, d)
	plain, err := d.CreateTaskWithOptions("no rules", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateAssetInterceptRule("fuzzy_domain", "legacy.agency", "", true); err != nil {
		t.Fatal(err)
	}
	places := map[string]func(task int64, host string) bool{
		"rules": func(task int64, host string) bool {
			block, _, err := as.HuntRules(task)
			if err != nil {
				t.Fatal(err)
			}
			_, _, hit := MatchAssetInterceptRules(block, []string{host}, nil, []string{"https://" + host + "/"})
			return !hit
		},
		"turbo": func(task int64, host string) bool {
			block, err := loadTaskBlockRules(as.scopeQuerier(), task)
			if err != nil {
				t.Fatal(err)
			}
			return taskScopeAllowedForTurbo(block, "subdomain", host, "", "", nil)
		},
		"known hosts": func(task int64, host string) bool {
			if task == 0 {
				return false // hosts go into a hunt
			}
			out, err := as.AddKnownHosts(task, []KnownHost{{Host: host}})
			if err != nil {
				t.Fatal(err)
			}
			return out.Refused == 0
		},
		"assets": func(task int64, host string) bool {
			id, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: host})
			if err != nil {
				t.Fatal(err)
			}
			hits, err := as.CheckAssetsIntercept(task, []int64{id})
			if err != nil {
				t.Fatal(err)
			}
			return len(hits) == 0
		},
	}
	hosts := map[string]bool{
		"agency.gov": true, "api.agency.gov": true, "a.b.agency.gov": true, "www.college.edu": true, "shop.example.com": true,
		"college.edu": false, "sub.www.college.edu": false, "other.gov": false, "myagency.gov": false,
		"agency.gov.evil.example": false, "town.gov.cn": false, "school.edu.cn": false, "off.gov": false, "a.fuzzy.gov": false, "page.gov": false,
		"secret.agency.gov": false, "a.secret.agency.gov": false, "legacy.agency.gov": false,
	}
	for name, allowed := range places {
		for host, want := range hosts {
			if got := allowed(hunt, host); got != want {
				t.Errorf("%s: %s allowed=%v, want %v", name, host, got, want)
			}
			if other := host == "shop.example.com" && name != "known hosts"; allowed(0, host) != other || allowed(plain.ID, host) != (host == "shop.example.com") {
				t.Errorf("%s: %s without the hunt's rules", name, host)
			}
		}
	}

	// A person switches a built-in rule, and changes what one matches.
	rules, err := d.ListAssetInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Builtin && (r.Kind != "fuzzy_domain" || !slices.Contains(builtinSuffixes, r.Pattern)) {
			t.Errorf("a new version ships the rule %s %q, which yields for nothing: add it to builtinSuffixes", r.Kind, r.Pattern)
		}
	}
	at := slices.IndexFunc(rules, func(r AssetInterceptRule) bool { return r.Builtin && r.Pattern == ".gov" })
	if at < 0 {
		t.Fatalf("no built-in rule for .gov in %+v", rules)
	}
	gov := rules[at]
	for _, on := range []bool{false, true} {
		if err := d.ToggleAssetInterceptRule(gov.ID, on); err != nil {
			t.Fatal(err)
		}
		if !places["rules"](hunt, "agency.gov") || places["rules"](hunt, "other.gov") == on {
			t.Errorf("the rule is on=%v and does not work like it", on)
		}
	}
	for _, c := range []struct {
		kind, pattern, note string
		yields              bool
	}{{gov.Kind, gov.Pattern, "another note", true}, {"fuzzy_domain", "agency.gov", "", false}, {"domain_suffix", "agency.gov", "", false}, {gov.Kind, gov.Pattern, gov.Note, true}} {
		if _, err := d.UpdateAssetInterceptRule(gov.ID, c.kind, c.pattern, c.note, true); err != nil || places["rules"](hunt, "agency.gov") != c.yields {
			t.Errorf("the built-in rule that a person made %s %q yields=%v, want %v: %v", c.kind, c.pattern, !c.yields, c.yields, err)
		}
	}

	// Without the hunt's rules nothing is decided, and with it nothing let through.
	if _, err := d.Exec(`ALTER TABLE task_intercept_rules RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if block, allow, err := as.HuntRules(hunt); err == nil || block != nil || allow != nil {
		t.Errorf("unreadable rules: %v %v %v", block, allow, err)
	}
	if _, err := loadTaskBlockRules(as.scopeQuerier(), hunt); err == nil {
		t.Error("turbo decides without the hunt's rules")
	}
	if _, err := as.CheckAssetsIntercept(hunt, []int64{1}); err == nil {
		t.Error("assets are let through without the hunt's rules")
	}
	if _, err := as.AddKnownHosts(hunt, []KnownHost{{Host: "agency.gov"}}); err == nil {
		t.Error("known hosts are taken without the hunt's rules")
	}
}

// Only an enabled allow rule for a name that is a site lifts something, and only from a
// built-in rule about names.
func TestSpareScope(t *testing.T) {
	builtin := AssetInterceptRule{Enabled: true, Builtin: true, Kind: "fuzzy_domain", Pattern: ".gov"}
	person := AssetInterceptRule{Enabled: true, Kind: "fuzzy_domain", Pattern: ".gov"}
	for _, c := range []struct {
		kind, pattern, action string
		enabled               bool
		want                  string
	}{
		{"domain_suffix", "agency.gov", "allow", true, " agency.gov "},
		{"domain_suffix", "*.Agency.gov.", "allow", true, " agency.gov "},
		{"exact_domain", "agency.gov", "allow", true, " =agency.gov "},
		{"exact_domain", "shop.example.com", "allow", true, ""}, // none of its business
		{"domain_suffix", "example.com", "allow", true, " example.com "},
		{"domain_suffix", "agency.gov", "allow", false, ""},
		{"domain_suffix", "agency.gov", "block", true, ""},
		{"domain_suffix", "agency.gov", "", true, ""},
		{"domain_suffix", "gov", "allow", true, ""},
		{"domain_suffix", "*.gov", "allow", true, ""},
		{"domain_suffix", ".gov", "allow", true, ""},
		{"exact_domain", "gov.cn", "allow", true, ""},
		{"domain_suffix", "k12.ca.us", "allow", true, ""},
		{"domain_suffix", "gov.uk", "allow", true, ""},
		{"exact_domain", "*.agency.gov", "allow", true, ""},
		{"domain_suffix", "=agency.gov", "allow", true, ""},
		{"domain_suffix", "a agency.gov", "allow", true, ""},
		{"domain_suffix", "a..agency.gov", "allow", true, ""},
		{"fuzzy_domain", "agency.gov", "allow", true, ""},
		{"exact_ip", "203.0.113.7", "allow", true, ""},
	} {
		global := []AssetInterceptRule{builtin, person}
		got := SpareScope(global, []AssetInterceptRule{{Enabled: c.enabled, Action: c.action, Kind: c.kind, Pattern: c.pattern}})
		if got[0].Spares != c.want || got[1].Spares != "" || global[0].Spares != "" {
			t.Errorf("%s %s %q enabled=%v: %q, and a person's rule %q", c.action, c.kind, c.pattern, c.enabled, got[0].Spares, got[1].Spares)
		}
	}
	// Every rule that ships yields, and none that a person made of one.
	allow := []AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "agency.gov"}}
	for _, c := range []struct {
		kind, pattern string
		yields        bool
	}{{"fuzzy_domain", ".gov", true}, {"fuzzy_domain", ".gov.cn", true}, {"fuzzy_domain", ".edu", true}, {"fuzzy_domain", ".edu.cn", true},
		{"fuzzy_domain", "agency.gov", false}, {"fuzzy_domain", "gov", false}, {"domain_suffix", ".gov", false}, {"exact_domain", "agency.gov", false}} {
		if got := SpareScope([]AssetInterceptRule{{Enabled: true, Builtin: true, Kind: c.kind, Pattern: c.pattern}}, allow); (got[0].Spares != "") != c.yields {
			t.Errorf("%s %q leaves alone %q, want yields=%v", c.kind, c.pattern, got[0].Spares, c.yields)
		}
	}
	if got := SpareScope([]AssetInterceptRule{builtin}, nil); got[0].Spares != "" {
		t.Errorf("without allow rules: %q", got[0].Spares)
	}
}

// What a person opened for a hunt may be recorded too. It opens nothing beside itself, lifts no
// built-in rule, and gives a hunt without allow rules none.
func TestOpenedHostsMayBeRecorded(t *testing.T) {
	d, err := Open(scratchDSN(t, "opened_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	as := d.Assets()
	hunt, free := govHunt(t, d), int64(0)
	if plain, err := d.CreateTaskWithOptions("no rules", "goal", TaskCreateOptions{}); err != nil {
		t.Fatal(err)
	} else {
		free = plain.ID
	}
	for _, task := range []int64{hunt, free} {
		for _, r := range [][3]string{{"exact_host", "login.partner.example", "true"}, {"subdomain", "static.partner.example", "true"}, {"root_domain", "opened.example", "true"},
			{"exact_host", "asked.example", "false"}, {"exact_host", "www.town.gov", "true"}} {
			if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,domain,source,approved_by_operator) VALUES($1,$2,$3,'manual',$4::boolean)`, task, r[0], r[1], r[2]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,net,source,approved_by_operator) VALUES($1,'ip','192.0.2.7','manual',true)`, hunt); err != nil {
		t.Fatal(err)
	}
	block, allow, err := as.HuntRules(hunt)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"login.partner.example": true, "a.login.partner.example": false, "partner.example": false, "static.partner.example": true,
		"a.static.partner.example": true, "api.opened.example": true, "asked.example": false, "www.town.gov": false, "shop.example.com": true, "other.example": false} {
		if got := EvaluateAssetGate(block, allow, []string{host}, nil, []string{"https://" + host + "/"}); got.Allowed != want {
			t.Errorf("%s: %+v, want %v", host, got, want)
		}
	}
	for ip, want := range map[string]bool{"192.0.2.7": true, "192.0.2.8": false} {
		if got := EvaluateAssetGate(block, allow, nil, []string{ip}, nil); got.Allowed != want {
			t.Errorf("%s: %+v, want %v", ip, got, want)
		}
	}
	if _, allow, err := as.HuntRules(free); err != nil || len(allow) != 0 {
		t.Errorf("a hunt without allow rules has %v now, %v", allow, err)
	}
}
