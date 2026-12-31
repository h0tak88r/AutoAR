package api

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// huntTaskOptions are the options of the engine's own New hunt form, under its names
// (createTaskReq in artex/server/server.go). They go to the engine as they come and it
// checks them. AutoAR refuses only what goes beyond the program's scope.
type huntTaskOptions struct {
	CategoryID           *int64   `json:"category_id,omitempty"`
	LLMProfileIDs        []int64  `json:"llm_profile_ids,omitempty"`
	LLMRotate            bool     `json:"llm_rotate,omitempty"`
	SourceTaskIDs        []string `json:"source_task_ids,omitempty"`
	CompanyIDs           []int64  `json:"company_ids,omitempty"`
	TimeoutSeconds       int      `json:"timeout_seconds"`
	PlanHeartbeatSeconds int      `json:"plan_heartbeat_seconds,omitempty"`
	SeedFirstIntent      bool     `json:"seed_first_intent,omitempty"`
	CoverageEnabled      *bool    `json:"coverage_enabled,omitempty"` // nil = on
	TaskMode             string   `json:"task_mode,omitempty"`
	CoverageProfile      string   `json:"coverage_profile,omitempty"`
	TargetGate           *bool    `json:"target_gate"`               // hosts outside the scope wait for an approval; nil = on
	Turbo                bool     `json:"turbo"`                     // approvals are given automatically
	AutoOpenHosts        bool     `json:"auto_open_hosts,omitempty"` // a new host opens without a person
	BugHunt              *bool    `json:"bug_hunt"`                  // no time for what can only end in a low; false = Pentest, nil = on
	NoAccounts           bool     `json:"no_accounts,omitempty"`     // the program allows no accounts: the run signs in nowhere
}

// huntCredential is a test account as the engine takes it. Without a password the
// agents register the account.
type huntCredential struct {
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password"`
	Note     string `json:"note"`
}

// checkTyped refuses an allow rule or a test account for something outside the
// program. A block rule can only narrow the hunt.
func (p *huntProgram) checkTyped(rules []huntRule, accounts []huntCredential) *huntError {
	for _, r := range rules {
		if r.Action != "allow" {
			continue
		}
		pattern := strings.TrimSpace(r.Pattern)
		if strings.HasPrefix(r.Kind, "fuzzy_") {
			return huntRefuse(http.StatusBadRequest, "The fuzzy allow rule %q cannot be checked against the scope of %s. Name a domain, an address or a network instead.", clipRunes(pattern, 100), p.Name)
		}
		if r.Kind == "domain_suffix" {
			pattern = "*." + strings.TrimLeft(pattern, "*.")
		}
		if p.verdict(pattern) != "in" {
			return huntRefuse(http.StatusBadRequest, "The allow rule for %s goes beyond the scope of %s.", clipRunes(pattern, 100), p.Name)
		}
	}
	for _, a := range accounts {
		if p.verdict(a.Domain) != "in" {
			return huntRefuse(http.StatusBadRequest, "The test account %s is for %q, which is not in the scope of %s.", clipRunes(a.Username, 100), clipRunes(a.Domain, 100), p.Name)
		}
	}
	return nil
}

// checkWithEngine refuses a linked company or hunt that has more in its scope than the
// program: the agents take over what they have. get asks the engine as the user.
func (p *huntProgram) checkWithEngine(in huntTaskOptions, get func(path string, out any) error) *huntError {
	const failed = "The AutoAi run was not started"
	type entry struct{ Kind, Domain, Net, Value string }
	check := func(whose string, scope []entry) *huntError {
		for _, e := range scope {
			switch {
			case e.Kind == "domain" && p.opens(firstNonEmptyStr(e.Domain, e.Value)):
			case e.Kind == "exact_host" && p.verdict(firstNonEmptyStr(e.Domain, e.Value)) == "in": // opens nothing below it
			case (e.Kind == "ip" || e.Kind == "cidr") && p.verdict(firstNonEmptyStr(e.Net, e.Value)) == "in":
			case e.Kind == "icp" || e.Kind == "keyword": // finds assets, opens none
			default:
				return huntRefuse(http.StatusBadRequest, "%s has %s in its scope, which is not in the scope of %s.", whose, firstNonEmptyStr(e.Domain, e.Net, e.Value), p.Name)
			}
		}
		return nil
	}
	for _, id := range in.CompanyIDs {
		var c struct {
			Company struct{ Name string }
			Scope   []entry
		}
		if err := get("/api/companies/"+strconv.FormatInt(id, 10), &c); err != nil {
			return huntEngineFailure(failed, err, true)
		}
		if herr := check("The company "+c.Company.Name, c.Scope); herr != nil {
			return herr
		}
	}
	for _, id := range in.SourceTaskIDs {
		var t struct{ Egress []entry }
		if err := get("/api/tasks/"+url.PathEscape(id)+"/scope", &t); err != nil {
			return huntEngineFailure(failed, err, true)
		}
		if herr := check("The linked AutoAi run "+id, t.Egress); herr != nil {
			return herr
		}
	}
	if *in.TargetGate && !in.Turbo && !in.AutoOpenHosts {
		return nil
	}
	var health struct {
		ScopeGuard bool `json:"scope_guard"`
	}
	if err := get("/api/health", &health); err != nil {
		return huntEngineFailure(failed, err, true)
	}
	if !health.ScopeGuard {
		return huntRefuse(http.StatusConflict, "The scope guard is off, so only the target gate and your approvals keep an AutoAi run on %s in scope. Leave the gate on, and Turbo and the automatic approval of new hosts off.", p.Name)
	}
	return nil
}

// opens reports whether an engine scope entry for the domain stays in the program's
// scope. Such an entry opens everything below the domain too, except below a host that
// the program lists alone (buildScopePolicy in artex/server/scopeguard.go).
func (p *huntProgram) opens(domain string) bool {
	return p.lists(domain) || p.verdict(domain) == "in" && p.verdict("*."+domain) == "in"
}

// lists reports whether the domain is an entry of the program's scope, alone or as "*.domain".
func (p *huntProgram) lists(domain string) bool {
	return slices.ContainsFunc(p.In, func(a db.ProgramScopeAsset) bool {
		host, _, _, mid := huntAssetHost(a.Asset)
		return host == domain && !mid && huntAssetIsWeb(a)
	})
}
