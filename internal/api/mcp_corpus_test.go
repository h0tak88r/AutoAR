package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	bbscope "github.com/sw33tLie/bbscope/pkg/scope"

	"github.com/h0tak88r/AutoAR/internal/db"
	scopemod "github.com/h0tak88r/AutoAR/internal/scanner/scope"
)

// corpusDomains are the root domains Assets holds.
func corpusDomains(t *testing.T) []string {
	t.Helper()
	out, err := db.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func TestMCPCorpusFill(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "assets")
	member := mcpCaller(t, r, memberTok)

	type imported struct{ Imported, Skipped int }
	if got := mcpDecode[imported](t, member, "corpus", map[string]any{"action": "import", "names": []any{"api.example.com", "https://www.example.com/x", "dev.example.org\nqa.example.org", "nonsense"}}); got.Imported != 4 || got.Skipped != 1 {
		t.Errorf("import = %+v", got)
	}
	type added struct {
		Added   int
		Refused []string `json:"no_domains"`
	}
	got := mcpDecode[added](t, member, "corpus", map[string]any{"action": "add_domains", "names": []any{"*.example.net", "https://Example.NET/", "me@example.com", "localhost"}})
	if got.Added != 1 || !slices.Equal(got.Refused, []string{"me@example.com", "localhost"}) {
		t.Errorf("add_domains = %+v", got)
	}
	if text, isErr := member("corpus", map[string]any{"action": "add_domains", "names": "localhost"}); !isErr {
		t.Errorf("only a name that is none: %s", text)
	}
	if got := corpusDomains(t); !slices.Equal(got, []string{"example.com", "example.net", "example.org"}) {
		t.Errorf("domains = %v", got)
	}

	// Lists without a natural end come in parts too, and an empty one is a list.
	type part struct {
		Total   int
		Next    int `json:"next_offset"`
		Domains []struct{ Domain string }
		Names   []string `json:"subdomains"`
	}
	if got := mcpDecode[part](t, member, "corpus", map[string]any{"action": "domains", "limit": 2}); got.Total != 3 || got.Next != 2 || len(got.Domains) != 2 {
		t.Errorf("domains = %+v", got)
	}
	if got := mcpDecode[part](t, member, "corpus", map[string]any{"action": "subdomains", "domain": "example.org", "offset": 1}); got.Total != 2 || got.Next != 0 || len(got.Names) != 1 {
		t.Errorf("subdomains = %+v", got)
	}
	if text, isErr := member("submissions", map[string]any{"action": "list"}); isErr || !strings.Contains(text, `"submissions": []`) {
		t.Errorf("no submissions = %s", text)
	}

	// A whole list, part by part.
	type found struct {
		Total int
		Next  int `json:"next_offset"`
		Items []struct{ Host string }
	}
	var hosts []string
	for offset := 0; ; {
		part := mcpDecode[found](t, member, "corpus", map[string]any{"action": "search", "tab": "subdomains", "limit": 3, "offset": offset})
		if part.Total != 4 || len(part.Items) > 3 {
			t.Fatalf("part from %d = %+v", offset, part)
		}
		for _, x := range part.Items {
			hosts = append(hosts, x.Host)
		}
		if offset = part.Next; offset == 0 {
			break
		}
	}
	slices.Sort(hosts)
	if !slices.Equal(hosts, []string{"api.example.com", "dev.example.org", "qa.example.org", "www.example.com"}) {
		t.Errorf("read in parts: %v", hosts)
	}
}

func TestMCPCorpusScopeAndChaos(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "assets")
	member := mcpCaller(t, r, memberTok)
	if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "h1", Label: "main", Username: "acme-hunter", Token: "h1-s3cret-value"}); err != nil {
		t.Fatal(err)
	}
	text, isErr := member("corpus", map[string]any{"action": "platforms"})
	if isErr || !strings.Contains(text, `"platform": "immunefi"`) || strings.Contains(text, "acme-hunter") || strings.Contains(text, "H1_TOKEN") {
		t.Errorf("platforms: %s", text)
	}

	was := fetchScope
	t.Cleanup(func() { fetchScope = was })
	var asked scopemod.Options
	fetchScope = func(_ context.Context, o scopemod.Options) ([]bbscope.ProgramData, error) {
		asked = o
		return []bbscope.ProgramData{{Url: "https://example.com/acme", InScope: []bbscope.ScopeElement{
			{Target: "*.example.com", Category: "wildcard"}, {Target: "*.example.org", Category: "wildcard"},
		}}}, nil
	}
	type fetched struct {
		Programs, Added int
		Roots           int `json:"root_domains"`
	}
	if got := mcpDecode[fetched](t, member, "corpus", map[string]any{"action": "fetch_scope", "platform": "immunefi", "programs": []any{"paid"}}); got.Programs != 1 || got.Roots != 2 || got.Added != 2 {
		t.Errorf("fetch_scope = %+v", got)
	}
	if !asked.BBPOnly || asked.PvtOnly || asked.IncludeOOS {
		t.Errorf("asked with %+v", asked)
	}
	if got := corpusDomains(t); !slices.Equal(got, []string{"example.com", "example.org"}) {
		t.Errorf("domains = %v", got)
	}
	if text, isErr := member("corpus", map[string]any{"action": "fetch_scope", "platform": "immunefi", "programs": "best"}); !isErr || !strings.Contains(text, "paid, private") {
		t.Errorf("unknown programs: %s", text)
	}
	if text, isErr := member("corpus", map[string]any{"action": "fetch_scope"}); !isErr {
		t.Errorf("no platform: %s", text)
	}

	t.Setenv("CHAOS_API_KEY", "")
	t.Setenv("PDCP_API_KEY", "")
	if text, isErr := member("corpus", map[string]any{"action": "chaos", "domain": "example.com"}); !isErr || !strings.Contains(text, "is not set") {
		t.Errorf("chaos without a key: %s", text)
	}
	t.Setenv("CHAOS_API_KEY", "pd-value-123456")
	wasChaos := chaosSubdomains
	t.Cleanup(func() { chaosSubdomains = wasChaos })
	chaosSubdomains = func(string) ([]string, error) {
		return []string{"a.example.com", "b.example.com", "c.example.com"}, nil
	}
	type chaosAnswer struct {
		Count, Saved int
		Next         int `json:"next_offset"`
		Subdomains   []string
	}
	if got := mcpDecode[chaosAnswer](t, member, "corpus", map[string]any{"action": "chaos", "domain": "example.com", "save": false, "limit": 2}); got.Count != 3 || got.Saved != 0 || got.Next != 2 || len(got.Subdomains) != 2 {
		t.Errorf("chaos, only looked at = %+v", got)
	}
	if got := mcpDecode[chaosAnswer](t, member, "corpus", map[string]any{"action": "chaos", "domain": "example.com", "offset": 2}); got.Saved != 3 || got.Next != 0 || !slices.Equal(got.Subdomains, []string{"c.example.com"}) {
		t.Errorf("chaos = %+v", got)
	}
}

func TestMCPSearchPolicies(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "programs")
	member := mcpCaller(t, r, memberTok)
	if _, err := db.SaveProgramPolicies([]db.ProgramPolicy{
		{Platform: "h1", Handle: "acme", Policy: "Do not run automated scanners. Second accounts are allowed."},
		{Platform: "bc", Handle: "example", Policy: "Automated scanners are welcome."},
	}); err != nil {
		t.Fatal(err)
	}
	type found struct {
		Keys  []string
		Count int
		Next  int `json:"next_offset"`
	}
	if got := mcpDecode[found](t, member, "programs", map[string]any{"action": "search_policies", "q": "scanners accounts"}); got.Count != 1 || len(got.Keys) != 1 || !strings.Contains(got.Keys[0], "acme") {
		t.Errorf("search_policies = %+v", got)
	}
	// A common word is in very many policies: they come in parts.
	many := make([]db.ProgramPolicy, mcpPoliciesMax+1)
	for i := range many {
		many[i] = db.ProgramPolicy{Platform: "h1", Handle: fmt.Sprintf("example-%04d", i), Policy: "Please be kind."}
	}
	if _, err := db.SaveProgramPolicies(many); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"action": "search_policies", "q": "kind"}
	first := mcpDecode[found](t, member, "programs", args)
	args["offset"] = first.Next
	last := mcpDecode[found](t, member, "programs", args)
	if first.Count != len(many) || len(first.Keys) != mcpPoliciesMax || first.Next != mcpPoliciesMax || len(last.Keys) != 1 || last.Next != 0 || last.Keys[0] != "h1|example-0200" {
		t.Errorf("%d of %d, next %d; then %v, next %d", len(first.Keys), first.Count, first.Next, last.Keys, last.Next)
	}
	if text, isErr := member("programs", map[string]any{"action": "search_policies"}); !isErr {
		t.Errorf("no words: %s", text)
	}
}
