package server

import (
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// reservedNameRules are block rules that a user could store before the names were checked.
var reservedNameRules = []struct{ kind, pattern, domain string }{
	{"exact_domain", "localhost", "localhost"},
	{"domain_suffix", "*.localhost", "localhost"},
	{"domain_suffix", "*.invalid", "invalid"},
	{"domain_suffix", "*.test", "test"},
	{"domain_suffix", "*.example", "example"},
}

// A stored block rule for a reserved name stays in force and leaves the approved scope.
func TestStoredReservedNameRulesKeepTheScopePG(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	task, err := pg.CreateTaskWithOptions("reserved-"+strconv.FormatInt(time.Now().UnixNano(), 36), "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	for _, s := range []struct{ kind, value string }{{"root_domain", "example.com"}, {"ip", "192.0.2.0/24"}} {
		if _, err := pg.Assets().AddOperatorScope(task.ID, s.kind, s.value, "approved"); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range reservedNameRules {
		rule, err := pg.CreateAssetInterceptRule(r.kind, r.pattern, "", true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := pg.DeleteAssetInterceptRule(rule.ID); err != nil {
				t.Errorf("delete rule: %v", err)
			}
		})
	}

	info, err := taskSandboxRunInfoChecked(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
	if err != nil {
		t.Errorf("the scope could not be read: %v", err)
	}
	if !slices.Contains(info.ScopeDomains, "example.com") || !slices.Contains(info.ScopeCIDRs, "192.0.2.0/24") {
		t.Fatalf("approved scope lost: domains=%v cidrs=%v", info.ScopeDomains, info.ScopeCIDRs)
	}
	for _, r := range reservedNameRules {
		if !runInfoHasDeny(info, r.kind, r.domain) {
			t.Errorf("deny rule %s %s missing: %+v", r.kind, r.domain, info.DenyRules)
		}
	}

	// The egress policy built from it: deny wins even when the scope names the host.
	hosts := []string{"localhost", "a.localhost", "a.invalid", "a.test", "a.example"}
	policy, err := sandbox.NewEgressPolicy("t", append(slices.Clone(info.ScopeDomains), hosts...), info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.SetDeny(info.DenyRules); err != nil {
		t.Fatalf("the egress policy refuses the rules: %v", err)
	}
	for _, h := range hosts {
		if policy.AllowsDomain(h) {
			t.Errorf("egress policy allows %s", h)
		}
	}
	if !policy.AllowsDomain("www.example.com") {
		t.Error("egress policy refuses the approved scope")
	}

	// The target gate reads the same stored rules.
	rules, err := pg.ListAssetInterceptRulesContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if _, _, hit := db.MatchAssetInterceptRules(rules, []string{h}, nil, nil); !hit {
			t.Errorf("target gate lets %s pass", h)
		}
	}
	if r, _, hit := db.MatchAssetInterceptRules(rules, []string{"www.example.com"}, nil, nil); hit {
		t.Errorf("target gate stops the approved scope: %+v", r)
	}
}

// All that the write path takes, the read path takes with the same result, and the egress
// policy can enforce it.
func TestBlockRuleWriteAndReadAgree(t *testing.T) {
	type rule struct{ kind, pattern string }
	good := []rule{
		{"exact_domain", "Example.com."}, {"domain_suffix", ".example.com"},
		{"fuzzy_domain", ".gov"}, {"fuzzy_domain", ".gov.cn"}, {"fuzzy_domain", ".edu"}, {"fuzzy_domain", ".edu.cn"},
		{"cidr", "10.0.0.0/8"}, {"cidr", "192.0.2.7/24"}, {"cidr", "::1/128"}, {"exact_ip", "192.0.2.1"},
		{"fuzzy_ip", "192.0.2."}, {"exact_url", "https://example.com/a?b=*"}, {"fuzzy_url", "/logout"},
	}
	for _, r := range reservedNameRules {
		good = append(good, rule{r.kind, r.pattern})
	}
	for _, r := range good {
		write := assetInterceptRuleReq{Kind: r.kind, Pattern: r.pattern}
		if err := validateAssetInterceptRuleReq(&write); err != nil {
			t.Errorf("write refuses %v: %v", r, err)
			continue
		}
		for _, stored := range []string{r.pattern, write.Pattern} {
			read := assetInterceptRuleReq{Kind: r.kind, Pattern: stored}
			if err := validateStoredBlockRule(&read); err != nil || read.Pattern != write.Pattern {
				t.Errorf("read of %s %q = %q, %v; write gave %q", r.kind, stored, read.Pattern, err, write.Pattern)
			}
		}
	}

	// An older rule for a whole TLD is refused when new and enforced when stored.
	for _, r := range []rule{{"exact_domain", "com"}, {"domain_suffix", "*.com"}} {
		if validateAssetInterceptRuleReq(&assetInterceptRuleReq{Kind: r.kind, Pattern: r.pattern}) == nil {
			t.Errorf("write takes %v", r)
		}
		if err := validateStoredBlockRule(&assetInterceptRuleReq{Kind: r.kind, Pattern: r.pattern}); err != nil {
			t.Errorf("read refuses %v: %v", r, err)
		}
	}

	// What cannot be enforced is refused in both, so a stored one still closes the scope.
	for _, r := range []rule{
		{"exact_domain", "a..test"}, {"exact_domain", "local host"}, {"exact_domain", "a=b.example.com"},
		{"domain_suffix", "*."}, {"domain_suffix", "a*.example.com"}, {"domain_suffix", "example.com:443"},
		{"fuzzy_domain", "*.example.com"}, {"fuzzy_domain", "example.com/a"},
		{"exact_domain", "0xC0000201"}, {"domain_suffix", "*.0xc0000201"}, {"exact_domain", "3221225985"},
		{"cidr", "192.0.2.0/33"}, {"exact_ip", "not-an-ip"}, {"nokind", "example.com"},
	} {
		if validateAssetInterceptRuleReq(&assetInterceptRuleReq{Kind: r.kind, Pattern: r.pattern}) == nil {
			t.Errorf("write takes %v", r)
		}
		if validateStoredBlockRule(&assetInterceptRuleReq{Kind: r.kind, Pattern: r.pattern}) == nil {
			t.Errorf("read takes %v", r)
		}
	}
}

// An allow rule opens egress, so a single label stays refused there.
func TestTaskAllowRuleRefusesASingleLabel(t *testing.T) {
	for _, r := range []struct {
		action, kind, pattern string
		ok                    bool
	}{
		{"allow", "domain_suffix", "*.test", false},
		{"allow", "exact_domain", "localhost", false},
		{"allow", "domain_suffix", "*.com", false},
		{"allow", "domain_suffix", "example.com:443", false},
		{"allow", "domain_suffix", "*.example.com", true},
		{"block", "domain_suffix", "*.test", true},
		{"block", "exact_domain", "localhost", true},
		{"block", "domain_suffix", "*.com", false},
	} {
		err := validateTaskInterceptRuleReq(&taskInterceptRuleReq{Action: r.action, Kind: r.kind, Pattern: r.pattern})
		if (err == nil) != r.ok {
			t.Errorf("%+v: %v", r, err)
		}
	}
}
