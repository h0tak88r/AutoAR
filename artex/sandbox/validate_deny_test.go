package sandbox

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateExecRequestBoundsDenyRules(t *testing.T) {
	valid := ExecRequest{Argv: []string{"true"}, DenyRules: []DenyRule{
		{Kind: "domain_suffix", Pattern: "*.blocked.example"},
		{Kind: "exact_ip", Pattern: "203.0.113.9"},
	}}
	if err := ValidateExecRequest(&valid); err != nil {
		t.Fatalf("valid deny rules rejected: %v", err)
	}

	tooMany := ExecRequest{Argv: []string{"true"}}
	pat := strings.Repeat("a", MaxDenyPatternBytes)
	for i := 0; i < MaxDenyRules; i++ {
		tooMany.DenyRules = append(tooMany.DenyRules, DenyRule{Kind: "fuzzy_domain", Pattern: pat})
	}
	if err := ValidateExecRequest(&tooMany); err == nil || !strings.Contains(err.Error(), "MAX_ARG_STRLEN") {
		t.Fatalf("oversized ARTEX_DENY_RULES accepted: %v", err)
	}

	longKind := ExecRequest{Argv: []string{"true"}, DenyRules: []DenyRule{
		{Kind: strings.Repeat("k", MaxDenyKindBytes+1), Pattern: "example.com"},
	}}
	if err := ValidateExecRequest(&longKind); err == nil {
		t.Fatal("overlong deny kind accepted")
	}

	emptyPattern := ExecRequest{Argv: []string{"true"}, DenyRules: []DenyRule{
		{Kind: "exact_domain", Pattern: "  "},
	}}
	if err := ValidateExecRequest(&emptyPattern); err == nil {
		t.Fatal("empty deny pattern accepted")
	}
}

// TestValidateExecRequestRejectsUnbuildableDenyRules: the door must refuse what
// SetDeny would refuse, so a caller gets a 400 instead of a runner failure, and
// a malformed rule never reaches the proxy.
func TestValidateExecRequestRejectsUnbuildableDenyRules(t *testing.T) {
	cases := map[string]DenyRule{
		"unknown kind":   {Kind: "exact_url", Pattern: "https://example.com/admin"},
		"bad ip":         {Kind: "exact_ip", Pattern: "203.0.113"},
		"bad cidr":       {Kind: "cidr", Pattern: "203.0.113.0/33"},
		"url as domain":  {Kind: "exact_domain", Pattern: "https://evil.example/"},
		"host:port":      {Kind: "exact_domain", Pattern: "evil.example:443"},
		"glob exact":     {Kind: "exact_domain", Pattern: "*"},
		"overlong rule":  {Kind: "fuzzy_domain", Pattern: strings.Repeat("a", MaxDenyPatternBytes+1)},
		"NUL in pattern": {Kind: "exact_domain", Pattern: "evil\x00.example"},
	}
	for name, rule := range cases {
		req := ExecRequest{Argv: []string{"true"}, DenyRules: []DenyRule{rule}}
		err := ValidateExecRequest(&req)
		if err == nil {
			t.Errorf("%s: invalid deny rule accepted", name)
			continue
		}
		if !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: error %v is not ErrBadRequest", name, err)
		}
	}
}
