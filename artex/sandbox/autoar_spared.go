package sandbox

import (
	"encoding/json"
	"log"
	"slices"
	"strings"
)

// Spared reports whether names, the Spares of a block rule, cover host. Each entry stands
// between two spaces: "agency.gov" is that name and all below it, "=agency.gov" that name
// alone, as in the scope of a task. Whole labels are compared, so "agency.gov" covers neither
// myagency.gov nor agency.gov.evil.example. What is no proper name is never covered.
func Spared(names, host string) bool {
	if names == "" {
		return false
	}
	h := canonicalDenyDomain(host, "exact_domain")
	if h == "" || strings.HasPrefix(h, ".") || strings.Contains(h, "..") || strings.ContainsFunc(h, notInName) {
		return false
	}
	if strings.Contains(names, " ="+h+" ") {
		return true
	}
	for rest, more := h, true; more; _, rest, more = strings.Cut(rest, ".") {
		if strings.Contains(names, " "+rest+" ") {
			return true
		}
	}
	return false
}

// notInName is true for what no host name has: in "evil.gov/.agency.gov" the host is evil.gov.
func notInName(r rune) bool {
	return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
}

// fitDenyEnv returns rules without the names they leave alone when the list is too long for the
// environment of the egress proxy with them. The rules then hold for these names too, and the
// commands of the task still run.
func fitDenyEnv(rules []DenyRule) []DenyRule {
	if !slices.ContainsFunc(rules, func(r DenyRule) bool { return r.Spares != "" }) {
		return rules
	}
	if raw, err := json.Marshal(rules); err != nil || len("ARTEX_DENY_RULES=")+len(raw) <= MaxDenyEnvBytes {
		return rules
	}
	log.Print("[sandbox] the scope is too long to say which hosts the built-in asset rules leave alone: they stay closed")
	out := slices.Clone(rules)
	for i := range out {
		out[i].Spares = ""
	}
	return out
}
