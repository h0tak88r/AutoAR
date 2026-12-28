package db

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/sandbox"
	"golang.org/x/net/publicsuffix"
)

// The built-in asset rules close government and education sites to every hunt. A hunt whose own
// scope names such a host may test it: there a built-in rule yields for the names in the hunt's
// allow rules, which only a person writes. No other approval lifts one, and every other rule
// holds as it is.

// builtinSuffixes are the patterns that the built-in rules ship with, all of them fuzzy_domain
// (seedDefaultAssetInterceptRules). A row keeps its mark when a person makes it match something
// else, and is that person's rule then.
var builtinSuffixes = []string{".gov", ".gov.cn", ".edu", ".edu.cn"}

// HuntRules are the rules a hunt goes by: the block rules, the global ones and its own, and its
// allow rules. The built-in ones say what they leave alone (Spares). Without a hunt, taskID 0,
// they are the global ones. An error comes without rules: whoever asks must refuse then.
func (s *AssetStore) HuntRules(taskID int64) (block, allow []AssetInterceptRule, err error) {
	return huntRules(s.scopeQuerier(), taskID)
}

// HuntRulesContext is HuntRules honoring ctx.
func (s *AssetStore) HuntRulesContext(ctx context.Context, taskID int64) (block, allow []AssetInterceptRule, err error) {
	if s.tx != nil {
		return huntRules(rulesIn{ctx, s.tx}, taskID)
	}
	return huntRules(rulesIn{ctx, s.db}, taskID)
}

// rulesReader is what the rules are read with.
type rulesReader interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// rulesIn reads them in ctx.
type rulesIn struct {
	ctx context.Context
	q   scopeQuerierContext
}

func (r rulesIn) Query(query string, args ...any) (*sql.Rows, error) {
	return r.q.QueryContext(r.ctx, query, args...)
}

func huntRules(q rulesReader, taskID int64) (block, allow []AssetInterceptRule, err error) {
	global, err := readRules(q, scanAssetInterceptRule, `SELECT `+assetInterceptRuleCols+` FROM asset_intercept_rules ORDER BY builtin DESC, id DESC`)
	if err != nil || taskID <= 0 {
		return global, nil, err
	}
	own, err := readRules(q, scanTaskInterceptRule, `SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE task_id=$1 ORDER BY action, id`, taskID)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range own {
		if r.Action == "allow" {
			allow = append(allow, r)
		} else {
			block = append(block, r)
		}
	}
	block = append(SpareScope(global, allow), block...)
	if hasEnabledRule(allow) { // without one everything may be tested that no rule blocks
		opened, err := openedHosts(q, taskID)
		if err != nil {
			return nil, nil, err
		}
		allow = append(allow, opened...)
	}
	return block, allow, nil
}

// openedHosts are the hosts that a person opened for a hunt after it had begun, as allow rules:
// what the hunt may reach it may also record. They lift no built-in rule.
func openedHosts(q rulesReader, taskID int64) (out []AssetInterceptRule, err error) {
	rows, err := q.Query(`SELECT CASE WHEN kind='exact_host' THEN 'exact_domain' WHEN kind IN ('ip','cidr') THEN 'cidr' ELSE 'domain_suffix' END,
COALESCE(NULLIF(domain,''), net::text, value, '') FROM task_scope
WHERE task_id=$1 AND approved_by_operator AND NOT COALESCE(expanded,false) AND kind IN ('exact_host','subdomain','root_domain','ip','cidr') ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		r := AssetInterceptRule{Enabled: true, Action: "allow", Note: "opened for this hunt"}
		if err := rows.Scan(&r.Kind, &r.Pattern); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func readRules(q rulesReader, scan func(interface{ Scan(...any) error }) (AssetInterceptRule, error), query string, args ...any) ([]AssetInterceptRule, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetInterceptRule
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// SpareScope returns the global rules with the names that the built-in ones leave alone in a
// hunt with these allow rules: the enabled ones for a domain. One that is a public suffix, such
// as "gov" or "k12.ca.us", names no site and lifts nothing.
func SpareScope(global, allow []AssetInterceptRule) []AssetInterceptRule {
	var alone, below []string
	for _, r := range allow {
		if !r.Enabled || r.Action != "allow" {
			continue
		}
		switch r.Kind {
		case "exact_domain":
			if name := CanonicalInterceptDomain(r.Pattern); namesSite(name) {
				alone = append(alone, name)
			}
		case "domain_suffix":
			if name := DomainSuffixPattern(r.Pattern); namesSite(name) {
				below = append(below, name)
			}
		}
	}
	out := slices.Clone(global)
	for i, r := range out {
		if !r.Builtin || r.Kind != "fuzzy_domain" || !slices.Contains(builtinSuffixes, r.Pattern) {
			continue
		}
		names := slices.Clone(below)
		for _, name := range alone {
			if _, hit := matchOne(r, []string{name}, nil, nil, true); hit { // the others are none of its business
				names = append(names, "="+name)
			}
		}
		if len(names) > 0 {
			out[i].Spares = " " + strings.Join(names, " ") + " "
		}
	}
	return out
}

// namesSite is false for what is no host name and for a public suffix.
func namesSite(name string) bool {
	suffix, _ := publicsuffix.PublicSuffix(name)
	return hostName.MatchString(name) && suffix != name
}

// notSpared are the names among domains that r is about: all but those it leaves alone.
func (r AssetInterceptRule) notSpared(domains []string) []string {
	if r.Spares == "" {
		return domains
	}
	return slices.DeleteFunc(slices.Clone(domains), func(d string) bool { return sandbox.Spared(r.Spares, d) })
}

// spareRoot returns the block rules for asset a. Rules are matched with the root domain of its
// host too. That is no second target: what leaves the host alone leaves its root alone here, or
// a host that the hunt names without its root would stay closed.
func (a *Asset) spareRoot(block []AssetInterceptRule) []AssetInterceptRule {
	out := slices.Clone(block)
	for i, r := range out {
		if sandbox.Spared(r.Spares, a.Domain) {
			out[i].Spares += "=" + CanonicalInterceptDomain(a.RootDomain) + " "
		}
	}
	return out
}
