package db

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/sandbox"
	"golang.org/x/net/publicsuffix"
)

// normalizeInitialGoalHost lower-cases host and drops every outer dot and space:
// later consumers strip some of them, so the guard strips all of them.
func normalizeInitialGoalHost(host string) string {
	return strings.TrimFunc(strings.ToLower(host), func(r rune) bool {
		return r == '.' || unicode.IsSpace(r)
	})
}

// IsPublicSuffixHost reports whether host is itself a public suffix (com,
// co.uk, github.io) or the parent of a wildcard rule (ck, kawasaki.jp): a scope
// row for it would cover every name under it. An IP address and an unlisted
// single label (a lab host name) are not suffixes; a single label that is a real
// TLD (app, dev) is one.
//
// It is stricter than ParseScopeLine, which refuses ICANN suffixes only: this
// approval is inferred from goal text, not typed as a scope line, and the
// operator can still add such a row by hand.
func IsPublicSuffixHost(host string) bool {
	h := normalizeInitialGoalHost(host)
	if h == "" || net.ParseIP(h) != nil {
		return false
	}
	// The list holds punycode names. The mapping can also turn a Unicode full
	// stop into an outer dot.
	h = strings.Trim(sandbox.ScopeDomainASCII(h), ".")
	suf, icann := publicsuffix.PublicSuffix(h)
	if suf == h && (icann || strings.Contains(suf, ".")) {
		return true
	}
	// A wildcard rule (*.ck, *.kawasaki.jp) makes every label under h a suffix.
	probe := "_." + h
	suf, _ = publicsuffix.PublicSuffix(probe)
	return suf == probe
}

func isDisallowedInitialGoalHost(host string) bool {
	h := normalizeInitialGoalHost(host)
	return h == "" ||
		h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		h == "localdomain" ||
		strings.HasSuffix(h, ".localdomain") ||
		IsPublicSuffixHost(h)
}

// SeedInitialGoalOperatorScope records a single operator scope row for the goal host
// inferred from the primary target of an operator-submitted task Goal.
//
// Guardrails enforced atomically before any write:
//   - Only two kinds are accepted: "ip" (strictly /32 or /128, never a CIDR
//     range) or "subdomain" (a row for the goal host, never widened to
//     root_domain and never a public suffix).
//   - No-op if the task already has any approved manual scope row (including
//     linked companies).
//   - Hard-deny prefixes (loopback, link-local, IMDS, management overlays,
//     NAT64 forms), loopback hostname aliases, and all enabled global and
//     task-level asset block rules (including URL rules against targetURL) are
//     checked before inserting.
//
// Callers must invoke this only from authenticated operator task creation,
// never from LLM-triggered paths such as spawn_task.
func (s *AssetStore) SeedInitialGoalOperatorScope(taskID int64, kind, value, targetURL, reason string) (bool, error) {
	if s == nil || taskID <= 0 {
		return false, nil
	}
	raw := strings.TrimSpace(value)
	if raw == "" {
		return false, nil
	}

	var (
		domain    string
		netStr    string
		insertVal string
		domains   []string
		ips       []string
	)
	switch kind {
	case "ip":
		if strings.Contains(raw, "/") {
			return false, nil
		}
		host := strings.Trim(stripHostPort(raw), "[]")
		netStr = ipToHostCIDR(host)
		if netStr == "" {
			return false, nil
		}
		pfx, err := netip.ParsePrefix(netStr)
		if err != nil {
			return false, nil
		}
		insertVal = pfx.Addr().Unmap().String()
		ips = []string{insertVal}
	case "subdomain":
		if strings.ContainsAny(raw, "* \t\r\n/\\@%[]") {
			return false, nil
		}
		domain = DomainKey(stripHostPort(raw))
		if isDisallowedInitialGoalHost(domain) || strings.ContainsAny(domain, ":%") || net.ParseIP(domain) != nil {
			return false, nil
		}
		insertVal = domain
		domains = []string{domain}
	default:
		return false, nil
	}

	run := func(scoped *AssetStore) (bool, error) {
		var hasManual bool
		if err := scoped.scopeQuerier().QueryRow(`SELECT EXISTS(
			SELECT 1 FROM task_scope
			WHERE task_id=$1 AND approved_by_operator AND source='manual' AND NOT COALESCE(expanded,false)
		)`, taskID).Scan(&hasManual); err != nil {
			return false, err
		}
		if hasManual {
			return false, nil
		}
		blockRules, err := loadTaskBlockRules(scoped.scopeQuerier(), taskID)
		if err != nil {
			return false, err
		}
		if !taskScopeAllowedForTurbo(blockRules, kind, domain, netStr, "", nil) {
			return false, nil
		}
		if u := strings.TrimSpace(targetURL); u != "" {
			if _, _, hit := MatchAssetInterceptRules(blockRules, domains, ips, []string{u}); hit {
				return false, nil
			}
		}
		if _, err := scoped.addScopeInternal(taskID, kind, insertVal, 0, reason, "manual", true, false); err != nil {
			return false, err
		}
		return true, nil
	}

	if s.tx != nil {
		if err := lockTaskRowForScopeWrite(s.tx, taskID); err != nil {
			return false, err
		}
		if err := lockTaskScopeDecisions(context.Background(), s.tx, taskID); err != nil {
			return false, err
		}
		return run(s)
	}
	if s.db == nil {
		return false, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskRowForScopeWrite(tx, taskID); err != nil {
		return false, err
	}
	if err := lockTaskScopeDecisions(context.Background(), tx, taskID); err != nil {
		return false, err
	}
	seeded, err := run(&AssetStore{db: s.db, company: s.company, tx: tx})
	if err != nil || !seeded {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
