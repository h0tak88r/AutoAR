package agent

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Cells of the coverage ledger that no HTTP request to a host can prove: a surface that is an
// address range, and a host name without an address to test.

// SetUnreachable wires the check that says why a host name has no address to test.
func (w *Worker) SetUnreachable(fn func(ctx context.Context, host string) string) {
	w.unreachable = fn
}

// SetUnreachable wires the same check for a ToolSet built outside a Worker.
func (t *ToolSet) SetUnreachable(fn func(ctx context.Context, host string) string) {
	t.unreachable = fn
}

// coverageUnreachable is why the host of a surface that was recorded as not applicable cannot be
// tested, by the engine's own look and not by the word of the agent. It is "" otherwise.
func (t *ToolSet) coverageUnreachable(ctx context.Context, e db.CoverageEntry, s coverageSurface) string {
	if e.Outcome != db.OutcomeNotApplicable || e.Proven || t.unreachable == nil || !s.web || s.host == "" {
		return ""
	}
	if _, err := netip.ParseAddr(s.host); err == nil {
		return ""
	}
	why := strings.TrimSpace(t.unreachable(ctx, s.host))
	if why == "" {
		return ""
	}
	return "proven unreachable: " + why
}

// unreachableMethods are the methods that such a host proves: the one of the entry, or else all
// that are open on its surface.
func (t *ToolSet) unreachableMethods(ctx context.Context, e db.CoverageEntry, want string) []string {
	if want != "" {
		return []string{want}
	}
	open, err := t.as.OpenCoverageMethodsContext(ctx, t.taskID, e.Surface, e.RiskArea)
	if err != nil {
		slog.Warn("[coverage] open methods not read", "err", err)
	}
	for i, v := range open {
		open[i] = strings.ToUpper(strings.TrimPrefix(v, db.HTTPVectorPrefix))
	}
	return open
}

// rangeHas reports whether the range of s has the address.
func (s coverageSurface) rangeHas(host string) bool {
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && s.within.Contains(a.Unmap())
}

// rangeHasURL is rangeHas for the host of an address of the web.
func (s coverageSurface) rangeHasURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && s.rangeHas(u.Hostname())
}

// rangeNamedIn is namedIn for a range: the fact stands on an address of it or on the range
// itself, or its text names one of the two.
func (s coverageSurface) rangeNamedIn(scope factScopeTarget, text string) bool {
	named := func(host string) bool {
		p, err := netip.ParsePrefix(host)
		return err == nil && p.Masked() == s.within || s.rangeHas(host)
	}
	if scope.hasScope && scope.host != "" {
		return named(scope.host)
	}
	for _, word := range coverageTextWords(strings.ToLower(text)) {
		word = strings.Trim(word, "[](){}<>\"'`.,;:")
		if host, _, err := net.SplitHostPort(word); err == nil && s.rangeHas(host) || named(word) || s.rangeHasURL(word) {
			return true
		}
	}
	return false
}
