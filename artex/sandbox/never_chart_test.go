package sandbox

import (
	"net/netip"
	"os"
	"regexp"
	"testing"
)

// chartNeverLiterals reads the address literals of the chart's sandboxRanges
// helper, which is the string the admission policy compares against
// ARTEX_NEVER_CIDRS.
func chartNeverLiterals(t *testing.T) []netip.Prefix {
	t.Helper()
	raw, err := os.ReadFile("../deploy/helm/artex/templates/_helpers.tpl")
	if err != nil {
		t.Fatalf("read the chart helper: %v", err)
	}
	// Only the lines that build $never: the same helper also names the
	// default-denied ranges, which the proxy is allowed to reach inside a scope.
	var lines []byte
	for _, line := range regexp.MustCompile(`(?m)^\{\{- \$never[^\n]*`).FindAll(raw, -1) {
		lines = append(lines, line...)
		lines = append(lines, '\n')
	}
	if len(lines) == 0 {
		t.Fatal("no $never list found in _helpers.tpl")
	}
	var out []netip.Prefix
	for _, m := range regexp.MustCompile(`"([0-9A-Fa-f:.]+/[0-9]{1,3})"`).FindAllSubmatch(lines, -1) {
		p, err := netip.ParsePrefix(string(m[1]))
		if err != nil {
			t.Fatalf("chart literal %q: %v", m[1], err)
		}
		out = append(out, p.Masked())
	}
	return out
}

// TestChartNeverListMatchesTheProxy keeps the two copies of the never list in
// step, position by position. Admission refuses a proxy pod unless
// ARTEX_NEVER_CIDRS equals the chart's string after masking, as one ordered
// comma-joined value, so a set comparison would pass while the string differs:
// an address added to one side only is an outage on a Kubernetes install, and a
// reordered or duplicated entry is one too.
func TestChartNeverListMatchesTheProxy(t *testing.T) {
	chart := chartNeverLiterals(t)
	if len(chart) != len(neverCIDRs) {
		t.Fatalf("the chart lists %d never ranges and the proxy %d; admission compares one exact string", len(chart), len(neverCIDRs))
	}
	for i, raw := range neverCIDRs {
		want, err := netip.ParsePrefix(raw)
		if err != nil {
			t.Fatalf("never list holds %q: %v", raw, err)
		}
		if got := chart[i].Masked(); got != want.Masked() {
			t.Errorf("position %d: the chart has %s, the proxy has %s; the order is part of the string admission compares",
				i, got, want.Masked())
		}
	}
}
