package db

import "testing"

func TestSettleCoverageByMethods(t *testing.T) {
	cell := func(result, methods, missing string) HuntCoverage {
		return HuntCoverage{Result: result, Methods: methods, Missing: missing}
	}
	for _, c := range []struct {
		name     string
		cur, in  HuntCoverage
		want     HuntCoverage
		wantKeep bool
	}{
		{"a clean result without methods closes, as before", cell("partial", "GET", "PUT"), cell("clean", "", ""), cell("clean", "GET", ""), false},
		{"partial never replaces a clean result nobody knows the methods of", cell("clean", "", ""), cell("partial", "GET", "PUT"), cell("partial", "GET", "PUT"), true},
		{"a clean result that saw the method stays", cell("clean", "GET PUT", ""), cell("partial", "GET", "PUT"), cell("partial", "GET", "PUT"), true},
		{"a finding stays", cell("finding", "GET", ""), cell("partial", "GET", "PUT"), cell("partial", "GET", "PUT"), true},
		{"a finding keeps what is open", cell("partial", "GET", "PUT"), cell("finding", "GET", ""), cell("finding", "GET", "PUT"), false},
		{"a dismissed finding leaves the rest open", cell("finding", "GET", "PUT"), cell("clean", "GET", ""), cell("partial", "GET", "PUT"), false},
	} {
		got, keep := settleCoverage(c.in, &c.cur)
		if keep != c.wantKeep || (!keep && got != c.want) {
			t.Errorf("%s: %+v keep %v", c.name, got, keep)
		}
	}
}
