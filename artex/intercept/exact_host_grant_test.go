package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestExactHostGrantDoesNotCoverTheGate(t *testing.T) {
	t.Parallel()
	grants := []db.ScopeEgress{{Kind: "exact_host", Value: "a.example.test"}}
	for _, host := range []string{"a.example.test", "b.example.test", "example.test", "www.a.example.test"} {
		if scopeGrantCover(grants, &checkedTarget{Target: Target{Kind: TargetDomain, Host: host}}) {
			t.Fatalf("exact egress grant covered the gate for %s", host)
		}
	}
}
