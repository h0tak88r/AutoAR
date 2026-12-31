package agent

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The longest path the hops allow is within the limit, and the scope layers never
// change a path between the powers that existed before them.
func TestScopeLayersKeepTheOtherPaths(t *testing.T) {
	old := slices.DeleteFunc(slices.Clone(capabilityHops), func(h capabilityHop) bool { return h.scoped() || h.from == "access_scoped_service" })
	if len(old) != 32 {
		t.Fatalf("%d hops without the scope layers, want 32", len(old))
	}
	all := capabilityHops
	defer func() { capabilityHops = all }()
	longest := 0
	for _, from := range capabilityKinds {
		for _, to := range capabilityKinds {
			if from.verb == to.verb {
				continue
			}
			held := []capRef{ref(1, from.verb, "")}
			capabilityHops = all
			_, with := capabilityPath(ref(50, to.verb, ""), held, noneClosed)
			longest = max(longest, len(with))
			_, away := scopedCapabilityPath(ref(50, to.verb, "https://"+pathHost+"/"), []capRef{ref(1, from.verb, "https://db.example.test/")}, noneClosed)
			longest = max(longest, len(away))
			if strings.HasSuffix(from.verb, "_scoped_service") || strings.HasSuffix(to.verb, "_scoped_service") {
				continue
			}
			capabilityHops = old
			if _, without := capabilityPath(ref(50, to.verb, ""), held, noneClosed); !slices.Equal(pathKinds(with), pathKinds(without)) {
				t.Errorf("%s to %s: %v, before the scope layers %v", from.verb, to.verb, pathKinds(with), pathKinds(without))
			}
		}
	}
	if longest > maxCapabilityPathHops || longest <= 4 {
		t.Errorf("the longest path has %d hops, want more than the former 4 and at most %d", longest, maxCapabilityPathHops)
	}
}

func TestPathLengthLimit(t *testing.T) {
	all, kinds := capabilityHops, capabilityKinds
	defer func() { capabilityHops, capabilityKinds = all, kinds }()
	capabilityHops, capabilityKinds = nil, nil
	for i := range 11 {
		capabilityKinds = append(capabilityKinds, struct{ verb, meaning string }{fmt.Sprintf("k%d", i), "x"})
		if i > 0 {
			capabilityHops = append(capabilityHops, capabilityHop{fmt.Sprintf("k%d", i-1), fmt.Sprintf("k%d", i), "x"})
		}
	}
	for to, want := range map[int]int{4: 4, 5: 5, 8: 8, 9: 0} {
		if _, path := capabilityPath(ref(50, fmt.Sprintf("k%d", to), ""), []capRef{ref(1, "k0", "")}, noneClosed); len(path) != want {
			t.Errorf("k0 to k%d: %d hops, want %d", to, len(path), want)
		}
	}
}

func TestScopedCapabilityPath(t *testing.T) {
	t.Parallel()
	const other = "https://db.example.test/"
	at := "https://" + pathHost + "/"
	for name, tc := range map[string]struct {
		required capRef
		held     []capRef
		start    int64
		want     []string
	}{
		"a file read elsewhere":            {ref(50, "act_as_admin", at), []capRef{ref(1, "read_file", other)}, 1, []string{"know_credential", "access_scoped_service", "act_as_admin"}},
		"the same power elsewhere":         {ref(50, "read_database", at), []capRef{ref(1, "read_database", other)}, 1, []string{"know_credential", "access_scoped_service", "read_database"}},
		"to the service itself":            {ref(50, "access_scoped_service", at), []capRef{ref(1, "read_file", other)}, 1, []string{"know_credential", "access_scoped_service"}},
		"on the host itself":               {ref(50, "act_as_admin", at), []capRef{ref(1, "read_file", at)}, 0, []string{}},
		"on no named host":                 {ref(50, "act_as_admin", at), []capRef{ref(1, "read_file", "config")}, 0, []string{}},
		"a login reaches out by itself":    {ref(50, "act_as_admin", at), []capRef{ref(1, "know_credential", other)}, 0, []string{}},
		"commands reach out by themselves": {ref(50, "read_file", at), []capRef{ref(1, "execute_command", other)}, 0, []string{}},
		"requests reach out by themselves": {ref(50, "read_file", at), []capRef{ref(1, "request_internal", other)}, 0, []string{}},
		"an unknown power":                 {ref(50, "act_as_admin", at), []capRef{ref(1, "list_images", other)}, 0, []string{}},
	} {
		start, path := scopedCapabilityPath(tc.required, tc.held, noneClosed)
		if got := pathKinds(path); !slices.Equal(got, tc.want) || start.id != tc.start {
			t.Errorf("%s: start %d path %v, want start %d path %v", name, start.id, got, tc.start, tc.want)
		}
	}
	for _, h := range capabilityHops {
		if h.scoped() && h.from != "reach_scoped_service" && !strings.Contains(h.how, "declared in the task scope") {
			t.Errorf("%s to %s does not say that the scope decides: %q", h.from, h.to, h.how)
		}
		if h.to == "access_scoped_service" && !strings.Contains(h.how, "guess") {
			t.Errorf("%s to %s does not rule out guessing: %q", h.from, h.to, h.how)
		}
	}
}

// What is held elsewhere comes after everything that is on the host itself, and
// does not take the bridge away.
func TestScopedPathInUnlockedChains(t *testing.T) {
	t.Parallel()
	facts := []*db.Node{
		bridgeCapability(t, 20, "held", "attacker", "read_file", "https://db.example.test/download"),
		bridgeCapability(t, 30, "required", "admin", "act_as_admin", "https://"+pathHost+"/admin"),
	}
	const away, bridge = "capability_path#30:read_file-to-know_credential", "capability_bridge#30"
	got := perceiveUnlockedChains(facts, nil, nil, nil, chainHistory{})
	if want := []string{bridge, away}; !slices.Equal(chainIDs(got), want) {
		t.Fatalf("chains = %v, want %v", chainIDs(got), want)
	}
	if c := got[1]; c.Host != pathHost || c.Priority != 94 || !strings.Contains(c.NextAction, "step 1 of 3") {
		t.Errorf("chain = %+v", c)
	}

	// While an intent seeks the power, neither is offered.
	open := []*db.Node{historyIntent(t, 40, "running", "become admin: act as admin https://"+pathHost+"/admin")}
	if got := chainIDs(perceiveUnlockedChains(facts, nil, open, nil, chainHistory{})); len(got) != 0 {
		t.Errorf("chains while an intent seeks it = %v", got)
	}

	// A finding on the host itself starts the path instead.
	finding := classFinding(t, 10, "sqli", "in the search on")
	got = perceiveUnlockedChains(facts, []*db.Node{finding}, nil, nil, chainHistory{})
	if chainOf(got, away) != nil || chainOf(got, "capability_path#30:read_database-to-act_as_admin") == nil {
		t.Errorf("chains with a finding on the host = %v", chainIDs(got))
	}
}
