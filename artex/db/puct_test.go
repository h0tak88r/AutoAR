package db

import (
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestPuctSchedulerEnabled(t *testing.T) {
	for value, want := range map[string]bool{"": true, "on": true, "1": true, "anything": true, "off": false, " OFF ": false, "0": false, "False": false, "no": false} {
		t.Setenv(PuctSchedulerEnv, value)
		if got := PuctSchedulerEnabled(); got != want {
			t.Errorf("%q: %v", value, got)
		}
	}
}

func TestPuctKeys(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"": "", " App.Example.TEST. ": "app.example.test", "app.example.test:8443": "app.example.test", "[2001:DB8::1]:443": "2001:db8::1",
		"[::1]": "::1", "2001:db8::1": "2001:db8::1", "::1": "::1", "10.0.0.5:80": "10.0.0.5", "android:pkg": "android:pkg",
		strings.Repeat("a", 300): strings.Repeat("a", puctMaxKey), "a\x00b\nc": "abc",
	} {
		if got := PuctHost(in); got != want {
			t.Errorf("host %q: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"": "", "  ": "", "?a=1": "", "/": "/", "//": "/", "/#top": "/", "/Users/": "/users", "users//list": "/users/list", "/users?id=1": "/users",
		"/users/17": "/users/{id}", "/users/{user_id}": "/users/{id}", "/users/:id/edit": "/users/{id}/edit", "/users/<int:id>": "/users/{id}",
		"/users/[redacted]": "/users/{id}", "/f/3F2504E0-4F89-11D3-9A0C-0305E82C3301": "/f/{id}", "/f/deadbeef": "/f/{id}", "/f/deadbee": "/f/deadbee",
		"/files/My%20report.pdf": "/files/my report.pdf", "/a%2Fb": "/a/b", "/a+b": "/a+b", "/100%/x": "/100%/x",
		"/t/Ab3dEf6hIj9kLm2nOp5qRs8t": "/t/{id}", "/notification_preferences_settings": "/notification_preferences_settings",
		"/a\x00\x1b[31m": "/a[31m", "/" + strings.Repeat("xyz/", 100): ("/" + strings.Repeat("xyz/", 100))[:puctMaxKey],
	} {
		got := PuctRoute(in)
		if got != want {
			t.Errorf("route %q: %q, want %q", in, got, want)
		}
		if again := PuctRoute(got); again != got {
			t.Errorf("route %q is no fixed point: %q", got, again)
		}
	}
	if got := PuctLeaf(" IDOR ", "http:GET", "Alice"); got != "idor|http:get|alice" {
		t.Errorf("leaf %q", got)
	}
	if PuctLeaf("", " ", "") != "" || PuctLeaf("", "rce", "") != "|rce|" {
		t.Error("leaf of missing parts")
	}
	for in, want := range map[string][2]string{
		"https://App.test:8443/Users/7?x=1#y": {"app.test", "/users/{id}"}, "https://app.test": {"app.test", ""}, "https://app.test/": {"app.test", "/"},
		"https://app.test/users/{id}": {"app.test", "/users/{id}"}, "app.test": {"app.test", ""}, "app.test:80/x?q": {"app.test", "/x"},
		"10.0.0.5:80": {"10.0.0.5", ""}, "android:pkg/.Activity": {"android:pkg", "/.activity"}, "content://authority/rows": {"authority", "/rows"},
		"https://app.test/%zz/a": {"app.test", "/%zz/a"}, "": {"", ""},
	} {
		if host, route := PuctSurface(in); host != want[0] || route != want[1] {
			t.Errorf("surface %q: %q %q, want %q", in, host, route, want)
		}
	}
}

func puctAt(host, route string) PuctPath { return PuctPath{Host: host, Route: route} }

// repeatOutcome is n runs on p, all with this reward.
func repeatOutcome(p PuctPath, reward float64, n int) []PuctOutcome {
	return slices.Repeat([]PuctOutcome{{p, reward}}, n)
}

func TestPuctOrderNeedsAReason(t *testing.T) {
	t.Parallel()
	items := []PuctItem{{Path: puctAt("a", "/x"), Priority: 5}, {Path: puctAt("b", "/y"), Priority: 5}, {Priority: 5}}
	for name, s := range map[string]PuctState{
		"nothing":                  {},
		"work in progress":         {Running: []PuctPath{puctAt("a", "/x")}, Pressure: map[string]bool{"a": true}},
		"outcome on another host":  {Outcomes: repeatOutcome(puctAt("c", "/x"), 1, 3)},
		"outcome without a host":   {Outcomes: repeatOutcome(puctAt("", ""), 1, 3)},
		"signal for another host":  {Signals: []PuctSignal{{Host: "c", Kind: "k", Weight: 1}}},
		"signal for another route": {Signals: []PuctSignal{{Host: "a", Route: "/y", Kind: "k", Weight: 1}}},
		"signal without a host":    {Signals: []PuctSignal{{Kind: "k", Weight: 1}}},
		"weights that count nothing": {Signals: []PuctSignal{{Host: "a", Kind: "k"}, {Host: "a", Kind: "l", Weight: -1},
			{Host: "a", Kind: "m", Weight: math.NaN()}, {Host: "a", Kind: "n", Weight: math.Inf(1)}}},
	} {
		if got := PuctOrder(items, s, 2); got != nil {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, s := range map[string]PuctState{
		"outcome": {Outcomes: []PuctOutcome{{puctAt("a", "/other"), 0}}},
		"signal":  {Signals: []PuctSignal{{Host: "b", Kind: "k", Weight: 0.1}}},
	} {
		if got := PuctOrder(items, s, 5); len(got) != 3 {
			t.Errorf("%s: %v", name, got)
		}
		if got := PuctOrder(items, s, 1); len(got) != 1 {
			t.Errorf("%s: limit not kept: %v", name, got)
		}
		if got := PuctOrder(items, s, 0); len(got) != 0 {
			t.Errorf("%s: limit 0: %v", name, got)
		}
	}
	if got := PuctOrder(nil, PuctState{Outcomes: repeatOutcome(puctAt("a", ""), 1, 1)}, 5); got != nil {
		t.Errorf("no items: %v", got)
	}
}

// puctScores returns the scores of the children of the node on path, by their first item.
func puctScores(items []PuctItem, s PuctState, path ...string) []float64 {
	n, _ := puctTree(items, s)
	for _, key := range path {
		n = n.index[key]
	}
	top, sum := math.Inf(-1), 0.0
	for _, k := range n.kids {
		top = max(top, k.logit)
	}
	for _, k := range n.kids {
		sum += math.Exp(k.logit - top)
	}
	var out []float64
	for _, k := range n.kids {
		out = append(out, k.score(math.Exp(k.logit-top)/sum, math.Sqrt(float64(min(n.runs, 64)+1))))
	}
	return out
}

func wantScores(t *testing.T, what string, got []float64, want ...float64) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %v, want %v", what, got, want)
	}
	for i := range got {
		if !(math.Abs(got[i]-want[i]) <= 1e-4) { // so that NaN fails
			t.Errorf("%s: %v, want %v", what, got, want)
			return
		}
	}
}

// The numbers are worked out by hand from
// W/(N+1) + 1.25*P*sqrt(Nparent+1)/(1+N) - 0.15*S - 0.25*D.
func TestPuctScores(t *testing.T) {
	t.Parallel()
	a, b := puctAt("a", "/x"), puctAt("b", "/y")
	// Logits 4.5 and 3: P = 1/(1+e^-1.5) = 0.81757 and 0.18243.
	items := []PuctItem{{Path: a, Priority: 9}, {Path: b, Priority: 6}}
	one := PuctState{Outcomes: repeatOutcome(a, -0.35, 1)}
	// a: -0.35/2 + 1.25*0.81757*sqrt(2)/2 - 0.15/3 - 0.25/3. b: 1.25*0.18243*sqrt(2).
	wantScores(t, "one dead end", puctScores(items, one), 0.41430, 0.32249)
	if got := PuctOrder(items, one, 2); !slices.Equal(got, []int{0, 1}) {
		t.Errorf("one dead end outweighs three points of priority: %v", got)
	}
	three := PuctState{Outcomes: repeatOutcome(a, -0.35, 3)}
	// a: -1.05/4 + 1.25*0.81757*2/4 - 0.15 - 0.25. b: 1.25*0.18243*2.
	wantScores(t, "three dead ends", puctScores(items, three), -0.15152, 0.45607)
	if got := PuctOrder(items, three, 2); !slices.Equal(got, []int{1, 0}) {
		t.Errorf("an untouched host loses to three dead ends: %v", got)
	}
	// S and D stay at their full value: a: -1.75/6 + 1.25*0.81757*sqrt(6)/6 - 0.4.
	wantScores(t, "five dead ends", puctScores(items, PuctState{Outcomes: repeatOutcome(a, -0.35, 5)}), -0.27446, 0.55858)
	// Negative, but no dead end: -0.45/4 + 1.25*0.81757*2/4 - 0.15.
	wantScores(t, "clean negatives", puctScores(items, PuctState{Outcomes: repeatOutcome(a, -0.15, 3)}), 0.24848, 0.45607)

	// One gain as the last run: S = D = 0. a: (1-1.05)/5 + 1.25*0.81757*sqrt(5)/5.
	gain := []PuctOutcome{{a, 1}}
	dead := repeatOutcome(a, -0.35, 3)
	wantScores(t, "gain after dead ends", puctScores(items, PuctState{Outcomes: slices.Concat(gain, dead)}), 0.44703, 0.50991)
	// Two dead ends since then: S = D = 2/3. a: (1-1.75)/7 + 1.25*0.81757*sqrt(7)/7 - 0.4*2/3.
	wantScores(t, "dead ends after a gain", puctScores(items, PuctState{Outcomes: slices.Concat(dead[:2], gain, dead)}), 0.01246, 0.60333)
	// Nothing is lost and nothing gained: a: 1.25*0.81757*sqrt(2)/2 - 0.15/3.
	wantScores(t, "no result", puctScores(items, PuctState{Outcomes: repeatOutcome(a, 0, 1)}), 0.67264, 0.32249)

	// Rewards outside of the range: 1/2 + 1.25*0.81757*sqrt(2)/2, and a dead end as above.
	wantScores(t, "too much", puctScores(items, PuctState{Outcomes: repeatOutcome(a, 1e9, 1)}), 1.22264, 0.32249)
	wantScores(t, "too little", puctScores(items, PuctState{Outcomes: repeatOutcome(a, math.Inf(-1), 1)}), 0.41430, 0.32249)
	wantScores(t, "not a number", puctScores(items, PuctState{Outcomes: repeatOutcome(a, math.NaN(), 1)}), 0.67264, 0.32249)

	// Work in progress is a run without a reward and says nothing about stagnation.
	wantScores(t, "running", puctScores(items, PuctState{Running: []PuctPath{a}}), 0.72264, 0.32249)
	// Pressure is full stagnation: 1.25*0.81757 - 0.15.
	wantScores(t, "pressure", puctScores(items, PuctState{Pressure: map[string]bool{"a": true}}), 0.87196, 0.22804)

	// The runs of the parent stop to count at 64: b = 1.25*0.18243*sqrt(65).
	wantScores(t, "many runs", puctScores(items, PuctState{Outcomes: repeatOutcome(a, 0, 500)}), -0.13355, 1.83851)

	// The same bound decides an order: 500 small gains, 0.12 against 0.07. With all runs of
	// the parent it would be 0.16 against 0.19.
	far := []PuctItem{{Path: a, Priority: 10}, {Path: b}}
	if got := PuctOrder(far, PuctState{Outcomes: repeatOutcome(a, 0.1, 500)}, 1); !slices.Equal(got, []int{0}) {
		t.Errorf("the runs of the parent count without a bound: %v", got)
	}

	// Own visits count on the leaf only. P = 0.5: 0.625 - 0.15*2/3, 0.625 - 0.15.
	visited := []PuctItem{{Path: PuctPath{"a", "/x", "l"}, Visits: 2}, {Path: PuctPath{"a", "/x", "m"}, Visits: 1 << 40}, {Path: PuctPath{"a", "/x", "n"}, Visits: -5}}
	wantScores(t, "visits", puctScores(visited, PuctState{}, "a", "/x"), 0.41667-0.1, 0.41667-0.15, 0.41667)
	wantScores(t, "visits on the route", puctScores(visited, PuctState{}, "a"), 1.25)
}

func TestPuctSignals(t *testing.T) {
	t.Parallel()
	items := []PuctItem{{Path: puctAt("a", "/x")}, {Path: puctAt("a", "/y")}}
	logits := func(signals ...PuctSignal) [2]float64 {
		root, _ := puctTree(items, PuctState{Signals: signals})
		return [2]float64{root.index["a"].index["/x"].logit, root.index["a"].index["/y"].logit}
	}
	on := func(route, kind string, w float64) PuctSignal {
		return PuctSignal{Host: "a", Route: route, Kind: kind, Weight: w}
	}
	for name, tc := range map[string]struct {
		signals []PuctSignal
		want    [2]float64
	}{
		"a route":                {[]PuctSignal{on("/x", "k", 0.5)}, [2]float64{0.5, 0}},
		"the whole host":         {[]PuctSignal{on("", "k", 0.5)}, [2]float64{0.5, 0.5}},
		"a kind counts once":     {[]PuctSignal{on("/x", "k", 0.25), on("/x", "k", 0.5), on("", "k", 0.25)}, [2]float64{0.5, 0.25}},
		"kinds add up":           {[]PuctSignal{on("/x", "k", 0.25), on("/x", "l", 0.5)}, [2]float64{0.75, 0}},
		"to a bound":             {[]PuctSignal{on("/x", "k", 1), on("/x", "l", 1)}, [2]float64{1.5, 0}},
		"a broken weight is out": {[]PuctSignal{on("/x", "k", math.NaN()), on("/x", "l", math.Inf(1)), on("/x", "m", -3), on("/x", "n", 0.5)}, [2]float64{0.5, 0}},
	} {
		if got := logits(tc.signals...); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	for range 50 {
		if got := puctBonus([]PuctSignal{on("", "k", 0.1), on("", "l", 0.2), on("", "m", 0.3)}, ""); got != puctBonus([]PuctSignal{on("", "m", 0.3), on("", "l", 0.2), on("", "k", 0.1)}, "") {
			t.Fatalf("the sum %v depends on the order of the kinds", got)
		}
	}
	if got := PuctOrder(items, PuctState{Signals: []PuctSignal{on("/y", "k", 0.25)}}, 2); !slices.Equal(got, []int{1, 0}) {
		t.Errorf("the route with a signal is not first: %v", got)
	}
}

func TestPuctOrderTies(t *testing.T) {
	t.Parallel()
	why := PuctState{Outcomes: []PuctOutcome{{puctAt("a", "/none"), 0}, {puctAt("b", "/none"), 0}, {puctAt("c", "/none"), 0}}}
	on := func(host, route string, prio int) PuctItem {
		return PuctItem{Path: puctAt(host, route), Priority: prio}
	}
	at := func(host string, prio int) PuctItem { return on(host, "/x", prio) }
	for name, tc := range map[string]struct {
		items []PuctItem
		want  []int
	}{
		"the first item":                      {[]PuctItem{at("b", 5), at("a", 5), at("c", 5)}, []int{0, 1, 2}},
		"above 10 only the tie-break differs": {[]PuctItem{at("a", 10), at("b", 40), at("c", 11)}, []int{1, 2, 0}},
		"below 0 as well":                     {[]PuctItem{at("a", -9), at("b", 0), at("c", -1)}, []int{1, 2, 0}},
		"priority inside a leaf":              {[]PuctItem{at("a", 1), at("a", 3), at("a", 2), at("a", 3)}, []int{1, 3, 2, 0}},
		"the best item stands for its host":   {[]PuctItem{at("a", 4), at("b", 5), at("a", 5)}, []int{1, 2, 0}},
		"on whichever route it is":            {[]PuctItem{on("a", "/x", 1), on("b", "/x", 6), on("a", "/y", 9)}, []int{2, 1, 0}},
		"above 10 as well":                    {[]PuctItem{on("a", "/x", 1), on("b", "/x", 15), on("a", "/y", 20)}, []int{2, 1, 0}},
	} {
		if got := PuctOrder(tc.items, why, 9); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// 1000 times 0.1 is not exactly 100 times 1.
	sums := PuctState{Outcomes: slices.Concat(repeatOutcome(puctAt("a", "/x"), 0.1, 1000), repeatOutcome(puctAt("b", "/x"), 1, 100), repeatOutcome(puctAt("b", "/x"), 0, 900))}
	for _, items := range [][]PuctItem{{at("a", 5), at("b", 5)}, {at("b", 5), at("a", 5)}} {
		if got := PuctOrder(items, sums, 1); !slices.Equal(got, []int{0}) {
			t.Errorf("a rounding error decides: %v", got)
		}
	}
	// A priority above 10 weighs as much as 10, and not more: b is at rest, a had a gain.
	root, _ := puctTree([]PuctItem{at("a", 10), at("b", 1000), at("c", -1000)}, why)
	if a, b, c := root.index["a"].logit, root.index["b"].logit, root.index["c"].logit; a != 5 || b != 5 || c != 0 {
		t.Errorf("logits %v %v %v", a, b, c)
	}
}

func TestPuctOrderSpreads(t *testing.T) {
	t.Parallel()
	var items []PuctItem
	for _, host := range []string{"a", "b", "c"} {
		for i := range 4 {
			items = append(items, PuctItem{Path: puctAt(host, fmt.Sprint("/", i)), Priority: 5})
		}
	}
	hosts := func(order []int) (out string) {
		for _, i := range order {
			out += items[i].Path.Host
		}
		return out
	}
	why := []PuctOutcome{{puctAt("a", ""), 0}, {puctAt("b", ""), 0}, {puctAt("c", ""), 0}}
	if got := hosts(PuctOrder(items, PuctState{Outcomes: why}, 6)); got != "abcabc" {
		t.Errorf("picks do not count as runs: %s", got)
	}
	busy := PuctState{Outcomes: why, Running: []PuctPath{puctAt("a", "/0"), puctAt("a", "/1"), puctAt("b", "/0")}}
	if got := hosts(PuctOrder(items, busy, 4)); got != "cbca" {
		t.Errorf("workers do not spread over the hosts: %s", got)
	}

	// The full reward on a route brings its other work in front of an untouched route:
	// 1/2 + 1.25*0.5*sqrt(2)/2 = 0.94 against 1.25*0.5*sqrt(2) = 0.88. Without it: 0.39.
	routes := []PuctItem{{Path: puctAt("a", "/new"), Priority: 5}, {Path: puctAt("a", "/shop"), Priority: 5}}
	if got := PuctOrder(routes, PuctState{Outcomes: []PuctOutcome{{puctAt("a", "/shop"), 1}}}, 2); !slices.Equal(got, []int{1, 0}) {
		t.Errorf("a gain does not pull its route forward: %v", got)
	}
	if got := PuctOrder(routes, PuctState{Outcomes: []PuctOutcome{{puctAt("a", "/shop"), 0}}}, 2); !slices.Equal(got, []int{0, 1}) {
		t.Errorf("a run without a gain pulls its route forward: %v", got)
	}
	// An outcome of a host reaches its routes only when it names them.
	root, _ := puctTree(routes, PuctState{Outcomes: []PuctOutcome{{PuctPath{"a", "/shop", "other"}, 1}}, Running: []PuctPath{puctAt("a", "/new")}})
	a := root.index["a"]
	if root.runs != 2 || a.runs != 2 || a.index["/shop"].runs != 1 || a.index["/shop"].index[""].runs != 0 || a.index["/new"].index[""].runs != 1 {
		t.Error("runs are not counted along their path")
	}
}

func randomPuct(r *rand.Rand, items, outcomes int) ([]PuctItem, PuctState) {
	path := func() PuctPath {
		return PuctPath{fmt.Sprint("h", r.Intn(8)), fmt.Sprint("/", r.Intn(12)), fmt.Sprint("l", r.Intn(4))}
	}
	in := make([]PuctItem, items)
	for i := range in {
		in[i] = PuctItem{path(), r.Intn(14) - 2, r.Intn(5), r.Intn(3)}
	}
	s := PuctState{Pressure: map[string]bool{"h1": r.Intn(2) == 0}}
	for range outcomes {
		s.Outcomes = append(s.Outcomes, PuctOutcome{path(), []float64{1, 0.5, 0.25, 0, -0.15, -0.35, 99, -99}[r.Intn(8)]})
	}
	for range 20 {
		p := path()
		s.Signals = append(s.Signals, PuctSignal{p.Host, []string{p.Route, ""}[r.Intn(2)], fmt.Sprint("k", r.Intn(6)), r.Float64()})
		s.Running = append(s.Running, path())
	}
	return in, s
}

func TestPuctProperties(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(7))
	bound := 1 + puctExplore*math.Sqrt(puctMaxParent+1) + puctStagnation + puctDeadEnds
	for range 200 {
		items, s := randomPuct(r, 1+r.Intn(40), 1+r.Intn(100))
		var walk func(path ...string)
		walk = func(path ...string) {
			for _, score := range puctScores(items, s, path...) {
				if math.IsNaN(score) || math.Abs(score) > bound {
					t.Fatalf("score %v is out of bounds at %v", score, path)
				}
			}
		}
		walk()
		for _, it := range items {
			walk(it.Path.Host)
			walk(it.Path.Host, it.Path.Route)
		}
		order := PuctOrder(items, s, len(items))
		all := slices.Sorted(slices.Values(order))
		for i, k := range all {
			if len(all) != len(items) || i != k {
				t.Fatalf("%v is no order of %d items", order, len(items))
			}
		}
		// The rest of the order is the one that a task has with the first item in progress.
		first := order[0]
		s.Running = append(s.Running, items[first].Path)
		if rest := PuctOrder(slices.Delete(slices.Clone(items), first, first+1), s, len(items)); rest != nil {
			for i := range rest {
				if rest[i] >= first {
					rest[i]++
				}
			}
			if !slices.Equal(rest, order[1:]) {
				t.Fatalf("with the first of %v in progress the rest is %v", order, rest)
			}
		}
		s.Running = s.Running[:len(s.Running)-1]
		if first := PuctOrder(items, s, 3); !slices.Equal(first, order[:min(3, len(order))]) {
			t.Fatalf("a smaller limit changes the order: %v, %v", first, order)
		}
		r.Shuffle(len(s.Signals), reflect.Swapper(s.Signals))
		r.Shuffle(len(s.Running), reflect.Swapper(s.Running))
		if again := PuctOrder(items, s, len(items)); !slices.Equal(again, order) {
			t.Fatalf("the order of signals changes the result: %v, %v", again, order)
		}
	}
}

func BenchmarkPuctOrder(b *testing.B) {
	items, s := randomPuct(rand.New(rand.NewSource(1)), 200, 1000)
	for b.Loop() {
		PuctOrder(items, s, 20)
	}
}

func BenchmarkPuctOrderFrontier(b *testing.B) {
	items, s := randomPuct(rand.New(rand.NewSource(1)), MaxFrontierCellsPerTask, 1000)
	for i := range items {
		items[i].Path.Route = fmt.Sprint("/", i%700)
	}
	for b.Loop() {
		PuctOrder(items, s, 200)
	}
}

// The cells come in the order of the database: risk area, surface, actor, vector.
func TestRankFrontierCells(t *testing.T) {
	t.Parallel()
	cell := func(surface, risk, state string) FrontierCell {
		return FrontierCell{Surface: "https://" + surface, RiskArea: risk, State: state}
	}
	const open, busy, closed = FrontierStateUntested, FrontierStateRunning, FrontierStateVerifiedClean
	build := func() []FrontierCell {
		cells := []FrontierCell{
			cell("a.test/x", "injection", open),
			cell("a.test/x", "injection", closed),
			cell("a.test/x", "injection", busy),
			cell("b.test/y", "injection", busy),
			cell("b.test/y", "injection", open),
			cell("a.test/x", "route_discovery", open),
			cell("c.test/late", "route_discovery", open),
			cell("c.test/device", "route_discovery", open),
		}
		cells[6].Late, cells[7].RequiresDevice = true, true
		return cells
	}
	names := func(cells []FrontierCell, topN int) (out []string) {
		for _, c := range BuildFrontierSummary(TaskModeCoverage, "", nil, cells, topN).TopUncovered {
			name := strings.TrimPrefix(c.Surface, "https://") + " " + c.RiskArea
			if c.State == busy {
				name += " running"
			}
			out = append(out, name)
		}
		return out
	}
	plain := []string{"a.test/x route_discovery", "a.test/x injection", "b.test/y injection", "a.test/x injection running", "b.test/y injection running",
		"c.test/late route_discovery", "c.test/device route_discovery"}
	if got := names(build(), 9); !slices.Equal(got, plain) {
		t.Fatalf("plain order %q", got)
	}
	cells := build()
	rankFrontierCells(cells, PuctState{}, 9)
	if !reflect.DeepEqual(cells, build()) {
		t.Fatal("cells are ranked without a reason")
	}
	// Three dead ends on a.test: b.test goes first, but no cell leaves its group.
	dead := PuctState{Outcomes: repeatOutcome(puctAt("a.test", "/x"), -0.35, 3)}
	rankFrontierCells(cells, dead, 9)
	ranked := []string{"b.test/y injection", "a.test/x route_discovery", "a.test/x injection", "b.test/y injection running", "a.test/x injection running",
		"c.test/late route_discovery", "c.test/device route_discovery"}
	if got := names(cells, 9); !slices.Equal(got, ranked) {
		t.Fatalf("ranked order %q", got)
	}
	if cells[1].Rank != 0 {
		t.Fatal("a closed cell has a rank")
	}
	// Only the first cell of a group has a rank, the others keep the plain order behind it.
	// The late cell and the one for a device, on a host without dead ends, take no place.
	cells = build()
	rankFrontierCells(cells, dead, 1)
	for i, want := range []int{0, 0, 0, 1, 1, 0, 0, 0} {
		if cells[i].Rank != want {
			t.Fatalf("rank %d of cell %d, want %d", cells[i].Rank, i, want)
		}
	}
	if got := names(cells, 9); !slices.Equal(got, ranked) {
		t.Fatalf("order with one rank %q", got)
	}

	// Without a number the default of the summary counts.
	why := PuctState{Outcomes: []PuctOutcome{{puctAt("a.test", ""), 0}, {puctAt("b.test", ""), 0}}}
	var many []FrontierCell
	for i := range 15 {
		many = append(many, cell(fmt.Sprintf("a.test/r%02d", i), "injection", open))
	}
	rankFrontierCells(many, why, 0)
	for i, c := range many {
		if want := i + 1; c.Rank != want && (i < defaultFrontier || c.Rank != 0) {
			t.Fatalf("cell %d has rank %d", i, c.Rank)
		}
	}

	// The risk area is the priority: it comes before the order of the cells. The cell that
	// stalled goes behind the others of its route.
	risk := []FrontierCell{cell("a.test/x", "injection", open), cell("a.test/x", "injection", open), cell("b.test/x", "route_discovery", open)}
	risk[0].Actor, risk[0].StagnationCount, risk[1].Actor = "a", 3, "b"
	rankFrontierCells(risk, why, 9)
	if got := []int{risk[0].Rank, risk[1].Rank, risk[2].Rank}; !slices.Equal(got, []int{3, 2, 1}) {
		t.Fatalf("ranks %v", got)
	}
}

// A branch that spent its budget of turns gives way to work of nearly the same priority, on
// its own route and on others, but keeps its place against work of a much lower one.
func TestPuctCuts(t *testing.T) {
	t.Parallel()
	x, y := puctAt("a", "/x"), puctAt("a", "/y")
	known := PuctState{Outcomes: []PuctOutcome{{puctAt("a", "/z"), 0}}}
	for name, tc := range map[string]struct {
		items []PuctItem
		want  []int
	}{
		"no cut":                 {[]PuctItem{{Path: x, Priority: 6}, {Path: y, Priority: 5}}, []int{0, 1}},
		"another route":          {[]PuctItem{{Path: x, Priority: 6, Cuts: 1}, {Path: y, Priority: 5}}, []int{1, 0}},
		"the same place":         {[]PuctItem{{Path: x, Priority: 6, Cuts: 1}, {Path: x, Priority: 5}}, []int{1, 0}},
		"a much better priority": {[]PuctItem{{Path: x, Priority: 9, Cuts: 1}, {Path: y, Priority: 5}}, []int{0, 1}},
		"more cuts":              {[]PuctItem{{Path: x, Priority: 9, Cuts: 4}, {Path: y, Priority: 5}}, []int{1, 0}},
		"alone":                  {[]PuctItem{{Path: x, Priority: 5, Cuts: 4}}, []int{0}},
		"all cut alike":          {[]PuctItem{{Path: x, Priority: 12, Cuts: 2}, {Path: x, Priority: 14, Cuts: 2}}, []int{1, 0}},
	} {
		if got := PuctOrder(tc.items, known, 5); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
		if got := PuctOrder(tc.items, PuctState{}, 5); name != "no cut" && !slices.Equal(got, tc.want) {
			t.Errorf("%s, without an outcome: %v, want %v", name, got, tc.want)
		}
	}
}
