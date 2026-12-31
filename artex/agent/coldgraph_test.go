package agent

import (
	"reflect"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// helper: intent/fact node
func intent(id int64, state string) cgNode { return cgNode{ID: id, Kind: db.KindIntent, State: state} }
func fact(id int64) cgNode                 { return cgNode{ID: id, Kind: db.KindFact, State: "confirmed"} }
func yields(from, to int64) cgEdge         { return cgEdge{From: from, Rel: db.RelYields, To: to} }
func derived(from, to int64) cgEdge        { return cgEdge{From: from, Rel: db.RelDerivedFrom, To: to} }

func ptr(v int64) *int64 { return &v }

// §Appendix snapshot 1: a→b→c, b→d, with d live (running) and c settled/inactive.
// Expected: d/b/a hot (b kept hot by the live b→d branch); c is a cold candidate
// but an isolated singleton → not folded.
func TestHotCold_AnyLiveBranchKeepsChainHot(t *testing.T) {
	t.Parallel()
	// a(intent) → b(intent) → c(fact); b → d(intent, running)
	nodes := []cgNode{intent(1, "done"), intent(2, "done"), fact(3), intent(4, "running")}
	edges := []cgEdge{derived(1, 2), yields(2, 3), derived(2, 4)}
	g := newColdGraph(nodes, edges)
	hot := g.hotSet()
	for _, id := range []int64{1, 2, 4} {
		if !hot[id] {
			t.Fatalf("node %d should be hot (ancestor of / is live intent 4)", id)
		}
	}
	if hot[3] {
		t.Fatalf("node 3 (dead leaf c) should be cold")
	}
	structCold := g.structuralCold(hot)
	if !structCold[3] || len(structCold) != 1 {
		t.Fatalf("only node 3 should be structurally cold, got %v", structCold)
	}
}

// §Appendix snapshot 2: once d also finishes, a/b/c/d are all cold and connected → one block.
func TestHotCold_WholeChainFoldsWhenAllSettled(t *testing.T) {
	t.Parallel()
	nodes := []cgNode{intent(1, "done"), intent(2, "done"), fact(3), intent(4, "done")}
	edges := []cgEdge{derived(1, 2), yields(2, 3), derived(2, 4)}
	g := newColdGraph(nodes, edges)
	hot := g.hotSet()
	if len(hot) != 0 {
		t.Fatalf("nothing should be hot once all settled, got %v", hot)
	}
	structCold := g.structuralCold(hot)
	// all stamped R+ rounds ago
	stamps := map[int64]*int64{1: ptr(1), 2: ptr(1), 3: ptr(1), 4: ptr(1)}
	elig := g.eligibleCold(structCold, stamps, 100, defaultColdParams())
	if len(elig) != 4 {
		t.Fatalf("all 4 nodes should be eligible cold, got %d", len(elig))
	}
	blocks := g.group(elig, stamps, defaultColdParams())
	if len(blocks) != 1 || len(blocks[0].Members) != 4 {
		t.Fatalf("expected one 4-member block, got %+v", blocks)
	}
}

// §2.3 debounce: a freshly-cooled node (stamp too recent) is not yet eligible.
func TestDebounce_RecentlyCooledNotEligible(t *testing.T) {
	t.Parallel()
	nodes := []cgNode{intent(1, "done"), fact(2)}
	edges := []cgEdge{yields(1, 2)}
	g := newColdGraph(nodes, edges)
	structCold := g.structuralCold(g.hotSet())
	stamps := map[int64]*int64{1: ptr(98), 2: ptr(98)} // cooled at round 98
	elig := g.eligibleCold(structCold, stamps, 100, defaultColdParams())
	if len(elig) != 0 {
		t.Fatalf("nodes cooled only 2 rounds ago (<R=6) must not be eligible, got %v", elig)
	}
	elig = g.eligibleCold(structCold, stamps, 104, defaultColdParams()) // now 6 rounds
	if len(elig) != 2 {
		t.Fatalf("after R rounds both should be eligible, got %v", elig)
	}
}

// §3.1: a SETTLED hub kept hot only by ancestry to a live descendant (the real
// grap.log shape — exhausted/done intents with one live branch), whose OTHER
// children are flat dead leaves. Those leaves share the hot hub as parent, have
// no cold↔cold edges, yet must group (not stay singletons). Note: were the hub
// itself live (running), rule 1 would force its facts hot — that is a different
// case; here the hub is exhausted and hot only via the 50→77 live branch.
func TestGrouping_SharedParentRescuesFlatFanout(t *testing.T) {
	t.Parallel()
	// hub(50) exhausted, hot via live descendant 77; dead cold facts 51..54.
	nodes := []cgNode{intent(50, "exhausted"), intent(77, "running")}
	edges := []cgEdge{derived(50, 77)}
	for id := int64(51); id <= 54; id++ {
		nodes = append(nodes, fact(id))
		edges = append(edges, yields(50, id))
	}
	g := newColdGraph(nodes, edges)
	hot := g.hotSet()
	if !hot[50] || !hot[77] {
		t.Fatalf("hub 50 (ancestor of live 77) and live 77 must be hot")
	}
	structCold := g.structuralCold(hot)
	stamps := map[int64]*int64{}
	for id := int64(51); id <= 54; id++ {
		stamps[id] = ptr(1)
	}
	elig := g.eligibleCold(structCold, stamps, 100, defaultColdParams())
	blocks := g.group(elig, stamps, defaultColdParams())
	// rule① alone would leave 51..54 as 4 singletons; rule② groups them into 1.
	if len(blocks) != 1 {
		t.Fatalf("expected 1 shared-parent block, got %d: %+v", len(blocks), blocks)
	}
	if len(blocks[0].Members) != 4 {
		t.Fatalf("block should hold all 4 dead leaves, got %v", blocks[0].Members)
	}
	// the hot hub is an anchor, never a member.
	if len(blocks[0].Anchors) != 1 || blocks[0].Anchors[0] != 50 {
		t.Fatalf("hub 50 should be the sole anchor, got %v", blocks[0].Anchors)
	}
	for _, m := range blocks[0].Members {
		if m == 50 {
			t.Fatalf("hub 50 must not be a member")
		}
	}
}

// §3①: a lone cold child under a hot parent stays an unfolded singleton.
func TestGrouping_LoneColdChildStaysSingleton(t *testing.T) {
	t.Parallel()
	nodes := []cgNode{intent(50, "running"), intent(77, "running"), fact(51)}
	edges := []cgEdge{derived(50, 77), yields(50, 51)}
	g := newColdGraph(nodes, edges)
	structCold := g.structuralCold(g.hotSet())
	elig := g.eligibleCold(structCold, map[int64]*int64{51: ptr(1)}, 100, defaultColdParams())
	blocks := g.group(elig, nil, defaultColdParams())
	if len(blocks) != 0 {
		t.Fatalf("a single cold leaf must not fold, got %+v", blocks)
	}
}

// §5.3: signature is stable under reordering and changes when a member's
// content_version bumps.
func TestSignature_StableAndVersionSensitive(t *testing.T) {
	t.Parallel()
	b := block{Members: []int64{12, 28, 41}, Anchors: []int64{50}}
	cv := map[int64]int{12: 0, 28: 0, 41: 0, 50: 0}
	s1 := blockSignature(b, cv)
	// same members, same versions → same signature
	if s1 != blockSignature(block{Members: []int64{12, 28, 41}, Anchors: []int64{50}}, cv) {
		t.Fatalf("signature must be deterministic")
	}
	// bump a member version → signature changes
	cv2 := map[int64]int{12: 0, 28: 1, 41: 0, 50: 0}
	if s1 == blockSignature(b, cv2) {
		t.Fatalf("signature must change when a member content_version changes")
	}
	// bump anchor version → signature changes (anchor summary affects body)
	cv3 := map[int64]int{12: 0, 28: 0, 41: 0, 50: 1}
	if s1 == blockSignature(b, cv3) {
		t.Fatalf("signature must change when an anchor content_version changes")
	}
}

// computeStampOps: stamp on first cool, never re-stamp, clear on revival.
func TestStampOps(t *testing.T) {
	t.Parallel()
	structCold := map[int64]bool{1: true, 2: true}
	coldSince := map[int64]*int64{2: ptr(5), 3: ptr(4)} // 2 already stamped; 3 stamped but revived
	ops := computeStampOps(structCold, coldSince, 10)
	got := map[int64]stampOp{}
	for _, o := range ops {
		got[o.ID] = o
	}
	if o, ok := got[1]; !ok || !o.Set || o.Round != 10 {
		t.Fatalf("node 1 should be stamped at round 10, got %+v", got[1])
	}
	if _, ok := got[2]; ok {
		t.Fatalf("node 2 already stamped, must not be re-stamped")
	}
	if o, ok := got[3]; !ok || o.Set {
		t.Fatalf("node 3 revived (not cold) → stamp must be cleared, got %+v", got[3])
	}
}

func coldComponent(n int, shape string) (*coldGraph, map[int64]bool) {
	var nodes []cgNode
	var edges []cgEdge
	set := map[int64]bool{}
	if shape == "siblings" {
		nodes = append(nodes, intent(10000, "done"))
	}
	for id := int64(1); id <= int64(n); id++ {
		nodes = append(nodes, fact(id))
		set[id] = true
		switch {
		case shape == "siblings":
			edges = append(edges, yields(10000, id))
		case id == 1:
			continue
		case shape == "star" || (shape == "branch" && id == int64(n)):
			edges = append(edges, derived(1, id))
		default:
			edges = append(edges, derived(id-1, id))
		}
	}
	return newColdGraph(nodes, edges), set
}

func TestGrouping_BoundedComponents(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		shape     string
		n, blocks int
	}{
		{"chain", 100, 4}, {"siblings", 70, 3}, {"star", 65, 3}, {"chain", 993, 32},
	} {
		t.Run(tc.shape, func(t *testing.T) {
			g, set := coldComponent(tc.n, tc.shape)
			p := defaultColdParams()
			blocks := g.group(set, nil, p)
			if len(blocks) != tc.blocks || !reflect.DeepEqual(blocks, g.group(set, nil, p)) {
				t.Fatalf("want %d deterministic blocks, got %v", tc.blocks, blocks)
			}
			// With equal stamps, every ID must appear exactly once in order.
			next := int64(1)
			for _, b := range blocks {
				if len(b.Members) < 2 || len(b.Members) > 32 {
					t.Fatalf("block size %d", len(b.Members))
				}
				if tc.shape == "siblings" && !slices.Equal(b.Anchors, []int64{10000}) ||
					tc.shape == "star" && next > 1 && !slices.Equal(b.Anchors, []int64{1}) {
					t.Fatalf("lost common parent: %v", b)
				}
				for _, id := range b.Members {
					if id != next {
						t.Fatalf("got member %d, want %d", id, next)
					}
					next++
				}
			}
			p.MaxBlock = 0
			if whole := g.group(set, nil, p); int(next)-1 != tc.n || len(whole) != 1 || len(whole[0].Members) != tc.n {
				t.Fatalf("lost members or split an unlimited component of size %d", tc.n)
			}
		})
	}
}

func TestGrouping_SplitKeepsPrefixChunksWhenComponentGrows(t *testing.T) {
	t.Parallel()
	p := defaultColdParams()
	g, set := coldComponent(256, "chain")
	base := g.group(set, nil, p)
	if len(base) != 8 {
		t.Fatalf("want eight full blocks, got %d", len(base))
	}
	for _, tc := range []struct {
		shape     string
		n, stable int
	}{
		{"chain", 257, 7}, {"branch", 257, 7}, {"chain", 258, 8},
	} {
		g, set := coldComponent(tc.n, tc.shape)
		blocks := g.group(set, nil, p)
		if len(blocks) != 9 || !reflect.DeepEqual(blocks[:tc.stable], base[:tc.stable]) {
			t.Fatalf("%s of size %d shifted a full prefix block", tc.shape, tc.n)
		}
		next := int64(32*tc.stable + 1)
		for _, b := range blocks[tc.stable:] {
			if len(b.Members) < 2 || len(b.Members) > 32 {
				t.Fatalf("invalid tail %v", b)
			}
			for _, id := range b.Members {
				if id != next {
					t.Fatalf("tail member %d, want %d", id, next)
				}
				next++
			}
		}
		if int(next)-1 != tc.n {
			t.Fatalf("incomplete tail for %d nodes", tc.n)
		}
	}
}

// A relation that Dreamer guessed is linked to its facts. It must not make a block
// of facts that were too few to fold, nor join the blocks of two directions. A
// direction from Dreamer is real work and keeps its parent hot like any other.
func TestGrouping_DreamerRelationFoldsNothing(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("fold", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	node := func(kind, state, origin string, parents ...int64) int64 {
		t.Helper()
		id, err := s.AddNode(kind, map[string]any{"summary": "a record"}, 0, state, origin, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range parents {
			if err := s.Link(p, db.RelDerivedFrom, id); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	a, b := node(db.KindFact, "confirmed", "worker"), node(db.KindFact, "confirmed", "worker")
	relation := node(db.KindFact, "confirmed", "dreamer", a, b)
	parent := node(db.KindFact, "confirmed", "worker")
	node(db.KindIntent, "open", "dreamer", parent)
	digest := node(db.KindDigest, db.StateDigestActive, "system")
	if err := s.Link(digest, db.RelCovers, relation); err != nil {
		t.Fatal(err)
	}

	g, _, err := loadColdGraph(s)
	if err != nil {
		t.Fatal(err)
	}
	if got := g.covers[digest]; !reflect.DeepEqual(got, []int64{relation}) {
		t.Errorf("a digest covers %v, want the relation %d", got, relation)
	}
	hot := g.hotSet()
	if !hot[parent] {
		t.Error("the parent of an open direction from Dreamer is not hot")
	}
	cold := g.structuralCold(hot)
	if !cold[a] || !cold[b] || !cold[relation] {
		t.Fatalf("cold %v, want the facts %d and %d and the relation %d", cold, a, b, relation)
	}
	if blocks := g.group(cold, nil, defaultColdParams()); len(blocks) != 0 {
		t.Errorf("a relation folds its facts: %v", blocks)
	}
}
