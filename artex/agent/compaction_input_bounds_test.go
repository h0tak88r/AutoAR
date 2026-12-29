package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestCompressionInputBounds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		n    int
	}{
		{"anchors", 40}, {"multibyte", 32}, {"metadata", 32},
		{"dense", 32}, {"oversized context", 150},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b block
			var nodes []cgNode
			var edges []cgEdge
			index := map[int64]*db.Node{}
			for id := int64(1); id <= int64(tc.n); id++ {
				b.Members = append(b.Members, id)
				nodes = append(nodes, fact(id))
				n := &db.Node{ID: id, Kind: db.KindFact, State: "confirmed"}
				data := map[string]string{"summary": fmt.Sprintf("item %d.", id)}
				switch tc.name {
				case "anchors":
					data["summary"] += strings.Repeat("x", 5000)
				case "multibyte":
					data["summary"] += strings.Repeat("测", 1200)
				case "metadata":
					data["confidence"] = strings.Repeat("c", 4096)
					data["source"] = strings.Repeat("s", 4096)
					n.Origin = strings.Repeat("o", 4096)
				}
				n.Payload, _ = json.Marshal(data)
				index[id] = n
			}
			switch tc.name {
			case "anchors":
				for id := int64(101); id <= 120; id++ {
					b.Anchors = append(b.Anchors, id)
					raw, _ := json.Marshal(map[string]string{"summary": strings.Repeat("y", 5000)})
					index[id] = &db.Node{ID: id, Kind: db.KindIntent, State: "done", Payload: raw}
				}
			case "dense", "oversized context":
				for _, from := range b.Members {
					for _, to := range b.Members {
						if from != to {
							edges = append(edges, derived(from, to))
							if tc.name == "dense" {
								edges = append(edges, yields(from, to))
							}
						}
					}
				}
			}

			in := buildCompressionInput(newColdGraph(nodes, edges), b, index)
			if len(in) > 96*1024 || !utf8.ValidString(in) || strings.Contains(in, "[input truncated") {
				t.Fatalf("invalid or hard-clipped input (%d bytes)", len(in))
			}
			for _, id := range b.Members {
				want := fmt.Sprintf("- #%d [fact/confirmed] item %d.", id, id)
				if tc.name == "metadata" {
					want += " (confidence=" + strings.Repeat("c", 61) + "…, source=" + strings.Repeat("s", 253) + "…, origin=" + strings.Repeat("o", 61) + "…)\n"
				}
				if strings.Count(in, want) != 1 {
					t.Fatalf("missing or duplicate member %d with its summary and attributes", id)
				}
			}
			switch tc.name {
			case "anchors":
				if strings.Count(in, "…[truncated]") != 52 || !strings.Contains(in, "(8 more anchors omitted)") {
					t.Fatal("want 40 clipped summaries and 12 clipped anchors")
				}
			case "multibyte":
				if strings.Count(in, "…[truncated]") != 32 {
					t.Fatal("summary space was not shared by all members")
				}
			case "dense":
				if strings.Count(in, "yields/derives→") != 992 {
					t.Fatal("want one edge per ordered pair")
				}
			case "oversized context":
				if !strings.HasSuffix(in, "…[context truncated]\n") {
					t.Fatal("expected the context to be clipped before dropping any members")
				}
			}
		})
	}
}

func TestCapCompressionInputHardCeiling(t *testing.T) {
	t.Parallel()
	nodes := map[int64]*db.Node{10: {Kind: db.KindIntent, State: "done", Payload: json.RawMessage(`{"summary":"plain text"}`)}}
	if got := buildCompressionInput(&coldGraph{}, block{Members: []int64{10}}, nodes); got != "[Member nodes (to be compressed)]:\n- #10 [intent/done] plain text\n" {
		t.Fatalf("short input changed: %q", got)
	}
	const marker = "\n[input truncated to fit the model context]\n"
	line := "- #12345 [fact/confirmed] " + strings.Repeat("数据", 200) + "\n"
	for _, row := range []string{line, "数"} {
		in := strings.Repeat(row, 96*1024/len(row)+1)
		out := capCompressionInput(in)
		body, cut := strings.CutSuffix(out, marker)
		if !cut || len(out) > 96*1024 || !utf8.ValidString(out) || body != strings.Repeat(row, (96*1024-len(marker))/len(row)) {
			t.Fatalf("bad truncation of %d-byte rows to %d bytes", len(row), len(out))
		}
	}
}

func TestGroupedPromptsStayBoundedForHugeComponent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		shape     string
		n, blocks int
	}{{"siblings", 2141, 67}, {"chain", 5380, 169}} {
		g, set := coldComponent(tc.n, tc.shape)
		raw, _ := json.Marshal(map[string]string{"summary": strings.Repeat("a", 300)})
		nodes := map[int64]*db.Node{}
		for id := range set {
			nodes[id] = &db.Node{ID: id, Kind: db.KindFact, State: "confirmed", Payload: raw}
		}
		blocks := g.group(set, nil, defaultColdParams())
		total := 0
		for _, b := range blocks {
			in := buildCompressionInput(g, b, nodes)
			if len(b.Members) > 32 || len(in) > 96*1024 || strings.Count(in, "[fact/confirmed]") != len(b.Members) {
				t.Fatalf("%s: %d members, %d bytes", tc.shape, len(b.Members), len(in))
			}
			total += len(b.Members)
		}
		if len(blocks) != tc.blocks || total != tc.n {
			t.Fatalf("%s: got %d blocks covering %d members", tc.shape, len(blocks), total)
		}
	}
}
