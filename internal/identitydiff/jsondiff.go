package identitydiff

// JSON response diffing. We flatten each body to a set of leaf key-paths, then
// classify every path as same-value / different-value / only-in-A / only-in-B.
// Only the key-paths and the per-class counts leave this package — never a leaf
// value. That is what lets the diff describe "identity A received identity B's
// data" without echoing any of that data.

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// maxPaths caps how many key-paths we list per class, so a huge body cannot
// flood the report. The counts are always exact; the listed paths are a sample.
const maxPaths = 50

// leaf is a flattened scalar (or empty container) at a key-path. value holds a
// canonical form used only for equality checks inside this package — it is
// never emitted.
type leaf struct {
	value     string
	populated bool
}

// flatten walks parsed JSON into key-path -> leaf. Objects descend by key
// ("user.name"), arrays by index ("items[0].id"); scalars and empty containers
// are leaves. ok is false when the input was not valid JSON.
func flatten(body string) (map[string]leaf, bool) {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil, false
	}
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return nil, false
	}
	out := map[string]leaf{}
	walk("", v, out)
	return out, true
}

func walk(prefix string, v any, out map[string]leaf) {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 0 {
			out[prefix] = leaf{value: "{}", populated: false}
			return
		}
		for k, child := range t {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			walk(p, child, out)
		}
	case []any:
		if len(t) == 0 {
			out[prefix] = leaf{value: "[]", populated: false}
			return
		}
		for i, child := range t {
			walk(prefix+"["+strconv.Itoa(i)+"]", child, out)
		}
	default:
		out[prefix] = scalarLeaf(t)
	}
}

// scalarLeaf canonicalises a scalar for equality and decides whether it counts
// as a populated (non-empty) field. null and "" are unpopulated; 0 and false
// are populated values.
func scalarLeaf(v any) leaf {
	if v == nil {
		return leaf{value: "null", populated: false}
	}
	if s, ok := v.(string); ok {
		return leaf{value: "s:" + s, populated: strings.TrimSpace(s) != ""}
	}
	b, _ := json.Marshal(v)
	return leaf{value: string(b), populated: true}
}

// JSONDiff is the classified comparison of two JSON bodies.
type JSONDiff struct {
	SameValue      int `json:"same_value"`
	DifferentValue int `json:"different_value"`
	OnlyInA        int `json:"only_in_a"`
	OnlyInB        int `json:"only_in_b"`
	PopulatedA     int `json:"populated_a"`
	PopulatedB     int `json:"populated_b"`

	SamePaths []string `json:"same_value_paths,omitempty"`
	DiffPaths []string `json:"different_value_paths,omitempty"`
	OnlyAPath []string `json:"only_in_a_paths,omitempty"`
	OnlyBPath []string `json:"only_in_b_paths,omitempty"`

	// Similarity is same / (same+different+onlyA+onlyB), 0..1. High similarity
	// between a cross-identity response and the owner's own response is the core
	// IDOR signal: the attacker got the owner's fields.
	Similarity float64 `json:"similarity"`
}

// diffJSON classifies every leaf of the two bodies.
func diffJSON(a, b map[string]leaf) JSONDiff {
	d := JSONDiff{}
	for path, la := range a {
		if la.populated {
			d.PopulatedA++
		}
		if lb, ok := b[path]; ok {
			if la.value == lb.value {
				d.SameValue++
				d.SamePaths = append(d.SamePaths, path)
			} else {
				d.DifferentValue++
				d.DiffPaths = append(d.DiffPaths, path)
			}
		} else {
			d.OnlyInA++
			d.OnlyAPath = append(d.OnlyAPath, path)
		}
	}
	for path, lb := range b {
		if lb.populated {
			d.PopulatedB++
		}
		if _, ok := a[path]; !ok {
			d.OnlyInB++
			d.OnlyBPath = append(d.OnlyBPath, path)
		}
	}
	if total := d.SameValue + d.DifferentValue + d.OnlyInA + d.OnlyInB; total > 0 {
		d.Similarity = round2(float64(d.SameValue) / float64(total))
	}
	for _, s := range []*[]string{&d.SamePaths, &d.DiffPaths, &d.OnlyAPath, &d.OnlyBPath} {
		sort.Strings(*s)
		clip(s)
	}
	return d
}

func clip(s *[]string) {
	if len(*s) > maxPaths {
		*s = (*s)[:maxPaths]
	}
}

func round2(f float64) float64 {
	return float64(int(f*100+0.5)) / 100
}
