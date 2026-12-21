// Package knowledgepack is a compact, embedded offensive-reference dataset the
// hunt agent consults: for each common web vulnerability class it maps the real
// OWASP WSTG test ids, CWE ids and MITRE ATT&CK technique ids, a short test
// checklist, and the false positives that most often sink a report.
//
// The data is FACTUAL — every WSTG / CWE / ATT&CK identifier is a real,
// published one; nothing here is fabricated, and there are no CVEs. It is a
// hunting aide-memoire, not a scanner, so it ships as a single go:embed-ed JSON
// file (dataset.json) parsed once at start-up.
package knowledgepack

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed dataset.json
var datasetJSON []byte

// Entry is one vulnerability class and its references.
type Entry struct {
	// Class is the canonical slug (idor, ssrf, sqli, ...).
	Class string `json:"class"`
	// Name is the human-readable class name.
	Name string `json:"name"`
	// Aliases are other slugs that resolve to this class (bola -> idor, ...).
	Aliases []string `json:"aliases,omitempty"`
	// WSTG are OWASP Web Security Testing Guide test ids (WSTG-XXXX-NN). May be
	// empty for classes WSTG has no dedicated numbered test for.
	WSTG []string `json:"wstg"`
	// CWE are MITRE CWE ids (CWE-NN).
	CWE []string `json:"cwe"`
	// ATTACK are MITRE ATT&CK (Enterprise) technique ids (TNNNN[.NNN]).
	ATTACK []string `json:"attack"`
	// Checklist is the short, ordered test plan for this class.
	Checklist []string `json:"checklist"`
	// FalsePositives are the patterns that most often make this class a non-bug.
	FalsePositives []string `json:"false_positives"`
}

type dataset struct {
	entries     []Entry
	byClass     map[string]int // slug or alias (lowercased) -> index in entries
	byCWE       map[string][]int
	byTechnique map[string][]int
}

var (
	loadOnce sync.Once
	data     *dataset
	loadErr  error
)

// load parses and indexes the embedded dataset exactly once.
func load() (*dataset, error) {
	loadOnce.Do(func() {
		var entries []Entry
		if err := json.Unmarshal(datasetJSON, &entries); err != nil {
			loadErr = fmt.Errorf("knowledgepack: parse dataset.json: %w", err)
			return
		}
		d := &dataset{
			entries:     entries,
			byClass:     make(map[string]int, len(entries)*2),
			byCWE:       make(map[string][]int),
			byTechnique: make(map[string][]int),
		}
		for i, e := range entries {
			d.byClass[strings.ToLower(e.Class)] = i
			for _, a := range e.Aliases {
				d.byClass[strings.ToLower(a)] = i
			}
			for _, c := range e.CWE {
				key := normalizeCWE(c)
				d.byCWE[key] = append(d.byCWE[key], i)
			}
			for _, t := range e.ATTACK {
				key := normalizeTechnique(t)
				d.byTechnique[key] = append(d.byTechnique[key], i)
			}
		}
		data = d
	})
	return data, loadErr
}

// normalizeCWE reduces a CWE reference to its bare numeric form ("cwe-89",
// "CWE-89", "89" all -> "89") so lookups work however the caller spells it.
func normalizeCWE(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "cwe-")
	s = strings.TrimPrefix(s, "cwe")
	return strings.TrimSpace(strings.TrimPrefix(s, "-"))
}

// normalizeTechnique reduces an ATT&CK reference to its canonical upper form
// ("t1190", "T1190" -> "T1190"; sub-technique dots are kept). Sub-technique and
// parent are distinct keys — "T1552" does not match "T1552.005".
func normalizeTechnique(s string) string {
	return strings.ToUpper(strings.TrimSpace(s))
}

// All returns every entry, in dataset order. The slice is a copy; the entries
// are shared (treat them as read-only).
func All() []Entry {
	d, err := load()
	if err != nil || d == nil {
		return nil
	}
	out := make([]Entry, len(d.entries))
	copy(out, d.entries)
	return out
}

// Classes returns the canonical class slugs, sorted.
func Classes() []string {
	d, err := load()
	if err != nil || d == nil {
		return nil
	}
	out := make([]string, 0, len(d.entries))
	for _, e := range d.entries {
		out = append(out, e.Class)
	}
	sort.Strings(out)
	return out
}

// ByClass returns the entry for a class slug or alias, case-insensitively. The
// bool is false for an unknown class (an empty Entry is returned).
func ByClass(class string) (Entry, bool) {
	d, err := load()
	if err != nil || d == nil {
		return Entry{}, false
	}
	i, ok := d.byClass[strings.ToLower(strings.TrimSpace(class))]
	if !ok {
		return Entry{}, false
	}
	return d.entries[i], true
}

// ByCWE returns every entry that references the given CWE id, spelled any of
// "CWE-89", "cwe-89" or "89". Unknown -> empty slice.
func ByCWE(cwe string) []Entry {
	d, err := load()
	if err != nil || d == nil {
		return nil
	}
	return collect(d, d.byCWE[normalizeCWE(cwe)])
}

// ByTechnique returns every entry that references the given MITRE ATT&CK
// technique id ("T1190" or "t1190"). Unknown -> empty slice.
func ByTechnique(technique string) []Entry {
	d, err := load()
	if err != nil || d == nil {
		return nil
	}
	return collect(d, d.byTechnique[normalizeTechnique(technique)])
}

func collect(d *dataset, idx []int) []Entry {
	if len(idx) == 0 {
		return nil
	}
	out := make([]Entry, 0, len(idx))
	for _, i := range idx {
		out = append(out, d.entries[i])
	}
	return out
}
