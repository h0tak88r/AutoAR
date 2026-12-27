// Package cvss parses and scores CVSS v3.1 base vectors.
//
// Only the eight base metrics are supported. Temporal and environmental
// metrics are rejected rather than silently ignored, so a stored vector
// always means exactly what its computed base score says. The equations,
// metric weights, qualitative ratings and the Roundup function follow the
// FIRST CVSS v3.1 specification (sections 5 and 7, Appendix A):
// https://www.first.org/cvss/v3.1/specification-document
package cvss

import (
	"fmt"
	"math"
	"strings"
)

// Vector is a parsed CVSS v3.1 base vector. Each field holds the
// single-letter metric value from the vector string.
type Vector struct {
	AV string // Attack Vector: N, A, L or P
	AC string // Attack Complexity: L or H
	PR string // Privileges Required: N, L or H
	UI string // User Interaction: N or R
	S  string // Scope: U or C
	C  string // Confidentiality: H, L or N
	I  string // Integrity: H, L or N
	A  string // Availability: H, L or N
}

// metricValues is the closed set of values each base metric may take.
var metricValues = map[string]string{
	"AV": "NALP",
	"AC": "LH",
	"PR": "NLH",
	"UI": "NR",
	"S":  "UC",
	"C":  "HLN",
	"I":  "HLN",
	"A":  "HLN",
}

// metricOrder is the canonical ordering of the base metrics in a vector
// string (FIRST specification, Table 15). Other orderings are valid input;
// String always renders this order.
var metricOrder = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

// Parse validates s as a CVSS v3.1 base vector and returns it. The
// "CVSS:3.1/" prefix is required, all eight base metrics must be present
// exactly once, and no other metric may appear. Metric order in the input
// does not matter; use String for the canonical form. Surrounding
// whitespace is trimmed; anything else malformed is an error naming the
// offending part.
func Parse(s string) (Vector, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "CVSS:3.1/")
	if !ok {
		return Vector{}, fmt.Errorf("invalid CVSS vector %q: must start with \"CVSS:3.1/\"", s)
	}
	seen := map[string]string{}
	for _, part := range strings.Split(rest, "/") {
		name, value, found := strings.Cut(part, ":")
		if !found || name == "" || value == "" {
			return Vector{}, fmt.Errorf("invalid CVSS vector %q: malformed metric %q, want NAME:VALUE", s, part)
		}
		allowed, known := metricValues[name]
		if !known {
			return Vector{}, fmt.Errorf("invalid CVSS vector %q: unknown metric %q (only the 8 base metrics AV/AC/PR/UI/S/C/I/A are supported)", s, name)
		}
		if len(value) != 1 || !strings.Contains(allowed, value) {
			return Vector{}, fmt.Errorf("invalid CVSS vector %q: metric %s has invalid value %q, want one of %s", s, name, value, strings.Join(strings.Split(allowed, ""), "/"))
		}
		if _, dup := seen[name]; dup {
			return Vector{}, fmt.Errorf("invalid CVSS vector %q: metric %s appears more than once", s, name)
		}
		seen[name] = value
	}
	for _, name := range metricOrder {
		if _, ok := seen[name]; !ok {
			return Vector{}, fmt.Errorf("invalid CVSS vector %q: missing base metric %s", s, name)
		}
	}
	return Vector{
		AV: seen["AV"], AC: seen["AC"], PR: seen["PR"], UI: seen["UI"],
		S: seen["S"], C: seen["C"], I: seen["I"], A: seen["A"],
	}, nil
}

// Canonical validates s and returns its canonical vector string (base
// metrics in FIRST Table 15 order). It is the form callers should store.
func Canonical(s string) (string, error) {
	v, err := Parse(s)
	if err != nil {
		return "", err
	}
	return v.String(), nil
}

// String renders the vector in canonical metric order.
func (v Vector) String() string {
	return fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		v.AV, v.AC, v.PR, v.UI, v.S, v.C, v.I, v.A)
}

// Score returns the CVSS v3.1 base score (0.0-10.0, one decimal) computed
// from the vector. The receiver is assumed to come from Parse; a Vector
// built by hand with unknown values scores as if those values were absent
// (weight 0), so prefer Parse at every input boundary.
func (v Vector) Score() float64 {
	iss := 1 - (1-impactWeight(v.C))*(1-impactWeight(v.I))*(1-impactWeight(v.A))
	var impact float64
	if v.S == "C" {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0
	}
	exploitability := 8.22 * avWeight(v.AV) * acWeight(v.AC) * v.prWeight() * uiWeight(v.UI)
	if v.S == "C" {
		return roundUp(math.Min(1.08*(impact+exploitability), 10))
	}
	return roundUp(math.Min(impact+exploitability, 10))
}

// Rating returns the qualitative severity rating for the base score, in the
// lowercase form ARTEX uses for finding severity: none, low, medium, high
// or critical (FIRST specification, Table 14).
func (v Vector) Rating() string {
	return RatingForScore(v.Score())
}

// RatingForScore maps a base score to its qualitative rating.
func RatingForScore(score float64) string {
	switch {
	case score <= 0:
		return "none"
	case score < 4:
		return "low"
	case score < 7:
		return "medium"
	case score < 9:
		return "high"
	default:
		return "critical"
	}
}

// roundUp is the FIRST Roundup function (specification Appendix A): round
// up to one decimal, with the 100000x integer step that keeps values that
// are already exact at five decimals from floating-point drift pushing
// them to the next tenth.
func roundUp(input float64) float64 {
	intInput := int(input * 100000)
	if intInput%10000 == 0 {
		return float64(intInput) / 100000
	}
	return (math.Floor(float64(intInput)/10000) + 1) / 10
}

func avWeight(v string) float64 {
	switch v {
	case "N":
		return 0.85
	case "A":
		return 0.62
	case "L":
		return 0.55
	case "P":
		return 0.2
	}
	return 0
}

func acWeight(v string) float64 {
	switch v {
	case "L":
		return 0.77
	case "H":
		return 0.44
	}
	return 0
}

// prWeight depends on Scope: the same privilege level weighs more when the
// impacted component differs from the vulnerable one.
func (v Vector) prWeight() float64 {
	switch v.PR {
	case "N":
		return 0.85
	case "L":
		if v.S == "C" {
			return 0.68
		}
		return 0.62
	case "H":
		if v.S == "C" {
			return 0.5
		}
		return 0.27
	}
	return 0
}

func uiWeight(v string) float64 {
	switch v {
	case "N":
		return 0.85
	case "R":
		return 0.62
	}
	return 0
}

func impactWeight(v string) float64 {
	switch v {
	case "H":
		return 0.56
	case "L":
		return 0.22
	}
	return 0
}
