package server

import (
	"fmt"
	"math"
	"strings"
)

// cvss31Weights holds the CVSS 3.1 base metric weights. PR depends on the scope
// and is handled in cvss31Score.
var cvss31Weights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"PR": {"N": 0.85, "L": 0.62, "H": 0.27},
	"UI": {"N": 0.85, "R": 0.62},
	"S":  {"U": 0, "C": 1},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

var cvss31Order = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

// cvss31Score returns the normalized base vector, its score and its rating
// ("critical" to "low", "none" for 0).
func cvss31Score(vector string) (norm string, score float64, rating string, err error) {
	v := strings.ToUpper(strings.Trim(strings.TrimSpace(vector), "`()"))
	v = strings.TrimPrefix(v, "CVSS:3.1/")
	m := map[string]string{}
	for part := range strings.SplitSeq(v, "/") {
		k, val, ok := strings.Cut(part, ":")
		if _, known := cvss31Weights[k][val]; !ok || !known || m[k] != "" {
			return "", 0, "", fmt.Errorf("%q is not a CVSS 3.1 base vector; write all eight metrics, for example CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", vector)
		}
		m[k] = val
	}
	if len(m) != len(cvss31Order) {
		return "", 0, "", fmt.Errorf("the CVSS vector needs all eight base metrics (AV, AC, PR, UI, S, C, I, A)")
	}
	w := func(k string) float64 { return cvss31Weights[k][m[k]] }
	changed := m["S"] == "C"
	pr := w("PR")
	if changed && m["PR"] == "L" {
		pr = 0.68
	} else if changed && m["PR"] == "H" {
		pr = 0.5
	}
	iss := 1 - (1-w("C"))*(1-w("I"))*(1-w("A"))
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact > 0 {
		sum := impact + 8.22*w("AV")*w("AC")*pr*w("UI")
		if changed {
			sum *= 1.08
		}
		score = cvss31Roundup(math.Min(sum, 10))
	}
	parts := make([]string, 0, len(cvss31Order))
	for _, k := range cvss31Order {
		parts = append(parts, k+":"+m[k])
	}
	switch {
	case score >= 9:
		rating = "critical"
	case score >= 7:
		rating = "high"
	case score >= 4:
		rating = "medium"
	case score > 0:
		rating = "low"
	default:
		rating = "none"
	}
	return "CVSS:3.1/" + strings.Join(parts, "/"), score, rating, nil
}

// cvss31Roundup is the specification's Roundup: the next higher tenth.
func cvss31Roundup(v float64) float64 {
	n := int(math.Round(v * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}
