package writeup

import (
	"errors"
	"fmt"
	"strings"

	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

// CVSS is a base vector with its score.
type CVSS struct {
	Version string  `json:"version"` // 3.1 or 4.0
	Vector  string  `json:"vector"`
	Score   float64 `json:"score"`
	Rating  string  `json:"rating"` // None, Low, Medium, High, Critical
}

// The metrics a report sets. The others are for the program to weigh.
var baseMetrics = map[string]string{
	"3.1": " AV AC PR UI S C I A ",
	"4.0": " AV AC AT PR UI VC VI VA SC SI SA ",
}

// ParseCVSS reads a vector and computes its score: the score in a report is never the word
// of an AI. Only base metrics are taken.
func ParseCVSS(vector string) (CVSS, error) {
	vector = strings.Trim(strings.TrimSpace(vector), "()`")
	version, _, _ := strings.Cut(strings.TrimPrefix(vector, "CVSS:"), "/")
	allowed, ok := baseMetrics[version]
	if !ok || !strings.HasPrefix(vector, "CVSS:") {
		return CVSS{}, errors.New("not a CVSS 3.1 or 4.0 vector")
	}
	for _, part := range strings.Split(vector, "/")[1:] {
		if name, _, _ := strings.Cut(part, ":"); !strings.Contains(allowed, " "+name+" ") {
			return CVSS{}, fmt.Errorf("%s is not a base metric of CVSS %s", name, version)
		}
	}
	out := CVSS{Version: version, Vector: vector}
	if version == "4.0" {
		v, err := gocvss40.ParseVector(vector)
		if err != nil {
			return CVSS{}, err
		}
		out.Score = v.Score()
	} else {
		v, err := gocvss31.ParseVector(vector)
		if err != nil {
			return CVSS{}, err
		}
		out.Score = v.BaseScore()
	}
	out.Rating = ratingOf(out.Score)
	return out, nil
}

func ratingOf(score float64) string {
	switch {
	case score >= 9:
		return "Critical"
	case score >= 7:
		return "High"
	case score >= 4:
		return "Medium"
	case score > 0:
		return "Low"
	}
	return "None"
}
