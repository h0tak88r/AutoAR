package writeup

import (
	"cmp"
	"math"
	"regexp"
	"slices"
	"strings"
)

// Similar is another report that may be about the same bug.
type Similar struct {
	Ref     string  `json:"ref"`             // "finding 12", "h1 4000001"
	Title   string  `json:"title"`           //
	State   string  `json:"state,omitempty"` // what became of it
	URL     string  `json:"url,omitempty"`
	From    string  `json:"from,omitempty"` // own report, AutoAR finding, disclosed report
	Text    string  `json:"-"`              // what else is known of it
	Finding int64   `json:"finding,omitempty"`
	Filed   bool    `json:"filed,omitempty"` // it is with the platform
	Score   float64 `json:"score"`
	Why     string  `json:"why,omitempty"`
}

// Name is how a person reads which one it is.
func (s Similar) Name() string {
	return strings.TrimSpace(s.Ref + " (" + clip(oneLine(s.Title), 120) + ")")
}

var (
	wordSplit = regexp.MustCompile(`[^A-Za-z0-9]+`)
	camel     = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	looksLike = regexp.MustCompile(`^(?:v?\d+|[0-9a-f]{8,})$`)
)

// Words that say nothing about which bug it is.
var commonWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`a an the in on of to for by with without from and or not is are be can via as at any all another other
		user users account accounts attacker victim allow allows allowing lets authenticated unauthenticated authorization authorisation authorized
		missing broken access control level object function vulnerability issue bug endpoint endpoints api apis rest gateway http https www com net org io app
		get post put patch delete request response id ids identifier idor bola bfla xss ssrf sqli csrf rce cross site scripting tenant data
		read write modify change create update list view show same one two no has have service services test json null true false`) {
		m[w] = true
	}
	return m
}()

// terms are the words of a text that tell bugs apart: the names of services, resources
// and parameters. "getLabelService" gives label and service, and stays whole as well.
func terms(texts ...string) map[string]bool {
	out := map[string]bool{}
	for _, text := range texts {
		for _, word := range wordSplit.Split(text, -1) {
			parts := []string{word}
			if split := strings.Fields(camel.ReplaceAllString(word, "$1 $2")); len(split) > 1 {
				parts = append(parts, split...)
			}
			for _, w := range parts {
				w = strings.TrimSuffix(strings.ToLower(w), "s")
				if len(w) > 2 && len(w) < 40 && !commonWords[w] && !commonWords[w+"s"] && !looksLike.MatchString(w) {
					out[w] = true
				}
			}
		}
	}
	return out
}

// Nearest ranks the others by the rare words they share with this bug. It looks for the
// same root cause, so another path of the same service counts. An AI decides on them.
func Nearest(title, class string, urls []string, others []Similar, most int) []Similar {
	want := terms(append([]string{title, class}, urls...)...)
	if len(want) == 0 {
		return nil
	}
	sets, seen := make([]map[string]bool, len(others)), map[string]int{}
	for i, o := range others {
		sets[i] = terms(o.Title, o.Text)
		for w := range sets[i] {
			seen[w]++
		}
	}
	// A word that no other report has says nothing about how near one of them is.
	weight := func(w string) float64 { return math.Log(float64(len(others)+2) / float64(seen[w]+1)) }
	total := 0.0
	for w := range want {
		if seen[w] > 0 {
			total += weight(w)
		}
	}
	var out []Similar
	for i, o := range others {
		shared := 0.0
		for w := range want {
			if sets[i][w] {
				shared += weight(w)
			}
		}
		if o.Score = math.Round(100*shared/max(total, 0.01)) / 100; o.Score >= 0.2 {
			out = append(out, o)
		}
	}
	slices.SortStableFunc(out, func(a, b Similar) int { return cmp.Compare(b.Score, a.Score) })
	return out[:min(len(out), most)]
}
