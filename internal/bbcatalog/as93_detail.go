package bbcatalog

import (
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"
)

// As93Detail is what the aggregator wrote down of one program's own page.
type As93Detail struct {
	Description     string
	Contact         string // where to report
	Paused          bool
	Rewards         []string
	InScope         []string
	OutOfScope      []string
	ExcludedMethods []string // "dos", "automated_scanning"
	SafeHarbor      string
	Payout          map[string]float64 // by severity
	MinPayout       float64
	MaxPayout       float64
	Currency        string
	RequiresAccount bool
	Disclosure      string // "true", "false" or "" for not said
	DisclosureDays  int
	RulesURL        string
}

type as93Kept struct {
	detail As93Detail
	at     time.Time
}

var (
	as93DetailMu sync.Mutex
	as93Details  = map[string]as93Kept{} // by slug, at most the programs of the list
)

// As93ProgramDetail reads one program of the list by its slug, and keeps it for a day.
// The list does not say everything: a program that the site has no details of is an error.
func As93ProgramDetail(slug string) (As93Detail, error) {
	as93DetailMu.Lock()
	kept, ok := as93Details[slug]
	as93DetailMu.Unlock()
	if ok && time.Since(kept.at) < as93TTL {
		return kept.detail, nil
	}
	body, err := as93Get("/programs/" + url.PathEscape(slug) + ".json")
	if err == nil && !gjson.GetBytes(body, "program").IsObject() {
		err = errors.New("as93 fetch: response carried no program")
	}
	if err != nil {
		if ok {
			return kept.detail, nil // of yesterday
		}
		return As93Detail{}, err
	}
	d := as93Parse(gjson.GetBytes(body, "program"))
	as93DetailMu.Lock()
	as93Details[slug] = as93Kept{d, time.Now()}
	as93DetailMu.Unlock()
	return d, nil
}

// As93DetailAt is when the details of a program were read.
func As93DetailAt(slug string) (time.Time, bool) {
	as93DetailMu.Lock()
	defer as93DetailMu.Unlock()
	kept, ok := as93Details[slug]
	return kept.at, ok
}

func as93Parse(p gjson.Result) As93Detail {
	text := func(key string) string { return strings.TrimSpace(p.Get(key).Str) }
	list := func(key string) (out []string) {
		for _, v := range p.Get(key).Array() {
			if s := strings.TrimSpace(v.Str); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	d := As93Detail{Description: text("description"), Contact: text("reporting_url"), Paused: text("status") == "paused", Rewards: list("rewards"),
		InScope: list("scope.#.target"), OutOfScope: list("out_of_scope"), ExcludedMethods: list("excluded_methods"), SafeHarbor: text("safe_harbor"),
		Payout: map[string]float64{}, MinPayout: p.Get("min_payout").Num, MaxPayout: p.Get("max_payout").Num, Currency: strings.ToUpper(text("currency")),
		RequiresAccount: p.Get("requires_account").Bool(), DisclosureDays: int(p.Get("disclosure_timeline_days").Int()), RulesURL: text("testing_policy_url")}
	if d.Contact == "" {
		d.Contact = strings.TrimPrefix(text("contact"), "mailto:")
	}
	if v := p.Get("allows_disclosure"); v.IsBool() {
		d.Disclosure = v.Raw
	}
	d.InScope = append(d.InScope, list("domains")...)
	for _, severity := range []string{"critical", "high", "medium", "low"} {
		if v := p.Get("payout_table." + severity).Num; v > 0 {
			d.Payout[severity] = v
		}
	}
	return d
}
