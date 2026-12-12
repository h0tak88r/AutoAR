package subdomains

// Live key checks for the passive subdomain sources.
//
// Run statistics (source_stats.go) only change when a scan enumerates, so a key
// saved in Settings shows "not run yet", or the previous key's verdict, until
// the next scan. This checks a key the moment it is saved, without writing a
// vendor probe per API: it runs subfinder's OWN source implementation, the
// same code a scan uses, with only that key, against one domain. Two controls
// keep the verdict honest:
//
//   - a deliberately wrong key goes through the same source; when it ALSO
//     returns subdomains, the source does not depend on the key and a result
//     proves nothing about it ("unverified");
//   - errors are reported verbatim (subfinder's own message, e.g. the vendor's
//     status code), so "rejected" says what the vendor answered.

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"gopkg.in/yaml.v3"
)

// ProbeDomain is the domain key checks enumerate: large, public and present in
// every passive dataset, so a working key returns something.
const ProbeDomain = "github.com"

// probeBogusKey is the known-bad control credential. Pair sources (fofa,
// intelx) parse "a:b", so it carries a colon to reach the vendor at all.
const probeBogusKey = "autoar-invalid-key-check:0000000000000000"

// KeyCheck is the verdict for one credential of one source.
type KeyCheck struct {
	Key     string `json:"key"` // masked: last four characters
	Status  string `json:"status"`
	Detail  string `json:"detail"`
	Results int    `json:"results"`
	Sample  string `json:"sample,omitempty"`
}

// SourceCheck is every credential of one source, checked at one time.
type SourceCheck struct {
	Source string     `json:"source"`
	At     string     `json:"at"` // RFC3339, UTC
	Domain string     `json:"domain"`
	Keys   []KeyCheck `json:"keys"`
}

// ConfiguredSourceKeys returns, per subfinder source, the credential strings a
// scan would hand subfinder (pairs already joined, IntelX host prefixed).
func ConfiguredSourceKeys() (map[string][]string, error) {
	out := map[string][]string{}
	if err := yaml.Unmarshal([]byte(buildSubfinderConfig()), &out); err != nil {
		return nil, fmt.Errorf("rendered subfinder config does not parse: %w", err)
	}
	return out, nil
}

// noWait is a request limiter that never waits: a check sends a handful of
// requests, and the vendor's own limit is what it is there to observe.
type noWait struct{}

func (noWait) Wait(context.Context, string) error { return nil }

// probeRun is the seam tests replace: run source name with exactly one key.
var probeRun = runSourceWithKey

// runSourceWithKey runs a FRESH instance of subfinder's source (the shared
// instances in passive.NameSourceMap carry keys and statistics a concurrent
// scan is using) with one key and collects what it emits.
func runSourceWithKey(ctx context.Context, source, key, domain string) (subs []string, errs []string) {
	proto, ok := passive.NameSourceMap[source]
	if !ok {
		return nil, []string{"subfinder has no source named " + source}
	}
	t := reflect.TypeOf(proto)
	if t.Kind() != reflect.Ptr {
		return nil, []string{"cannot instantiate source " + source}
	}
	src, ok := reflect.New(t.Elem()).Interface().(subscraping.Source)
	if !ok {
		return nil, []string{"cannot instantiate source " + source}
	}
	src.AddApiKeys([]string{key})

	session, err := subscraping.NewSession(domain, "", nil, 25)
	if err != nil {
		return nil, []string{err.Error()}
	}
	session.RequestLimiter = noWait{}
	defer session.Close()

	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source)
	seen := map[string]bool{}
	for r := range src.Run(ctx, domain, session) {
		switch r.Type {
		case subscraping.Subdomain:
			if v := strings.ToLower(strings.TrimSpace(r.Value)); v != "" && !seen[v] {
				seen[v] = true
				subs = append(subs, v)
			}
		case subscraping.Error:
			if r.Error != nil {
				errs = append(errs, r.Error.Error())
			}
		}
	}
	sort.Strings(subs)
	return subs, errs
}

// CheckSourceKeys checks every configured credential of source, one at a time,
// and returns the verdicts.
func CheckSourceKeys(ctx context.Context, source string, keys []string) SourceCheck {
	out := SourceCheck{Source: source, Domain: ProbeDomain, At: time.Now().UTC().Format(time.RFC3339)}
	var control *bool // evaluated lazily, once, only when a key returns results
	controlWorks := func() bool {
		if control == nil {
			subs, _ := probeRun(ctx, source, probeBogusKey, ProbeDomain)
			v := len(subs) > 0
			control = &v
		}
		return *control
	}
	for _, k := range keys {
		kc := KeyCheck{Key: maskKey(k)}
		subs, errs := probeRun(ctx, source, k, ProbeDomain)
		kc.Results = len(subs)
		if len(subs) > 0 {
			kc.Sample = subs[0]
		}
		switch {
		case len(subs) > 0 && controlWorks():
			kc.Status, kc.Detail = "unverified", "returned subdomains, but so does a wrong key — this source does not check the key"
		case len(subs) > 0:
			kc.Status, kc.Detail = "valid", fmt.Sprintf("returned %d subdomain(s) of %s", len(subs), ProbeDomain)
		case len(errs) > 0:
			kc.Status, kc.Detail = "rejected", shorten(redactKey(errs[0], k), 300)
		default:
			kc.Status, kc.Detail = "no_results", "accepted without error but returned nothing for "+ProbeDomain+" (plan limit or empty dataset)"
		}
		out.Keys = append(out.Keys, kc)
	}
	return out
}

// CheckAll checks every configured source (or only the named ones), a few
// sources at a time.
func CheckAll(ctx context.Context, only map[string]bool) ([]SourceCheck, error) {
	cfg, err := ConfiguredSourceKeys()
	if err != nil {
		return nil, err
	}
	var names []string
	for name := range cfg {
		if len(only) == 0 || only[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]SourceCheck, len(names))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, name := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = CheckSourceKeys(ctx, name, cfg[name])
		}(i, name)
	}
	wg.Wait()
	return out, nil
}

func maskKey(k string) string {
	// A pair's first half (FOFA email, IntelX host) is not secret but still
	// identifying; show only the tail of the secret half.
	if i := strings.LastIndex(k, ":"); i >= 0 {
		k = k[i+1:]
	}
	if len(k) <= 4 {
		return "…" + k
	}
	return "…" + k[len(k)-4:]
}

// redactKey removes the credential (and each half of a pair) from an error
// message: several sources put the key in the request URL, and subfinder's
// errors quote that URL.
func redactKey(msg, key string) string {
	parts := append([]string{key}, strings.Split(key, ":")...)
	for _, p := range parts {
		if len(p) >= 6 {
			msg = strings.ReplaceAll(msg, p, maskKey(p))
		}
	}
	return msg
}

func shorten(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// SourceChecksSettingKey holds the latest live check per source.
const SourceChecksSettingKey = "subfinder_key_checks"

var sourceChecksMu sync.Mutex

// SaveSourceChecks merges checks into the stored blob (one entry per source,
// the newest wins). Like the run statistics it is advisory: errors are logged.
func SaveSourceChecks(checks []SourceCheck) {
	if len(checks) == 0 {
		return
	}
	sourceChecksMu.Lock()
	defer sourceChecksMu.Unlock()
	all := loadSourceChecksLocked()
	for _, c := range checks {
		all[c.Source] = c
	}
	blob, err := json.Marshal(all)
	if err != nil {
		return
	}
	if err := db.SetSetting(SourceChecksSettingKey, string(blob)); err != nil {
		logger.GetLogger().Infof("[SOURCE-CHECK] save failed: %v", err)
	}
}

// LoadSourceChecks returns the latest live check per source.
func LoadSourceChecks() map[string]SourceCheck {
	sourceChecksMu.Lock()
	defer sourceChecksMu.Unlock()
	return loadSourceChecksLocked()
}

func loadSourceChecksLocked() map[string]SourceCheck {
	out := map[string]SourceCheck{}
	raw, err := db.GetSetting(SourceChecksSettingKey)
	if err != nil || raw == "" {
		return out
	}
	if json.Unmarshal([]byte(raw), &out) != nil {
		return map[string]SourceCheck{}
	}
	return out
}
