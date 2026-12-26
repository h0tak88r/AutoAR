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
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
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
	Key     string `json:"key"`         // masked: last four characters
	N       int    `json:"n,omitempty"` // which of the saved keys it is, from 1; set by Of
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
	Cut    bool       `json:"cut,omitempty"` // it ended before the last key
	Sorted bool       `json:"sorted"`        // false: from before v7.9.0, which called every error "rejected"
}

// Of returns the check with the verdicts of these keys only. The others were replaced or
// removed since.
func (c SourceCheck) Of(keys []string) SourceCheck {
	places := map[string]int{}
	for i, k := range keys {
		places[maskKey(k)] = i + 1
	}
	c.Keys = slices.DeleteFunc(slices.Clone(c.Keys), func(k KeyCheck) bool { return places[k.Key] == 0 })
	for i := range c.Keys {
		c.Keys[i].N = places[c.Keys[i].Key]
	}
	return c
}

// Problem is the verdict on the key that needs somebody most, nil when no key has one.
func (c SourceCheck) Problem() *KeyCheck {
	for _, status := range []string{"rejected", "limited", "down", "failed"} {
		for i, k := range c.Keys {
			if k.Status == status {
				return &c.Keys[i]
			}
		}
	}
	return nil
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
	if len(subs) == 0 && len(errs) == 0 && src.Statistics().Skipped {
		errs = append(errs, "subfinder skips this source: the key is not in the form it needs")
	}
	sort.Strings(subs)
	return subs, errs
}

// CheckSourceKeys checks every configured credential of source, one at a time,
// and returns the verdicts: those of the keys it got to before ctx ended.
func CheckSourceKeys(ctx context.Context, source string, keys []string) SourceCheck {
	out := SourceCheck{Source: source, Domain: ProbeDomain, Sorted: true, At: time.Now().UTC().Format(time.RFC3339)}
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
		if ctx.Err() != nil {
			out.Cut = true
			return out
		}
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
			kc.Status, kc.Detail = whyFailed(source, shorten(redactKey(source, errs[0], k), 300))
		default:
			kc.Status, kc.Detail = "no_results", "accepted without error but returned nothing for "+ProbeDomain+" (plan limit or empty dataset)"
		}
		out.Keys = append(out.Keys, kc)
	}
	return out
}

var (
	probeCodeRE  = regexp.MustCompile(`(?i)\b(?:status code|code received:?|http)\D{0,12}([1-5]\d\d)\b`)
	probeLimitRE = regexp.MustCompile(`(?i)rate.?limit|too many requests|quota|limit (?:reached|exceeded)|insufficient (?:credit|balance)|not enough credit`)
	probeKeyRE   = regexp.MustCompile(`(?i)invalid (?:api.?)?key|(?:api.?)?key (?:is )?(?:invalid|not valid)|unauthori[sz]ed|forbidden|failed to validate token|invalid (?:token|credential)|account invalid|账号无效`)
	probeDownRE  = regexp.MustCompile(`(?i)timeout|deadline exceeded|connection (?:refused|reset)|no route to host|\bEOF\b|tls:|certificate`)
	probePageRE  = regexp.MustCompile(`(?i)<!doctype|<html|but found <`)
)

// hostInKey are the sources whose key is "host:key", with a host the user can choose.
var hostInKey = map[string]bool{"intelx": true, "zoomeyeapi": true}

// whyFailed tells a key the source refuses from a source that does not work right now, and
// says it in words. msg is the source's own error, without the key.
func whyFailed(source, msg string) (status, detail string) {
	code := 0
	if m := probeCodeRE.FindStringSubmatch(msg); m != nil {
		code, _ = strconv.Atoi(m[1])
	}
	say := func(status, why string) (string, string) { return status, why + " (" + msg + ")" }
	switch {
	case strings.Contains(msg, "no such host") && hostInKey[source]:
		return say("failed", "This host does not exist. Check the one you entered.")
	case strings.Contains(msg, "no such host"):
		return say("down", "The service's address no longer exists, so no key can work.")
	case code == 429 || code == 402 || probeLimitRE.MatchString(msg):
		return say("limited", "The account's limit is used up, or it is asked too fast.")
	case source == "whoisxmlapi" && code == 403:
		return say("rejected", "WhoisXML answers this for a wrong key, no credits left, or an IP allowlist without this server.")
	case code == 403:
		return say("rejected", "The service refuses this: a wrong key, a plan without this data, or a block of this server.")
	case code == 401 || probeKeyRE.MatchString(msg), source == "zoomeyeapi" && strings.Contains(msg, "code 50000"):
		return say("rejected", "The service refuses this key. Make a new one there.")
	case code >= 500 || probeDownRE.MatchString(msg):
		return say("down", "The service itself does not work right now, the key is not the reason.")
	case probePageRE.MatchString(msg):
		return "down", "The service answered with a web page instead of data, so the key could not be tried."
	}
	return "failed", msg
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
	return slices.DeleteFunc(out, func(c SourceCheck) bool { return len(c.Keys) == 0 && !c.Cut }), nil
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
func redactKey(source, msg, key string) string {
	parts := strings.Split(key, ":")
	if hostInKey[source] {
		parts = parts[1:] // to see a misspelled host
	}
	for _, p := range append([]string{key}, parts...) {
		if len(p) >= 6 {
			for _, written := range []string{p, url.QueryEscape(p), url.PathEscape(p)} {
				msg = strings.ReplaceAll(msg, written, maskKey(p))
			}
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
// the newest wins). A check that was cut off keeps what was known about the keys it did not
// get to. Like the run statistics it is advisory: errors are logged.
func SaveSourceChecks(checks []SourceCheck) {
	if len(checks) == 0 {
		return
	}
	sourceChecksMu.Lock()
	defer sourceChecksMu.Unlock()
	all := loadSourceChecksLocked()
	for _, c := range checks {
		if len(c.Keys) == 0 {
			continue
		}
		if c.Cut {
			for _, k := range all[c.Source].Keys {
				if !slices.ContainsFunc(c.Keys, func(n KeyCheck) bool { return n.Key == k.Key }) {
					c.Keys = append(slices.Clone(c.Keys), k)
				}
			}
			c.Cut = false
		}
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
	for source, c := range out {
		if c.Sorted {
			continue
		}
		for i, k := range c.Keys {
			if k.Status == "rejected" {
				c.Keys[i].Status, c.Keys[i].Detail = whyFailed(source, k.Detail)
			}
		}
		c.Sorted = true
		out[source] = c
	}
	return out
}
