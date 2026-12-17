// Package cspgadget sweeps live hosts for the preconditions of a stored
// one-click XSS chain (HackerOne report 4266784): Mermaid rendering user
// diagrams, a data-attribute click-to-script library (jquery-ujs), and a CSP
// that lets such an inserted script run — through a host serving a JSONP
// callback, or because it does not restrict script hosts. It ranks hosts for
// manual testing. It only sends GETs, stores no payload anywhere, and its
// results are candidates, never findings.
package cspgadget

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// ModuleName is the scan type and the module tag on every result row.
const ModuleName = "csp-gadget"

// ResultsFile is the scan artifact holding the ranked hosts.
const ResultsFile = "csp-gadget-candidates.json"

// Options configures a sweep.
type Options struct {
	Target string   // label: the domain, host, or "corpus"
	Hosts  []string // base URLs or hostnames to probe (https:// when no scheme)
	// FirstPartyHosts are the live hosts a first-party wildcard in a CSP may
	// be expanded to for path gadgets (defaults to Hosts).
	FirstPartyHosts []string
	// HostAllowed is the scope check: a host it refuses is never requested.
	// It returns a reason for the log. nil allows every host.
	HostAllowed  func(host string) (bool, string)
	PagesPerHost int           // root + crawled same-host pages (default 4)
	MaxJSPerHost int           // first-party scripts fetched per host (default 8)
	Workers      int           // hosts probed in parallel (default 8)
	RPS          float64       // requests per second across the run (default 8)
	Timeout      time.Duration // per request (default 12s)
	Client       *http.Client  // tests
	Gadgets      []Gadget      // default Gadgets
	Marker       string        // callback name for gadget probes (default random)
	// MaxPathProbes caps path-gadget probes per run (default 500): one GET
	// per first-party host a CSP names or a first-party wildcard covers.
	MaxPathProbes int
}

// HostResult is one ranked host: a row of ResultsFile.
type HostResult struct {
	Module     string              `json:"module"`
	TemplateID string              `json:"template-id"`
	MatchedAt  string              `json:"matched-at"`
	Host       string              `json:"host"`
	Severity   string              `json:"severity"` // always info: a candidate, not a finding
	Tier       string              `json:"tier"`
	Score      int                 `json:"score"`
	Signals    []string            `json:"signals"`
	ScriptPath string              `json:"script_path,omitempty"`
	CSPLine    string              `json:"csp_line"`
	CSPOrigin  string              `json:"csp_origin"` // header | meta | header+meta | none | report-only
	CSPFlags   []string            `json:"csp_flags,omitempty"`
	CSPRaw     []string            `json:"csp_raw,omitempty"`
	Mermaid    []string            `json:"mermaid,omitempty"`
	ClickLibs  map[string][]string `json:"click_libs,omitempty"`
	Frameworks []FrameworkMatch    `json:"framework_gadgets,omitempty"`
	Gadgets    []GadgetMatch       `json:"gadgets,omitempty"`
	ScriptURLs []string            `json:"script_urls,omitempty"` // the script URLs that matched
	Pages      []string            `json:"pages"`
	HuntHint   string              `json:"hunt_hint,omitempty"`
	GadgetList string              `json:"gadget_list_version"`
}

// Result is the outcome of a run.
type Result struct {
	Target     string        `json:"target"`
	Probed     int           `json:"probed"`
	Skipped    []string      `json:"skipped,omitempty"` // host: reason
	Failed     int           `json:"failed"`
	Hosts      []HostResult  `json:"hosts"`
	Checks     []GadgetCheck `json:"gadget_checks"`
	Marker     string        `json:"marker"`
	GadgetList string        `json:"gadget_list_version"`
}

// hostScan is the phase-one state of one host.
type hostScan struct {
	host   string
	page   *url.URL
	csp    CSP
	origin string
	hits   libHits
	pages  []string
	srcs   []string
	err    error
}

func randomMarker() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "autoarProbe123"
	}
	return fmt.Sprintf("autoarProbe%06d", n.Int64())
}

// normalizeBase turns a host or URL into the first page to read: the URL's
// own path when it has one, else the root ("https://host/").
func normalizeBase(h string) (*url.URL, bool) {
	h = strings.TrimSpace(h)
	if h == "" {
		return nil, false
	}
	if !strings.Contains(h, "://") {
		h = "https://" + h
	}
	u, err := url.Parse(h)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, false
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	out := &url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host)}
	if p, err := url.PathUnescape(path); err == nil {
		out.Path, out.RawPath = p, path
	}
	return out, true
}

func (o *Options) defaults() {
	if o.PagesPerHost <= 0 {
		o.PagesPerHost = 4
	}
	if o.MaxJSPerHost <= 0 {
		o.MaxJSPerHost = 8
	}
	if o.Workers <= 0 {
		o.Workers = 8
	}
	if o.RPS <= 0 {
		o.RPS = 8
	}
	if o.Timeout <= 0 {
		o.Timeout = 12 * time.Second
	}
	if o.Gadgets == nil {
		o.Gadgets = Gadgets
	}
	if o.Marker == "" {
		o.Marker = randomMarker()
	}
	if o.MaxPathProbes <= 0 {
		o.MaxPathProbes = 500
	}
	if o.Client == nil {
		o.Client = newHTTPClient(o.Timeout)
	}
}

// Run sweeps opts.Hosts and ranks them. WriteResults stores the outcome.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	opts.defaults()
	log := logger.GetLogger()
	limiter := rate.NewLimiter(rate.Limit(opts.RPS), max(1, int(opts.RPS)))
	f := &fetcher{client: opts.Client, wait: limiter.Wait, ua: defaultUA}
	res := &Result{Target: opts.Target, Marker: opts.Marker, GadgetList: GadgetListVersion}

	// Scope filter and de-duplication.
	var bases []*url.URL
	seen := map[string]bool{}
	for _, h := range opts.Hosts {
		u, ok := normalizeBase(h)
		if !ok || seen[u.Host] {
			continue
		}
		seen[u.Host] = true
		if opts.HostAllowed != nil {
			if ok, why := opts.HostAllowed(u.Hostname()); !ok {
				res.Skipped = append(res.Skipped, u.Hostname()+": "+why)
				continue
			}
		}
		bases = append(bases, u)
	}
	log.Infof("[CSP-Gadget] %d host(s) to probe, %d skipped by scope (gadget list %s)", len(bases), len(res.Skipped), GadgetListVersion)

	// Phase 1: pages, CSP, scripts.
	jsCache := &sync.Map{} // script URL -> libHits found in it
	scans := make([]*hostScan, len(bases))
	work := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				scans[i] = scanHost(ctx, f, bases[i], opts, jsCache)
			}
		}()
	}
feed:
	for i := range bases {
		select {
		case work <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()

	// Phase 2: gadgets the CSPs allow, each probed once.
	v := newVerifier(f, opts.Marker)
	firstParty := opts.FirstPartyHosts
	if len(firstParty) == 0 {
		firstParty = opts.Hosts
	}
	fpHosts := map[string]bool{}
	for _, h := range firstParty {
		if u, ok := normalizeBase(h); ok {
			fpHosts[u.Hostname()] = true
		}
	}
	pathBudget := opts.MaxPathProbes
	allowedFP := map[string]bool{}
	allowFP := func(h string) bool {
		if ok, done := allowedFP[h]; done {
			return ok
		}
		ok := true
		if opts.HostAllowed != nil {
			ok, _ = opts.HostAllowed(h)
		}
		allowedFP[h] = ok
		return ok
	}

	for _, hs := range scans {
		if hs == nil {
			continue
		}
		res.Probed++
		if hs.err != nil {
			res.Failed++
			continue
		}
		matches := gadgetMatches(ctx, hs, opts.Gadgets, v, fpHosts, allowFP, &pathBudget)
		hr := buildResult(hs, matches)
		if hr != nil {
			res.Hosts = append(res.Hosts, *hr)
		}
		if ctx.Err() != nil {
			break
		}
	}
	if pathBudget <= 0 {
		log.Infof("[CSP-Gadget] path-gadget probe budget (%d) used up: some first-party hosts under CSP wildcards were not probed", opts.MaxPathProbes)
	}
	SortResults(res.Hosts)
	res.Checks = v.checks()
	sort.Slice(res.Checks, func(i, j int) bool { return res.Checks[i].URL < res.Checks[j].URL })
	log.Infof("[CSP-Gadget] probed %d host(s), %d candidate(s), %d gadget probe(s)", res.Probed, len(res.Hosts), len(res.Checks))
	for _, s := range res.Skipped {
		log.Infof("[CSP-Gadget] skipped %s", s)
	}

	return res, ctx.Err()
}

// WriteResults stores the ranked hosts as the scan's ResultsFile artifact.
func WriteResults(scanID string, res *Result) error {
	if scanID == "" || res == nil {
		return nil
	}
	if len(res.Hosts) == 0 {
		return utils.WriteNoFindingsJSON(scanID, res.Target, ModuleName, ResultsFile)
	}
	return utils.WriteJSONToScanDir(scanID, ResultsFile, res.Hosts)
}

// scanHost fetches the root page and a few same-host pages, reads the CSP
// from the root response, and matches libraries in pages and first-party JS.
func scanHost(ctx context.Context, f *fetcher, base *url.URL, opts Options, jsCache *sync.Map) *hostScan {
	hs := &hostScan{host: base.Hostname(), page: base, hits: libHits{}}
	resp, body, err := f.get(ctx, base.String(), 2<<20, true)
	if err != nil {
		hs.err = err
		return hs
	}
	final := resp.Request.URL
	hs.page = final
	var enforced, reportOnly []Policy
	enforced = append(enforced, ParseHeader(resp.Header.Values("Content-Security-Policy"), "header")...)
	reportOnly = append(reportOnly, ParseHeader(resp.Header.Values("Content-Security-Policy-Report-Only"), "report-only")...)
	root := parsePage(final, body)
	for _, m := range root.MetaCSP {
		enforced = append(enforced, ParsePolicy(m, "meta"))
	}
	hs.csp = NewCSP(enforced, reportOnly)
	hs.origin = cspOrigin(resp.Header.Values("Content-Security-Policy"), root.MetaCSP, reportOnly)

	pages := []pageInfo{root}
	hs.pages = append(hs.pages, final.String())
	for _, link := range root.Links {
		if len(pages) >= opts.PagesPerHost || ctx.Err() != nil {
			break
		}
		u, err := url.Parse(link)
		if err != nil || !strings.EqualFold(u.Host, final.Host) {
			continue
		}
		r, b, err := f.get(ctx, link, 2<<20, true)
		if err != nil || r.StatusCode >= 400 || !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "html") {
			continue
		}
		pages = append(pages, parsePage(r.Request.URL, b))
		hs.pages = append(hs.pages, r.Request.URL.String())
	}

	fetched := 0
	seenSrc := map[string]bool{}
	for _, pi := range pages {
		matchPageMarkup(hs.hits, pi)
		if pi.InlineJS != "" {
			matchScriptBody(hs.hits, "inline "+pi.URL, []byte(pi.InlineJS))
		}
		for _, src := range pi.ScriptSrcs {
			if seenSrc[src] {
				continue
			}
			seenSrc[src] = true
			before := len(hs.hits)
			matchScriptURL(hs.hits, src)
			su, err := url.Parse(src)
			if err != nil {
				continue
			}
			if FirstParty(su.Hostname(), hs.host) && fetched < opts.MaxJSPerHost {
				fetched++
				h := jsHits(ctx, f, src, jsCache)
				for name, where := range h {
					for _, w := range where {
						hs.hits.add(name, w)
					}
				}
			}
			if len(hs.hits) > before || hitsMention(hs.hits, src) {
				hs.srcs = append(hs.srcs, src)
			}
		}
	}
	return hs
}

func hitsMention(h libHits, src string) bool {
	for _, where := range h {
		for _, w := range where {
			if strings.Contains(w, src) {
				return true
			}
		}
	}
	return false
}

// jsHits fetches one first-party script once per run and matches it.
func jsHits(ctx context.Context, f *fetcher, src string, cache *sync.Map) libHits {
	if v, ok := cache.Load(src); ok {
		return v.(libHits)
	}
	h := libHits{}
	resp, body, err := f.get(ctx, src, 3<<20, true)
	if err == nil && resp.StatusCode < 400 {
		matchScriptBody(h, "js "+src, body)
	}
	cache.Store(src, h)
	return h
}

func cspOrigin(header, meta []string, reportOnly []Policy) string {
	switch {
	case len(header) > 0 && len(meta) > 0:
		return "header+meta"
	case len(header) > 0:
		return "header"
	case len(meta) > 0:
		return "meta"
	case len(reportOnly) > 0:
		return "report-only"
	}
	return "none"
}

// gadgetMatches finds the gadgets hs's CSP lets a script come from and probes
// each once per run. URL gadgets are matched against the CSP as parser-inserted
// scripts; path gadgets are probed on first-party, in-scope hosts that a CSP
// host-source names or a first-party wildcard covers.
func gadgetMatches(ctx context.Context, hs *hostScan, gadgets []Gadget, v *verifier,
	fpHosts map[string]bool, allowFP func(string) bool, budget *int) []GadgetMatch {
	if !hs.csp.Restricts() {
		return nil // no allowlist to bypass; scored as an open script policy
	}
	if ok, _ := hs.csp.Allows(unlistedHost, hs.page, false); ok {
		return nil // any host may serve script: no gadget needed, none probed
	}
	var out []GadgetMatch
	for _, g := range gadgets {
		if ctx.Err() != nil {
			return out
		}
		if g.URL != "" {
			gu, err := url.Parse(g.ProbeURL("", "x"))
			if err != nil {
				continue
			}
			if ok, src := hs.csp.Allows(gu, hs.page, false); ok {
				out = append(out, GadgetMatch{Label: gadgetLabel(g, gu.Hostname()), AllowedBy: src, Check: v.check(ctx, g, "")})
			}
			continue
		}
		for _, cand := range pathCandidates(hs, fpHosts) {
			if !allowFP(cand.Hostname()) {
				continue
			}
			probe, err := url.Parse(g.ProbeURL(cand.String(), "x"))
			if err != nil {
				continue
			}
			ok, src := hs.csp.Allows(probe, hs.page, false)
			if !ok {
				continue
			}
			key := g.ProbeURL(cand.String(), v.marker)
			v.mu.Lock()
			_, done := v.cache[key]
			v.mu.Unlock()
			if !done {
				if *budget <= 0 {
					continue
				}
				*budget--
			}
			out = append(out, GadgetMatch{Label: gadgetLabel(g, cand.Hostname()), AllowedBy: src, Check: v.check(ctx, g, cand.String())})
		}
	}
	return out
}

// pathCandidates lists the first-party origins a CSP of hs allows by name or
// by a first-party wildcard (expanded to known live hosts only).
func pathCandidates(hs *hostScan, fpHosts map[string]bool) []*url.URL {
	seen := map[string]bool{}
	var out []*url.URL
	addHost := func(scheme, host string) {
		if scheme == "" {
			scheme = "https"
		}
		key := scheme + "://" + host
		if seen[key] || !FirstParty(host, hs.host) {
			return
		}
		seen[key] = true
		out = append(out, &url.URL{Scheme: scheme, Host: host})
	}
	for _, p := range hs.csp.restricting() {
		if p.StrictDynamic {
			continue
		}
		for _, s := range p.Sources {
			if s.SchemeOnly || s.Host == "*" {
				continue
			}
			if s.Wildcard() {
				var hosts []string
				for h := range fpHosts {
					if strings.HasSuffix(h, s.Host[1:]) {
						hosts = append(hosts, h)
					}
				}
				sort.Strings(hosts)
				for _, h := range hosts {
					addHost(s.Scheme, h)
				}
				continue
			}
			addHost(s.Scheme, s.Host)
		}
	}
	return out
}

// applicableModes lists the CSP configurations of this host that the
// script-gadgets table has columns for.
func applicableModes(c CSP) []string {
	var modes []string
	for _, p := range c.restricting() {
		if p.StrictDynamic {
			modes = append(modes, ModeStrictDynamic)
			continue
		}
		if len(p.Sources) > 0 || p.Self {
			modes = append(modes, ModeAllowlist)
		}
		if p.Nonce || p.Hash {
			modes = append(modes, ModeNonce)
		}
	}
	if c.Restricts() && c.EvalAllowed() {
		modes = append(modes, ModeUnsafeEval)
	}
	return modes
}

func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		for _, y := range b {
			if x == y {
				out = append(out, x)
				break
			}
		}
	}
	return out
}

// buildResult turns a scanned host into a ranked row, or nil when nothing
// ties it to the chain.
func buildResult(hs *hostScan, matches []GadgetMatch) *HostResult {
	flags := hs.csp.Flags(hs.page)
	sig := Signals{
		Mermaid:        hs.hits.evidence(mermaidSig.Name),
		MermaidMention: hs.hits.evidence("mermaid-mention"),
		JQueryUJS:      hs.hits.evidence(jqueryUJSSig.Name),
		RailsUJS:       hs.hits.evidence(railsUJSSig.Name),
		DataRemote:     hs.hits.evidence("data-remote"),
		JQuery:         hs.hits.has("jquery") || hs.hits.has(jqueryUJSSig.Name),
		Gadgets:        matches,
		CSPFlags:       flags,
		CSPRestricts:   hs.csp.Restricts(),
		StrictDynamic:  hs.csp.StrictDynamic(),
	}
	modes := applicableModes(hs.csp)
	for _, fw := range frameworkSigs {
		ev := hs.hits.evidence(fw.Name)
		if fw.Name == "angularjs" {
			ev = append(ev, hs.hits.evidence("angularjs-ng-app")...)
			if !hs.hits.has("angularjs") {
				ev = nil // ng-app alone does not load AngularJS
			}
		}
		if len(ev) == 0 {
			continue
		}
		if fw.Name == "jquery" && sig.StrictDynamic && len(sig.JQueryUJS) > 0 {
			continue // already scored as strict-dynamic + jquery-ujs
		}
		applies := intersect(fw.Bypasses, modes)
		if len(applies) == 0 {
			continue
		}
		sig.Frameworks = append(sig.Frameworks, FrameworkMatch{Name: fw.Name, Applies: applies, Tested: fw.Tested, Evidence: ev})
	}

	sc, keep := Rank(sig)
	if !keep {
		return nil
	}
	click := map[string][]string{}
	for _, n := range []string{jqueryUJSSig.Name, railsUJSSig.Name, "data-remote"} {
		if ev := hs.hits.evidence(n); len(ev) > 0 {
			click[n] = ev
		}
	}
	if len(click) == 0 {
		click = nil
	}
	mermaid := append(append([]string{}, sig.Mermaid...), sig.MermaidMention...)
	raw := make([]string, 0, len(hs.csp.Policies)+len(hs.csp.ReportOnly))
	for _, p := range hs.csp.Policies {
		raw = append(raw, p.Policy.Origin+": "+p.Policy.Raw)
	}
	for _, p := range hs.csp.ReportOnly {
		raw = append(raw, "report-only: "+p)
	}
	line := hs.csp.Line()
	if line == "" {
		line = "(no enforced script-src / default-src)"
	}
	hr := &HostResult{
		Module:     ModuleName,
		TemplateID: fmt.Sprintf("CSP gadget chain candidate (%s)", sc.Tier),
		MatchedAt:  hs.page.String(),
		Host:       hs.host,
		Severity:   "info",
		Tier:       sc.Tier,
		Score:      sc.Score,
		Signals:    sc.Signals,
		ScriptPath: sc.ScriptPath,
		CSPLine:    line,
		CSPOrigin:  hs.origin,
		CSPFlags:   flags,
		CSPRaw:     raw,
		Mermaid:    mermaid,
		ClickLibs:  click,
		Frameworks: sig.Frameworks,
		Gadgets:    matches,
		ScriptURLs: hs.srcs,
		Pages:      hs.pages,
		GadgetList: GadgetListVersion,
	}
	hr.HuntHint = HuntHint(*hr)
	return hr
}
