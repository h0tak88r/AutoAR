// Package enrich is the engine-side (non-AI) asset auto-completion layer described
// in the asset model and auto-association design doc §5: an async worker pool that
// resolves domains (dnsx) and probes web assets (HTTP, through the recording proxy)
// and writes the results back into the asset graph — creating IP/port nodes,
// resolves/exposes edges, and filling attrs.dns / attrs.http. A domain is resolved
// only for a name the target scope of the asking call approves (lookupAllowed); HTTP
// probing is gated by RoE (§5.2).
package enrich

import (
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"golang.org/x/net/html/charset"
)

// dnsResolversEnv selects the resolvers DNS enrichment may query. DNS leaves the
// panel directly, not through the recording/egress proxy, so it is a separate
// egress boundary: an operator who proxies target traffic still exposes target
// names to whatever resolver this setting selects.
//
//	unset     use the deployment's own resolvers (/etc/resolv.conf)
//	off       disable DNS enrichment entirely (fail closed)
//	list      comma-separated IP, IP:port or host:port entries
//
// No public resolvers are hardcoded: a host without /etc/resolv.conf and without
// this setting keeps enrichment disabled.
const dnsResolversEnv = "ARTEX_DNS_RESOLVERS"

const resolvConfPath = "/etc/resolv.conf"

type jobKind int

const (
	jobDNS  jobKind = iota // resolve a domain
	jobHTTP                // probe a web asset (site)
)

type job struct {
	kind   jobKind
	id     int64           // asset id (domain for DNS, site for HTTP)
	arg    string          // host (DNS) or url (HTTP)
	taskID int64           // writing task id, scopes the cooldown across ownership changes
	ctx    context.Context // carries the target scope the lookup or the probe runs under
}

type taskIDContextKey struct{}

// WithTaskID attaches the writing task id to ctx so asynchronous enrichment
// writes stay attributable to that task's company scope.
func WithTaskID(ctx context.Context, taskID int64) context.Context {
	if taskID <= 0 {
		return ctx
	}
	return context.WithValue(ctx, taskIDContextKey{}, taskID)
}

func taskIDFromContext(ctx context.Context) int64 {
	if ctx == nil {
		return 0
	}
	id, _ := ctx.Value(taskIDContextKey{}).(int64)
	return id
}

type originCompanyContextKey struct{}

// WithOriginCompany attaches the company owner captured when the observation
// was queued so a delayed write stays bound to its original ownership period.
func WithOriginCompany(ctx context.Context, companyID *int64) context.Context {
	if companyID == nil || *companyID <= 0 {
		return ctx
	}
	v := *companyID
	return context.WithValue(ctx, originCompanyContextKey{}, v)
}

func originCompanyFromContext(ctx context.Context) *int64 {
	if ctx == nil {
		return nil
	}
	v, ok := ctx.Value(originCompanyContextKey{}).(int64)
	if !ok || v <= 0 {
		return nil
	}
	return &v
}

type attributionIPContextKey struct{}

// WithAttributionIP attaches the resolved asset IP to ctx so asynchronous
// probe writes keep the same task-company attribution as the original insert.
func WithAttributionIP(ctx context.Context, ip string) context.Context {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ctx
	}
	return context.WithValue(ctx, attributionIPContextKey{}, ip)
}

func attributionIPFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ip, _ := ctx.Value(attributionIPContextKey{}).(string)
	return strings.TrimSpace(ip)
}

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as     *db.AssetStore
	resolv *dnsx.DNSX
	client *http.Client

	// sandboxPolicy returns the task's egress policy while the panel runs in
	// ARTEX_SANDBOX=required mode, nil otherwise. It is set once, before jobs.
	sandboxPolicy func(context.Context) *sandbox.EgressPolicy

	jobs   chan job
	cool   sync.Map // dedup/cooldown: "kind:id" -> time.Time (last run)
	once   sync.Once
	closed chan struct{}
}

const (
	cooldown     = 5 * time.Minute
	httpTimeout  = 12 * time.Second
	queueSize    = 1024
	maxProbeBody = 1 << 20 // bytes of a response body the HTTP probe reads
)

// New builds the engine. proxy() returns the recording-proxy address to route HTTP
// probes through (so they land in the traffic store), evaluated per request so the
// runtime traffic-capture toggle takes effect live; "" = direct. Returns a usable
// engine even if the resolver fails to init (DNS becomes a no-op).
func New(as *db.AssetStore, proxy func() string, workers int) *Engine {
	if workers <= 0 {
		workers = 4
	}
	resolv := newResolver(os.Getenv(dnsResolversEnv), os.ReadFile)
	e := &Engine{
		as:     as,
		resolv: resolv,
		client: buildClient(proxy),
		jobs:   make(chan job, queueSize),
		closed: make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
		go e.worker()
	}
	return e
}

// newResolver builds the DNS client from an explicit resolver setting. An empty
// setting falls back to the deployment's /etc/resolv.conf; anything else that
// does not yield a usable resolver leaves DNS disabled and logs why, so
// enrichment never silently sends target names to a public resolver.
func newResolver(setting string, readFile func(string) ([]byte, error)) *dnsx.DNSX {
	resolvers, disabled, err := resolveResolverList(setting, readFile)
	switch {
	case disabled:
		slog.Info("[enrich] DNS enrichment disabled by " + dnsResolversEnv)
		return nil
	case err != nil:
		slog.Warn("[enrich] DNS enrichment disabled: invalid "+dnsResolversEnv, "err", err)
		return nil
	case len(resolvers) == 0:
		slog.Warn("[enrich] DNS enrichment disabled: no resolver configured; set " + dnsResolversEnv + " or provide /etc/resolv.conf")
		return nil
	}
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: resolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       4 * time.Second,
	})
	if err != nil {
		slog.Warn("[enrich] dnsx init failed, DNS resolution disabled", "err", err)
		return nil
	}
	slog.Info("[enrich] DNS enrichment resolvers", "resolvers", strings.Join(resolvers, ","))
	return resolv
}

// resolveResolverList parses the setting. disabled reports the explicit off
// switch; otherwise the returned list is what enrichment may query.
func resolveResolverList(setting string, readFile func(string) ([]byte, error)) (resolvers []string, disabled bool, err error) {
	raw := strings.TrimSpace(setting)
	switch strings.ToLower(raw) {
	case "off", "none", "disabled":
		return nil, true, nil
	case "":
		return systemResolvers(readFile), false, nil
	}
	for _, part := range strings.Split(raw, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		r, err := normalizeResolver(part)
		if err != nil {
			return nil, false, err
		}
		if !slices.Contains(resolvers, r) {
			resolvers = append(resolvers, r)
		}
	}
	return resolvers, false, nil
}

// systemResolvers reads the deployment's configured nameservers. A missing or
// unreadable file yields no resolvers, which disables enrichment.
func systemResolvers(readFile func(string) ([]byte, error)) []string {
	raw, err := readFile(resolvConfPath)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		r, err := normalizeResolver(fields[1])
		if err != nil || slices.Contains(out, r) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// normalizeResolver accepts an IP, IP:port, host:port, or a dnsx-style
// udp:host:port entry and returns the udp:[[host]]:port form dnsx expects.
func normalizeResolver(entry string) (string, error) {
	s := strings.TrimSpace(entry)
	for _, prefix := range []string{"udp:", "tcp:"} {
		if strings.HasPrefix(s, prefix) {
			if prefix == "tcp:" {
				return "", fmt.Errorf("%q: only UDP resolvers are supported", entry)
			}
			s = strings.TrimPrefix(s, prefix)
		}
	}
	if s == "" {
		return "", fmt.Errorf("empty resolver")
	}
	if strings.Contains(s, "://") {
		return "", fmt.Errorf("%q: want host:port, not a URL", entry)
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return "udp:" + net.JoinHostPort(ip.String(), "53"), nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || port == "" {
		return "", fmt.Errorf("%q: want an IP, IP:port or host:port", entry)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("%q: invalid port %q", entry, port)
	}
	return "udp:" + net.JoinHostPort(host, port), nil
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live) and skips
// TLS verification (the proxy re-signs with its MITM CA; targets are often
// self-signed — this is a pentest probe). Every connection goes through
// intercept.PinnedDialer, under the target scope of the request's context: a
// probe without a scope is refused. When the scope's gate is on, the probe
// connects to the target itself, without the proxy, so that the dialer decides
// on the target and connects only to the addresses a pin covers. Every request
// goes through the egress governor current at that request (the noise profile;
// off by default), so a changed profile applies without rebuilding the client.
func buildClient(proxy func() string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
		DialContext:         intercept.PinnedDialer("enrich", true),
	}
	if proxy != nil {
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			if intercept.GateOn(req.Context()) {
				return nil, nil // direct: the dialer decides on the target
			}
			p := proxy()
			if p == "" {
				return nil, nil // direct
			}
			return url.Parse(p)
		}
	}
	return &http.Client{
		Transport: egress.Dynamic("enrich", tr),
		Timeout:   httpTimeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// SetSandboxPolicy installs the source of the task egress policy applied to
// panel-side HTTP probes while ARTEX_SANDBOX=required. It must return nil when
// the sandbox is off; the probe then keeps the recording-proxy path. Set it once
// at construction, before any job is enqueued.
func (e *Engine) SetSandboxPolicy(policy func(context.Context) *sandbox.EgressPolicy) {
	e.sandboxPolicy = policy
}

// sandboxClient probes through the task's sandbox egress policy: every connection
// is resolved, checked and pinned by the policy, with no proxy and no environment
// proxy, so a proxy cannot route around it. The pinned address then goes through
// the target gate's pinned dialer, as on the recording-proxy client: a probe
// without a target scope is refused, and a gated scope still needs a pin. This
// is the order the WebFetch and http tool sandbox dialers use. Redirects stay
// off, as on the recording-proxy client.
func sandboxClient(policy *sandbox.EgressPolicy) *http.Client {
	gate := intercept.PinnedDialer("enrich", true)
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("sandbox enrich blocked invalid target %q: %w", addr, err)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port <= 0 || port > 65535 {
				return nil, fmt.Errorf("sandbox enrich blocked invalid port %q", portStr)
			}
			ip, err := policy.ResolveAndCheckPort(ctx, host, port)
			if err != nil {
				return nil, fmt.Errorf("sandbox enrich blocked: %w", err)
			}
			// Record the real hostname this already-validated address stands
			// for, exactly as the WebFetch/http-tool sandbox dialers do (see
			// agent/sandbox.go), so the target gate pins and checks this
			// connection by the hostname an operator approves, not by the
			// resolved IP alone.
			ctx = intercept.WithSandboxIdentity(ctx, host, ip)
			return gate(ctx, network, net.JoinHostPort(ip.String(), portStr))
		},
	}
	return &http.Client{
		Transport:     egress.Dynamic("enrich", tr),
		Timeout:       httpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ResolveDomain enqueues a DNS resolution for a domain asset. host is the FQDN.
// ctx carries the target scope of the call that asks for the lookup: the lookup
// runs only if that scope approves host when the job runs (see lookupAllowed).
// No-op for an empty engine.
func (e *Engine) ResolveDomain(ctx context.Context, id int64, host string) {
	e.enqueue(job{kind: jobDNS, id: id, arg: host, taskID: taskIDFromContext(ctx), ctx: ctx})
}

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
// ctx carries the target scope of the call that asks for the probe: the probe
// connects under that scope (see buildClient).
func (e *Engine) ProbeSite(ctx context.Context, id int64, rawURL string) {
	e.enqueue(job{kind: jobHTTP, id: id, arg: rawURL, taskID: taskIDFromContext(ctx), ctx: ctx})
}

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	if j.taskID == 0 {
		j.taskID = taskIDFromContext(j.ctx)
	}
	if j.ctx != nil {
		// The job runs after the call that queued it, usually a tool call of a
		// worker run whose context is cancelled as soon as the run ends. Keep
		// the values (the target scope, the task sandbox) and drop the
		// cancellation, or a job still in the queue when the run ends fails
		// on a cancelled context and is then held off by the cooldown. The
		// probe stays bounded by httpTimeout.
		j.ctx = context.WithoutCancel(j.ctx)
	}
	select {
	case e.jobs <- j:
	default: // queue full → drop (best-effort enrichment)
		slog.Warn("[enrich] enrich queue full, dropping job", "kind", j.kind, "id", j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close stops the workers (idempotent).
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() { close(e.closed) })
}

func (e *Engine) worker() {
	for {
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			if e.onCooldown(j) {
				continue
			}
			switch j.kind {
			case jobDNS:
				if err := e.lookupAllowed(j.ctx, j.arg); err != nil {
					slog.Info("[enrich] DNS lookup refused", "host", j.arg, "err", err)
				} else {
					e.doDNSContext(j.ctx, j.arg)
				}
			case jobHTTP:
				e.doHTTP(j.ctx, j.arg)
			}
		}
	}
}

// onCooldown returns true (skip) if this (kind,id[,task]) ran within the
// cooldown window. The writing task scopes the key so a new owner's fresh
// enrichment request is not dropped by the previous owner's attempt.
func (e *Engine) onCooldown(j job) bool {
	key := string(rune(j.kind)) + ":" + itoa(j.id)
	if j.taskID > 0 {
		key += ":" + itoa(j.taskID)
	}
	if v, ok := e.cool.Load(key); ok {
		if t, ok := v.(time.Time); ok && time.Since(t) < cooldown {
			return true
		}
	}
	e.cool.Store(key, time.Now())
	return false
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- DNS ----

// lookupAllowed decides, when a DNS job is about to run, whether the panel may
// resolve host for the call that queued it. The lookup leaves the panel through
// its resolver, so it takes the decisions an HTTP probe of the name takes: the
// target gate on the scope ctx carries (intercept.LookupAllowed: no scope
// refuses, a gated scope needs the name approved) and, while ARTEX_SANDBOX is
// required, the task's sandbox egress scope, checked on the name before
// anything is resolved.
func (e *Engine) lookupAllowed(ctx context.Context, host string) error {
	if err := intercept.LookupAllowed(ctx, host); err != nil {
		return err
	}
	if e.sandboxPolicy != nil {
		if policy := e.sandboxPolicy(ctx); policy != nil && !policy.AllowsDomain(host) {
			return fmt.Errorf("sandbox egress denied: domain %q is not in the task scope", host)
		}
	}
	return nil
}

func (e *Engine) doDNS(host string) {
	e.doDNSContext(context.Background(), host)
}

func (e *Engine) doDNSContext(ctx context.Context, host string) {
	if e.resolv == nil {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil {
		return
	}
	taskID := taskIDFromContext(ctx)
	originCompany := originCompanyFromContext(ctx)
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	// Upsert resolved IPs into the asset store.
	for _, ip := range ips {
		_, _ = e.as.UpsertIP(db.UpsertIPReq{
			IP:              ip,
			BoundDomains:    []string{host},
			TaskID:          taskID,
			ObservationOnly: true,
			OriginCompanyID: originCompany,
		})
	}
	// Record A records as subdomains if host looks like a subdomain.
	for _, a := range data.A {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:          host,
			RecordType:      "A",
			RecordValue:     []string{a},
			TaskID:          taskID,
			ObservationOnly: true,
			OriginCompanyID: originCompany,
		})
	}
	for _, aaaa := range data.AAAA {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:          host,
			RecordType:      "AAAA",
			RecordValue:     []string{aaaa},
			TaskID:          taskID,
			ObservationOnly: true,
			OriginCompanyID: originCompany,
		})
	}
	for _, cname := range data.CNAME {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:          host,
			RecordType:      "CNAME",
			RecordValue:     []string{cname},
			TaskID:          taskID,
			ObservationOnly: true,
			OriginCompanyID: originCompany,
		})
	}
}

// ---- HTTP probe ----

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (e *Engine) doHTTP(ctx context.Context, rawURL string) {
	host := hostOf(rawURL)
	if host == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return
	}
	intercept.ApplyAssessmentUserAgent(req)
	req = req.WithContext(intercept.Unasked(req.Context()))
	if err := intercept.IdentifyRequest(req); err != nil {
		slog.Warn("[enrich] HTTP probe not sent", "url", rawURL, "err", err)
		return
	}
	client := e.client
	if e.sandboxPolicy != nil {
		if policy := e.sandboxPolicy(ctx); policy != nil {
			if err := policy.CheckURL(ctx, rawURL); err != nil {
				slog.Warn("[enrich] HTTP probe blocked by sandbox egress policy", "url", rawURL, "err", err)
				return
			}
			client = sandboxClient(policy)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	statusCode := resp.StatusCode
	title := extractTitle(declaredToUTF8(body, resp.Header.Get("Content-Type")))
	if e.as == nil {
		return
	}
	_, _ = e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:             rawURL,
		StatusCode:      &statusCode,
		ContentLength:   probedLength(resp.ContentLength, len(body), readErr),
		PageTitle:       title,
		IP:              attributionIPFromContext(ctx),
		TaskID:          taskIDFromContext(ctx),
		ObservationOnly: true,
		OriginCompanyID: originCompanyFromContext(ctx),
	})
}

// probedLength returns the size of a probed body: the declared length when there
// is one, else the bytes read when they are the whole body. A body cut by the
// read cap or by an error has no known size, so it returns nil.
func probedLength(declared int64, read int, readErr error) *int64 {
	if declared >= 0 {
		return &declared
	}
	if readErr != nil || read >= maxProbeBody {
		return nil
	}
	n := int64(read)
	return &n
}

// declaredToUTF8 decodes a page the way a browser does: from its byte order
// mark, its Content-Type header or its <meta> tag, else as Windows-1252 when the
// title is not UTF-8.
func declaredToUTF8(body []byte, contentType string) []byte {
	enc, name, certain := charset.DetermineEncoding(body, contentType)
	if name == "utf-8" || name == "replacement" {
		return body
	}
	// windows-1252 is also the default for a page that declares nothing.
	if name == "windows-1252" && !certain && utf8.Valid(reTitle.Find(body)) {
		return body
	}
	out, err := enc.NewDecoder().Bytes(body)
	if err != nil {
		return body
	}
	return out
}

func extractTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	title := strings.ReplaceAll(string(m[1]), "\x00", "")
	title = strings.ToValidUTF8(title, "\uFFFD")
	return strings.TrimSpace(html.UnescapeString(title))
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
