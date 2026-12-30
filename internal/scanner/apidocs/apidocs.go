package apidocs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/sirupsen/logrus"
)

var (
	// Compiled once rather than per request built / per filename sanitized.
	pathPlaceholderRe = regexp.MustCompile(`\{([^}]+)\}`)
	sanitizeUnsafeRe  = regexp.MustCompile(`[^a-z0-9.-]+`)
)

// apitester turns exposed API-documentation hits (swagger.json / openapi.json /
// api-docs — anything a nuclei template flagged) into an unauthenticated access
// audit: every documented endpoint is probed without credentials, 401/403s get a
// small auth-bypass header matrix, results are classified, persisted as a JSON
// artifact, and summarized to Discord. The AI automation cycles then do the
// adaptive depth work (FP filtering, parameterized retests, IDOR probing) on top
// of the artifact.
//
// Safe by default: this runs unattended against third-party production APIs, so
// only read-only methods (GET/HEAD/OPTIONS) are sent, and only to the exact host
// the doc was found on. State-changing methods (POST/PUT/PATCH/DELETE) are sent
// only when the operator opts in with AUTOAR_APIDOCS_UNSAFE_METHODS=true, and even
// then they are never re-issued under the auth-bypass header matrix.

// SeenSettingKey keeps which documents were tested and when.
const SeenSettingKey = "API_DOCS_SEEN"

const (
	settingEnabled   = "API_DOCS_AUTOTEST"
	settingTrigger   = "API_DOCS_TRIGGER_REGEX"
	settingSeen      = SeenSettingKey
	defaultTriggerRe = `(?i)(swagger|openapi|api-?docs?|graphql|exposed-?api)`

	defaultMaxEndpoints = 300
	perDocDeadline      = 8 * time.Minute
	queueSize           = 256
	seenPruneDays       = 30
	seenCap             = 5000
)

var (
	once         sync.Once
	queue        chan docJob
	seenMu       sync.Mutex
	seenMap      map[string]time.Time
	failCooldown = map[string]time.Time{}
	defaultRe    = regexp.MustCompile(defaultTriggerRe)
	interestRe   = regexp.MustCompile(`(?i)(admin|user|account|token|key|secret|config|internal|debug|private|customer|employee|export|dump|backup|password|credential|session|auth)`)
	// benignPathRe matches public-by-design endpoints (liveness/health, feature
	// flags, spec docs, no-op logout). A 2xx here is not "unauth access" and must
	// not inflate the accessible count or fire an alert — unless an auth-bypass hit.
	benignPathRe = regexp.MustCompile(`(?i)(^|/)(health(z|check)?|livez|readyz|ping|status|statusz|monitoring|heartbeat|version|metrics|actuator(/health)?|system-features|login/status|webapp/access-mode|logout|api-?docs?|openapi|swagger)(/|\.|$)`)
	// mask obvious credentials before anything reaches Discord
	redactRe = regexp.MustCompile(`(?i)((?:bearer|api[_-]?key|token|secret|password|authorization)"?\s*[:=]\s*"?)[A-Za-z0-9._\-+/=]{8,}`)
	uuidRe   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

type docJob struct {
	TemplateID string
	DocURL     string
}

// waiting counts the queued documents and the one that is being tested.
var waiting sync.WaitGroup

// Elsewhere tests a document on another server when there is one for that (done). It is
// set by the api package.
var Elsewhere = func(templateID, docURL string) (done bool, err error) { return false, nil }

func runJob(job docJob) error {
	done, err := Elsewhere(job.TemplateID, job.DocURL)
	if err != nil {
		return err
	}
	if !done {
		return runTests(job)
	}
	seenMu.Lock()
	defer seenMu.Unlock()
	for k, t := range loadSeen() { // with what was tested there
		if t.After(seenMap[k]) {
			seenMap[k] = t
		}
	}
	return nil
}

// Test tests one document now.
func Test(templateID, docURL string) error {
	seenMu.Lock()
	if seenMap == nil {
		seenMap = loadSeen()
	}
	seenMu.Unlock()
	defer persistSeen()
	return runTests(docJob{TemplateID: templateID, DocURL: docURL})
}

// Drain waits until every queued document is tested, or ctx ends.
func Drain(ctx context.Context) {
	done := make(chan struct{})
	go func() { waiting.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func log() *logrus.Logger { return logger.GetLogger() }

// Enabled reports whether auto-testing is on (DB setting API_DOCS_AUTOTEST=off
// or env API_DOCS_AUTOTEST=off disables; default on).
func Enabled() bool {
	if v := strings.TrimSpace(os.Getenv("API_DOCS_AUTOTEST")); strings.EqualFold(v, "off") {
		return false
	}
	if v, _ := db.GetSetting(settingEnabled); strings.EqualFold(strings.TrimSpace(v), "off") {
		return false
	}
	return true
}

func triggerRegex() *regexp.Regexp {
	if v, _ := db.GetSetting(settingTrigger); strings.TrimSpace(v) != "" {
		if re, err := regexp.Compile(v); err == nil {
			return re
		}
	}
	return defaultRe
}

// MatchesTemplate reports whether a nuclei template-ID is an API-doc exposure.
func MatchesTemplate(templateID string) bool {
	return triggerRegex().MatchString(templateID)
}

// Offer queues a matched documentation URL for testing. Non-blocking: a full
// queue drops the job (the next hit on the same URL re-offers it) so the scan
// pipeline never stalls on us.
func Offer(templateID, matchedURL string) {
	if !Enabled() || !MatchesTemplate(templateID) {
		return
	}
	raw := strings.TrimSpace(matchedURL)
	if raw == "" || !strings.HasPrefix(raw, "http") {
		return
	}
	if err := utils.ValidatePublicHTTPURL(raw); err != nil {
		log().Infof("[API-TEST] skipping non-public doc URL %s: %v", raw, err)
		return
	}
	once.Do(startWorker)
	seenMu.Lock()
	if seenMap == nil {
		seenMap = loadSeen()
	}
	k := normalizeDocURL(raw)
	if t, ok := seenMap[k]; ok && time.Since(t) < 24*time.Hour {
		seenMu.Unlock()
		return // already tested within the dedupe window
	}
	if t, ok := failCooldown[k]; ok && time.Since(t) < 30*time.Minute {
		seenMu.Unlock()
		return // recent fetch/parse failure — let the cooldown expire
	}
	seenMap[k] = time.Now()
	seenMu.Unlock()

	waiting.Add(1)
	select {
	case queue <- docJob{TemplateID: templateID, DocURL: raw}:
	default:
		waiting.Done()
		// Queue full: revert the seen mark so a later hit re-offers this doc instead
		// of it being suppressed for the whole 24h dedupe window. (Marking seen
		// before enqueue still prevents a concurrent double-enqueue of the same URL.)
		seenMu.Lock()
		delete(seenMap, k)
		seenMu.Unlock()
		log().Infof("[API-TEST] queue full, dropping %s (will retry on a later hit)", raw)
	}
}

// OfferFromFile scans a nuclei JSONL result file for API-doc template hits and
// queues each matched URL (used by the per-domain nuclei wrapper, which has no
// per-result callback).
func OfferFromFile(jsonPath string) {
	if !Enabled() {
		return
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev struct {
			TemplateID string `json:"template-id"`
			MatchedAt  string `json:"matched-at"`
			Host       string `json:"host"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.TemplateID == "" {
			continue
		}
		m := ev.MatchedAt
		if m == "" {
			m = ev.Host
		}
		if m != "" && strings.HasPrefix(m, "http") {
			Offer(ev.TemplateID, m)
		}
	}
}

func normalizeDocURL(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
	}
	return raw
}

func loadSeen() map[string]time.Time {
	m := map[string]time.Time{}
	if v, _ := db.GetSetting(settingSeen); v != "" {
		_ = json.Unmarshal([]byte(v), &m)
	}
	return m
}

func persistSeen() {
	seenMu.Lock()
	defer seenMu.Unlock()
	// Prune expired failure cooldowns under the same lock so failCooldown can't grow
	// unbounded over the process lifetime (an entry older than the 30m cooldown is
	// already inert; see the failCooldown check in Offer).
	cdCut := time.Now().Add(-30 * time.Minute)
	for k, t := range failCooldown {
		if t.Before(cdCut) {
			delete(failCooldown, k)
		}
	}
	if len(seenMap) == 0 {
		return
	}
	cut := time.Now().AddDate(0, 0, -seenPruneDays)
	for k, t := range seenMap {
		if t.Before(cut) || len(seenMap) > seenCap {
			delete(seenMap, k)
		}
	}
	if b, err := json.Marshal(seenMap); err == nil {
		_ = db.SetSetting(settingSeen, string(b))
	}
}

func startWorker() {
	queue = make(chan docJob, queueSize)
	go func() {
		defer func() {
			// Belt and suspenders: a panic anywhere in this goroutine would take
			// down the whole API process (killing every running scan) — degrade
			// to a log line instead.
			if r := recover(); r != nil {
				log().Errorf("[API-TEST] worker panic: %v", r)
			}
		}()
		for job := range queue {
			func() {
				defer func() {
					if r := recover(); r != nil {
						log().Errorf("[API-TEST] panic on %s: %v (job skipped)", job.DocURL, r)
					}
				}()
				if err := runJob(job); err != nil {
					// Failed fetch/parse: unmark so a later hit retries (a 24h
					// dedupe mark on failure would permanently swallow the doc),
					// but cool the URL down so one scan's hits don't hot-loop.
					seenMu.Lock()
					delete(seenMap, normalizeDocURL(job.DocURL))
					failCooldown[normalizeDocURL(job.DocURL)] = time.Now()
					seenMu.Unlock()
					log().Infof("[API-TEST] %s: %v (will retry on a later hit)", job.DocURL, err)
				}
			}()
			persistSeen()
			waiting.Done()
		}
	}()
}

// specSeenKey marks a *discovered spec* as audited so sibling doc pages of the
// same host (e.g. /docs, /redoc, /rapidoc all rendering one openapi.json) don't
// each trigger a full audit of the same endpoints within the dedupe window.
func specSeenKey(specURL string) string {
	return "spec:" + normalizeDocURL(specURL)
}

// specRecentlyAudited reports whether this spec (by URL) was audited within the
// dedupe window. Best-effort: callers still audit when it returns false.
func specRecentlyAudited(specURL string) bool {
	if specURL == "" {
		return false
	}
	seenMu.Lock()
	defer seenMu.Unlock()
	k := specSeenKey(specURL)
	if t, ok := seenMap[k]; ok && time.Since(t) < 24*time.Hour {
		return true
	}
	return false
}

// markSpecAudited records a completed spec audit in the shared seen map
// (persisted along with the doc-URL marks by persistSeen).
func markSpecAudited(specURL string) {
	if specURL == "" {
		return
	}
	seenMu.Lock()
	seenMap[specSeenKey(specURL)] = time.Now()
	seenMu.Unlock()
}

// envUnsafeMethods opts the unattended audit into sending the documented
// state-changing methods (POST/PUT/PATCH/DELETE, with ids that nobody should
// have). Off by default.
const envUnsafeMethods = "AUTOAR_APIDOCS_UNSAFE_METHODS"

// unsafeMethodsAllowed reports whether the operator explicitly opted into
// sending non-safe methods (see envUnsafeMethods).
func unsafeMethodsAllowed() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(envUnsafeMethods)), "true")
}

// bypassRetryAllowed reports whether a 401/403 may be re-sent under the
// auth-bypass header matrix: GET/HEAD only, never a state-changing method (a
// "successful" bypass on DELETE would mean we actually deleted something).
func bypassRetryAllowed(m string) bool {
	m = strings.ToUpper(m)
	return m == http.MethodGet || m == http.MethodHead
}

// filterMethods drops non-safe (state-changing) operations unless allowUnsafe,
// returning the kept operations and how many were dropped.
func filterMethods(paths []pathMethod, allowUnsafe bool) ([]pathMethod, int) {
	if allowUnsafe {
		return paths, 0
	}
	out := make([]pathMethod, 0, len(paths))
	for _, pm := range paths {
		if isSafeMethod(pm.Method) {
			out = append(out, pm)
		}
	}
	return out, len(paths) - len(out)
}

// Redact masks what looks like a credential.
func Redact(s string) string {
	return redactRe.ReplaceAllString(s, "$1[REDACTED]")
}

func runTests(job docJob) (retErr error) {
	defer func() {
		if r := recover(); r != nil {
			log().Errorf("[API-TEST] panic testing %s: %v", job.DocURL, r)
			retErr = fmt.Errorf("panic: %v", r)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), perDocDeadline)
	defer cancel()

	log().Infof("[API-TEST] testing %s (via %s)", job.DocURL, job.TemplateID)
	at, err := url.Parse(job.DocURL)
	if err != nil {
		return err
	}
	host, docHost := at.Host, at.Hostname()

	// Off-target guard: probe only the exact host the doc was found on. A spec
	// whose servers/host point elsewhere is an upstream/default (e.g. swagger-ui's
	// petstore.swagger.io, an open-vsx.org mirror) or names another — possibly
	// out-of-scope — host of the org: probing it neither tests the matched asset
	// nor can be attributed to it. Skip it.
	a := newAuditor(utils.NewPublicHTTPClient(requestTimeout))
	a.mayRead = func(string) bool { return true }
	a.mayAsk = func(h string) bool {
		return strings.EqualFold(strings.TrimSuffix(h, "."), strings.TrimSuffix(docHost, "."))
	}
	a.left = 4 * db.GetSettingInt("API_DOCS_MAX_ENDPOINTS", defaultMaxEndpoints)

	sources, err := a.discover(ctx, job.DocURL)
	if err != nil {
		return err
	}
	for _, src := range sources {
		// Spec-level dedupe: sibling doc pages of one host (/docs, /redoc, /rapidoc)
		// often resolve to the SAME openapi.json — audit each spec once per window
		// instead of once per doc page that renders it.
		if ctx.Err() != nil || specRecentlyAudited(src.URL) {
			continue
		}
		auditSource(ctx, a, job, host, src)
	}
	return nil
}

// auditSource tests one document that was found by itself, keeps the results
// and tells Discord when something is open.
func auditSource(ctx context.Context, a *auditor, job docJob, host string, src source) {
	doc := src.Doc
	base, err := a.base(src.URL, doc.Servers)
	if err != nil {
		log().Infof("[API-TEST] %s: %s is off-target — skipping: %v", job.DocURL, src.URL, err)
		return
	}
	paths, skippedUnsafe := filterMethods(doc.Paths, unsafeMethodsAllowed())
	if skippedUnsafe > 0 {
		log().Infof("[API-TEST] %s: skipping %d state-changing operations (set %s=true to send them)", job.DocURL, skippedUnsafe, envUnsafeMethods)
	}
	if maxEndpoints := db.GetSettingInt("API_DOCS_MAX_ENDPOINTS", defaultMaxEndpoints); len(paths) > maxEndpoints {
		paths = paths[:maxEndpoints]
	}
	results := a.test(ctx, src.URL, base, paths)
	if len(results) == 0 {
		return
	}
	accessible, bypassed, interesting := 0, 0, 0
	for i, r := range results {
		results[i].Sample = Redact(r.Sample)
		if !r.Open {
			continue
		}
		accessible++
		if r.Interesting {
			interesting++
		}
		if r.Bypassed {
			bypassed++
		}
	}

	// keep the full results on disk; the message below names the file
	outDir := filepath.Join(utils.GetResultsDir(), "global-subdomains", "api-tests")
	_ = os.MkdirAll(outDir, 0o755)
	fname := fmt.Sprintf("%s-%d.json", sanitize(host), time.Now().UnixMilli())
	artifact := map[string]interface{}{
		"doc_url": job.DocURL, "spec_url": src.URL, "template_id": job.TemplateID,
		"title": doc.Title, "version": doc.Version, "base_url": base,
		"endpoints_in_doc": len(doc.Paths), "tested": len(results), "skipped_unsafe_methods": skippedUnsafe,
		"accessible": accessible, "bypassed": bypassed, "interesting": interesting,
		"results": results, "tested_at": time.Now().UTC().Format(time.RFC3339),
	}
	b, _ := json.MarshalIndent(artifact, "", "  ")
	_ = os.WriteFile(filepath.Join(outDir, fname), b, 0o644)
	markSpecAudited(src.URL)

	if accessible == 0 {
		log().Infof("[API-TEST] %s: %d endpoints tested, none accessible unauth — artifact only", host, len(results))
		return
	}
	// Public-by-design hosts (open-data / statistics portals) expose their data
	// unauthenticated on purpose — keep the artifact for audit but don't alert,
	// unless an actual auth-bypass succeeded.
	if bypassed == 0 && isBenignHost(host) {
		log().Infof("[API-TEST] %s: %d accessible but host is public-by-design (open-data) — artifact only", host, accessible)
		return
	}
	notifyDiscord(host, job, len(doc.Paths), len(results), accessible, bypassed, interesting, results, fname)
}

// benignHostSubstrings marks hosts as public-by-design (open-data / stats
// portals). Tunable via the API_DOCS_BENIGN_HOSTS setting (comma-separated
// substrings); defaults cover common open-data naming.
func benignHostSubstrings() []string {
	if v, _ := db.GetSetting("API_DOCS_BENIGN_HOSTS"); strings.TrimSpace(v) != "" {
		var out []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return []string{"opendata", "open-data", "datapublicatie", "data.gov"}
}

func isBenignHost(host string) bool {
	h := strings.ToLower(host)
	for _, s := range benignHostSubstrings() {
		if strings.Contains(h, s) {
			return true
		}
	}
	return false
}

func sanitize(s string) string {
	s = strings.ToLower(s)
	s = sanitizeUnsafeRe.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}

// sameHost reports whether rawURL's hostname is exactly docHost (case- and
// trailing-dot-insensitive; the port may differ). Sibling subdomains of the same
// registrable domain do NOT match — the audit stays on the asset that exposed
// the doc.
func sameHost(rawURL, docHost string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	norm := func(h string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")) }
	h := norm(u.Hostname())
	return h != "" && h == norm(docHost)
}

func notifyDiscord(host string, job docJob, total, tested, accessible, bypassed, interesting int, results []Endpoint, fname string) {
	var b strings.Builder
	fmt.Fprintf(&b, "**Unauth API access audit: `%s`**\n", host)
	fmt.Fprintf(&b, "Doc: <%s> (via `%s`, %d endpoints in doc, %d tested)\n", job.DocURL, job.TemplateID, total, tested)
	fmt.Fprintf(&b, "**2xx without auth: %d** • bypass-success: %d • interesting paths: %d\n", accessible, bypassed, interesting)

	// prioritize: bypass successes first, then interesting paths, then any 2xx
	pick := func(f func(Endpoint) bool, n int) []Endpoint {
		out := []Endpoint{}
		for _, r := range results {
			if f(r) && len(out) < n {
				out = append(out, r)
			}
		}
		return out
	}
	samples := append(
		pick(func(r Endpoint) bool { return r.Bypassed }, 3),
		pick(func(r Endpoint) bool { return !r.Bypassed && r.Interesting && r.Open }, 5)...,
	)
	if len(samples) < 8 {
		samples = append(samples, pick(func(r Endpoint) bool {
			return !r.Bypassed && !r.Interesting && r.Open
		}, 8-len(samples))...)
	}
	for _, s := range samples {
		tag := ""
		if s.Bypassed {
			tag = " (bypass:" + s.BypassVia + ")"
		}
		if s.Interesting {
			tag += " (interesting)"
		}
		fmt.Fprintf(&b, "• `%s %s` → %d (%dB)%s `%s`\n", s.Method, s.Path, s.Status, s.Len, tag, s.Sample)
	}
	fmt.Fprintf(&b, "Full results: `new-results/global-subdomains/api-tests/%s`", fname)
	utils.SendDiscordText("api_audits", b.String())
}
