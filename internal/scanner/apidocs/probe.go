package apidocs

// Asking an API for each operation of its document, without a login, and
// judging what comes back.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	maxRespSampleBytes = 256 << 10
	requestTimeout     = 12 * time.Second
	politePause        = 200 * time.Millisecond
	maxWait            = time.Minute // that a server may ask for with Retry-After
	maxInARow          = 5           // refusals (429) or dead connections before a host is left alone
)

// auditor reads documents and tests what they list.
type auditor struct {
	client *http.Client // follows redirects: for documents
	probe  *http.Client // does not: for the operations
	public func(address string) error

	mayRead func(host string) bool // a document from this host
	mayAsk  func(host string) bool // this host for the operations
	wide    bool                   // the operations of another host are tried on the one the document is on
	pause   time.Duration
	sample  int // characters of an answer to keep
	logf    func(format string, args ...any)

	left     int // requests that may still be sent
	canaries map[string]*answer
	asked    map[string]bool
	bad      map[string]int // per host, in a row
}

func newAuditor(client *http.Client) *auditor {
	a := &auditor{public: utils.ValidatePublicHTTPURL, pause: politePause, sample: 160, logf: log().Infof,
		canaries: map[string]*answer{}, asked: map[string]bool{}, bad: map[string]int{}}
	a.use(client)
	return a
}

// use sets the client; a redirect must lead to a host that may be read too.
func (a *auditor) use(client *http.Client) {
	follow, still := *client, *client
	check := client.CheckRedirect
	follow.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !a.mayRead(req.URL.Hostname()) {
			return fmt.Errorf("it leads to %s, which may not be asked", req.URL.Hostname())
		}
		if check != nil {
			return check(req, via)
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}
	still.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	a.client, a.probe = &follow, &still
}

type answer struct {
	url    string
	status int
	header http.Header
	body   []byte
}

func (a *auditor) read(ctx context.Context, address string) (*answer, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	if !a.mayRead(u.Hostname()) {
		return nil, fmt.Errorf("%s may not be asked", u.Hostname())
	}
	return a.send(ctx, a.client, http.MethodGet, address, nil, "", maxDocBytes)
}

func (a *auditor) send(ctx context.Context, client *http.Client, method, address string, hdr map[string]string, body string, limit int64) (*answer, error) {
	if err := a.public(address); err != nil {
		return nil, err
	}
	var content io.Reader
	if body != "" {
		content = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, address, content)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; AutoAR-APITest/1.0)")
	req.Header.Set("Accept", "application/json, */*")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	defer a.rest(ctx, a.pause) // politeness
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil && len(data) == 0 {
		return nil, err
	}
	return &answer{resp.Request.URL.String(), resp.StatusCode, resp.Header, data}, nil
}

func (a *auditor) rest(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

var errLeftAlone = errors.New("this host is left alone now")

// ask sends one request of an operation. A server that asks for a rest gets it.
func (a *auditor) ask(ctx context.Context, method, address string, hdr map[string]string, body string) (*answer, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	host := u.Host
	for try := 0; ; try++ {
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case a.bad[host] >= maxInARow || a.left <= 0:
			return nil, errLeftAlone
		}
		a.left--
		ans, err := a.send(ctx, a.probe, method, address, hdr, body, maxRespSampleBytes)
		if err != nil {
			if ctx.Err() == nil {
				a.fail(host, "does not answer: "+err.Error())
			}
			return nil, err
		}
		if ans.status != http.StatusTooManyRequests {
			a.bad[host] = 0
			return ans, nil
		}
		a.fail(host, "keeps answering that there are too many requests")
		if try > 0 {
			return ans, nil
		}
		wait := 5 * time.Second
		if n, err := strconv.Atoi(ans.header.Get("Retry-After")); err == nil && n >= 0 {
			wait = min(time.Duration(n)*time.Second, maxWait)
		}
		a.rest(ctx, wait)
	}
}

func (a *auditor) fail(host, why string) {
	if a.bad[host]++; a.bad[host] == maxInARow {
		a.logf("[API-TEST] %s %s — the rest of its operations is left out", host, why)
	}
}

// base chooses the address that the operations of a document are sent to: the
// first server that may be asked, or else the host that the document is on.
func (a *auditor) base(from string, servers []string) (string, error) {
	src, err := url.Parse(from)
	if err != nil {
		return "", err
	}
	var why error
	var path string
	for i, s := range servers {
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		if i == 0 {
			path = u.EscapedPath()
		}
		// A server behind a proxy often gives the address that it has inside.
		if u.Hostname() == src.Hostname() && src.Scheme == "https" && u.Scheme == "http" && (u.Port() == "" || u.Port() == "80") {
			u.Scheme, u.Host = src.Scheme, src.Host
		}
		err = a.public(u.String())
		if err == nil && a.mayAsk(u.Hostname()) {
			return strings.TrimRight(u.String(), "/"), nil
		}
		if err == nil && why == nil {
			why = fmt.Errorf("its server %s may not be asked", u.Hostname())
		}
	}
	if !a.mayAsk(src.Hostname()) || why != nil && !a.wide {
		if why == nil {
			why = fmt.Errorf("%s may not be asked", src.Hostname())
		}
		return "", why
	}
	return strings.TrimRight(src.Scheme+"://"+src.Host+path, "/"), nil
}

// Endpoint is one operation and what it answered without a login.
type Endpoint struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	Len         int    `json:"len"`
	ContentType string `json:"content_type,omitempty"`
	AuthError   bool   `json:"auth_error"`
	Bypassed    bool   `json:"bypassed,omitempty"`
	BypassVia   string `json:"bypass_via,omitempty"`
	Interesting bool   `json:"interesting,omitempty"`
	Benign      bool   `json:"benign,omitempty"` // public-by-design path (health/logout/spec) — excluded from accessible
	Sample      string `json:"sample,omitempty"`
	OpID        string `json:"operation,omitempty"`
	Login       bool   `json:"login,omitempty"`   // the document asks for a login
	Open        bool   `json:"open,omitempty"`    // it gave something without one
	Private     bool   `json:"private,omitempty"` // fields such as an email or a token are in the answer
	Note        string `json:"note,omitempty"`    // why a 2xx is not counted as open
	Curl        string `json:"curl,omitempty"`
}

type bypassHeaders struct {
	Name string
	H    map[string]string
}

var bypassMatrix = []bypassHeaders{
	{"xff", map[string]string{"X-Forwarded-For": "127.0.0.1"}},
	{"custom-ip", map[string]string{"X-Custom-IP-Authorization": "127.0.0.1"}},
}

// test asks for each operation once. A row is an operation that answered.
func (a *auditor) test(ctx context.Context, from, base string, ops []pathMethod) []Endpoint {
	rows := make([]Endpoint, 0, len(ops))
	for _, pm := range ops {
		if ctx.Err() != nil || a.left <= 0 {
			break
		}
		at := base
		if pm.Server != "" {
			own, err := a.base(from, []string{pm.Server})
			if err != nil {
				continue
			}
			at = own
		}
		if row, ok := a.testOne(ctx, at, pm); ok {
			if rows = append(rows, row); len(rows)%100 == 0 {
				a.logf("[API-TEST] %s: %d of %d operations tested", from, len(rows), len(ops))
			}
		}
	}
	return rows
}

func (a *auditor) testOne(ctx context.Context, base string, pm pathMethod) (Endpoint, bool) {
	address := pm.BuildURL(base)
	b, err := url.Parse(base)
	if err != nil || !sameHost(address, b.Hostname()) || a.asked[pm.Method+" "+address] {
		return Endpoint{}, false
	}
	a.asked[pm.Method+" "+address] = true
	hdr := maps.Clone(pm.Header)
	if pm.Body != "" {
		if hdr == nil {
			hdr = map[string]string{}
		}
		hdr["Content-Type"] = pm.Type
	}
	ans, err := a.ask(ctx, pm.Method, address, hdr, pm.Body)
	if err != nil {
		return Endpoint{}, false
	}
	if to := sameButSlash(address, ans); to != "" {
		if again, err := a.ask(ctx, pm.Method, to, hdr, pm.Body); err == nil {
			address, ans = to, again
		}
	}
	if (ans.status == http.StatusBadRequest || ans.status == http.StatusUnprocessableEntity) && len(pm.More) > 0 {
		// It wants more than its document says that it must have.
		full := pm.build(base, pm.More)
		if again, err := a.ask(ctx, pm.Method, full, hdr, pm.Body); err == nil && again.status != ans.status {
			address, ans = full, again
		}
	}
	row := Endpoint{Method: pm.Method, Path: pm.Path, OpID: pm.OpID, Login: pm.Login,
		AuthError: isAuthError(ans), Interesting: interestRe.MatchString(pm.Path), Benign: benignPathRe.MatchString(pm.Path)}
	if row.AuthError && bypassRetryAllowed(pm.Method) {
		// auth-bypass retries: if any header set flips 401/403 → 2xx, flag it
		if via, got, sent, to := a.bypass(ctx, base, address, pm.Method, hdr); got != nil {
			row.Bypassed, row.BypassVia, row.Benign = true, via, false
			ans, hdr, address = got, sent, to
		}
	}
	row.URL, row.Status, row.Len, row.ContentType = address, ans.status, len(ans.body), ans.header.Get("Content-Type")
	row.Sample = clip(strings.ToValidUTF8(strings.TrimSpace(string(ans.body)), "·"), a.sample)
	row.Curl = curlOf(pm.Method, address, hdr, pm.Body)
	if ans.status >= 200 && ans.status < 300 {
		row.Note = a.why(ctx, base, pm.Method, ans)
		if row.Benign && row.Note == "" {
			row.Note = "public by design"
		}
		row.Open = row.Note == ""
		row.Private = row.Open && privateRe.Match(ans.body)
	}
	return row, true
}

// bypass asks again with headers that some proxies and frameworks trust.
func (a *auditor) bypass(ctx context.Context, base, address, method string, hdr map[string]string) (via string, got *answer, sent map[string]string, to string) {
	with := func(more map[string]string) map[string]string {
		h := maps.Clone(hdr)
		if h == nil {
			h = map[string]string{}
		}
		maps.Copy(h, more)
		return h
	}
	for _, bh := range bypassMatrix {
		h := with(bh.H)
		if ans, err := a.ask(ctx, method, address, h, ""); err == nil && ans.status >= 200 && ans.status < 300 && a.why(ctx, base, method, ans) == "" {
			return bh.Name, ans, h, address
		}
	}
	// The path in a header, the front page in the request: it only counts when the
	// answer is another one than the front page itself.
	u, err := url.Parse(address)
	if err != nil {
		return "", nil, nil, ""
	}
	front := u.Scheme + "://" + u.Host + "/"
	home, ok := a.canaries["front "+front]
	if !ok {
		home, _ = a.ask(ctx, http.MethodGet, front, nil, "")
		a.canaries["front "+front] = home
	}
	if home == nil {
		return "", nil, nil, ""
	}
	h := with(map[string]string{"X-Original-URL": u.RequestURI(), "X-Rewrite-URL": u.RequestURI()})
	if ans, err := a.ask(ctx, method, front, h, ""); err == nil && ans.status >= 200 && ans.status < 300 && !alike(ans, home) && a.why(ctx, base, method, ans) == "" {
		return "original-url", ans, h, front
	}
	return "", nil, nil, ""
}

// sameButSlash returns where a redirect leads that only adds or drops the last
// slash of the path; "" for any other.
func sameButSlash(address string, ans *answer) string {
	if ans.status < 300 || ans.status > 399 {
		return ""
	}
	to := resolveRef(address, ans.header.Get("Location"))
	a, err1 := url.Parse(address)
	b, err2 := url.Parse(to)
	if to == "" || err1 != nil || err2 != nil || a.Host != b.Host || a.Path == b.Path || strings.TrimRight(a.Path, "/") != strings.TrimRight(b.Path, "/") {
		return ""
	}
	b.Scheme = a.Scheme // behind a proxy it may name the one inside
	return b.String()
}

// canary returns what the server answers for a path that does not exist, nil
// when it says so with its status: a catch-all route gives everything a 200.
func (a *auditor) canary(ctx context.Context, base, method string) *answer {
	key := method + " " + base
	if ans, ok := a.canaries[key]; ok {
		return ans
	}
	ans, err := a.ask(ctx, method, base+"/autoar-canary-"+strconv.FormatInt(time.Now().UnixNano()%1e9, 36), nil, "")
	if err != nil || ans.status < 200 || ans.status > 299 {
		ans = nil
	}
	a.canaries[key] = ans
	return ans
}

var (
	// deniedRe finds a refusal that was sent with a 200.
	deniedRe = regexp.MustCompile(`(?i)(un-?authori[sz]ed|unauthenticated|not (logged|signed)[ -]?in|(authentication|authorization|login|log-in|sign-?in) (is )?(required|needed|failed)|access (is )?denied|permission denied|no permission|forbidden|(invalid|missing|expired|no)( or \w+)? (access |auth |api )?(token|key|credentials|session)|please (log|sign) ?in)`)
	// privateRe finds a filled field of a kind that should not be public.
	privateRe = regexp.MustCompile(`(?i)"[a-z_]*(email|phone|mobile|passw(or)?d|token|secret|api_?key|ssn|iban|passport|birth_?(date|day)|salary|street|home_?address)[a-z_]*"\s*:\s*(\[\s*)?"[^"\s]{3,}`)
	// metaKeys say how an answer went and how much there is, not what.
	metaKeys = []string{"code", "count", "duration", "limit", "message", "msg", "offset", "ok", "page", "pagenumber", "pagesize", "per_page", "requestid", "request_id", "result", "size", "status", "statuscode", "success", "time", "timestamp", "total", "totalcount", "totalpages", "traceid", "version"}
)

// why tells why an answer with a 2xx status gives nothing away; "" when it does.
func (a *auditor) why(ctx context.Context, base, method string, ans *answer) string {
	body := bytes.TrimSpace(ans.body)
	switch {
	case method == http.MethodHead || method == http.MethodOptions:
		return "no content"
	case len(body) == 0 && isSafeMethod(method):
		return "empty"
	case isPage(ans):
		return "a web page"
	case len(body) < 4096 && deniedRe.Match(body):
		return "refused in the text"
	}
	var v any
	if json.Unmarshal(body, &v) == nil {
		if m, ok := v.(map[string]any); ok && saysError(m) {
			return "an error in the text"
		}
		if isSafeMethod(method) && !hasValue(v) {
			return "no data"
		}
	} else if isSafeMethod(method) && len(body) < 16 {
		return "no data"
	}
	if c := a.canary(ctx, base, method); c != nil && alike(ans, c) {
		return "the same for every path"
	}
	return ""
}

func isPage(ans *answer) bool {
	if strings.Contains(strings.ToLower(ans.header.Get("Content-Type")), "text/html") {
		return true
	}
	head := bytes.ToLower(bytes.TrimSpace(ans.body[:min(len(ans.body), 256)]))
	return bytes.HasPrefix(head, []byte("<!doctype html")) || bytes.HasPrefix(head, []byte("<html"))
}

func saysError(m map[string]any) bool {
	for k, v := range m {
		switch strings.ToLower(k) {
		case "error", "errors", "exception":
			if hasLeaf(v) {
				return true
			}
		case "success", "ok":
			if v == false {
				return true
			}
		case "code", "status", "statuscode", "status_code":
			if n := numberOf(v, 0); n >= 400 && n < 600 {
				return true
			}
		}
	}
	return false
}

// hasValue reports whether JSON holds anything but empty lists and counters.
func hasValue(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		if list, ok := v.([]any); ok {
			return slices.ContainsFunc(list, hasLeaf)
		}
		return false // a single word or number
	}
	for k, e := range m {
		found := false
		switch e.(type) {
		case map[string]any, []any:
			found = hasValue(e)
		default:
			found = hasLeaf(e) && !slices.Contains(metaKeys, strings.ToLower(k))
		}
		if found {
			return true
		}
	}
	return false
}

func hasLeaf(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) != ""
	case float64:
		return x != 0
	case bool:
		return x
	case []any:
		return slices.ContainsFunc(x, hasLeaf)
	case map[string]any:
		for _, e := range x {
			if hasLeaf(e) {
				return true
			}
		}
	}
	return false
}

// alike reports whether two answers are the same but for a detail, such as the
// path that was asked for.
func alike(a, b *answer) bool {
	if bytes.Equal(a.body, b.body) {
		return true
	}
	if near := max(len(b.body)/20, 40); len(a.body)-len(b.body) > near || len(b.body)-len(a.body) > near {
		return false
	}
	var x, y any
	xErr, yErr := json.Unmarshal(a.body, &x), json.Unmarshal(b.body, &y)
	if xErr != nil && yErr != nil {
		return kindOf(a) == kindOf(b)
	}
	return xErr == nil && yErr == nil && shape(x) == shape(y)
}

func kindOf(a *answer) string {
	t, _, _ := strings.Cut(strings.ToLower(a.header.Get("Content-Type")), ";")
	return strings.TrimSpace(t)
}

// shape names the fields of a JSON value and their types.
func shape(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return fmt.Sprintf("%T", v)
	}
	var b strings.Builder
	for _, k := range sortedKeys(m) {
		fmt.Fprintf(&b, "%s %T,", k, m[k])
	}
	return b.String()
}

func isAuthError(ans *answer) bool {
	if ans.status == http.StatusUnauthorized || ans.status == http.StatusForbidden {
		return true
	}
	return ans.header.Get("WWW-Authenticate") != "" && ans.status >= 400
}

// curlOf writes the request as a command that can be run again.
func curlOf(method, address string, hdr map[string]string, body string) string {
	var b strings.Builder
	b.WriteString("curl -sk")
	switch method {
	case http.MethodGet:
	case http.MethodHead:
		b.WriteString(" -I")
	default:
		b.WriteString(" -X " + method)
	}
	b.WriteString(" " + shellQuote(address))
	for _, k := range slices.Sorted(maps.Keys(hdr)) {
		b.WriteString(" -H " + shellQuote(k+": "+hdr[k]))
	}
	if body != "" {
		b.WriteString(" --data-binary " + shellQuote(body))
	}
	return b.String()
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
