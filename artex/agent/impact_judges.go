package agent

import (
	"cmp"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// The judges of the impact oracle (impact_oracle.go) for the classes that show
// in the content, the time or the side effects of an answer. A judge has no
// objection as soon as something in the answers speaks for the claim. Otherwise
// it doubts, and it refuses only when every cited proof says that the claimed
// effect did not happen.

const (
	// The exchanges of one report that are read, and the requests of it whose
	// echoes are taken out of the answers.
	maxImpactRefs     = 64
	maxImpactBytes    = 4 << 20 // of their bodies together
	maxImpactPayloads = 48
	maxImpactPayload  = 4 << 10
	maxImpactTokens   = 32        // expressions, and markers, that are looked for
	maxImpactSplit    = 8         // exchanges whose pages are compared with each other
	maxImpactPages    = 512 << 10 // of their answers together
	maxImpactCompared = 8 << 20   // of all answers together, times their number
	maxImpactNotice   = 64 << 10  // of a text that can say that something is missing
)

// ImpactExchange is one exchange for ImpactShown, with the role it is cited in.
type ImpactExchange struct {
	Role string
	traffic.AccessExchange
}

// ImpactShown reports whether the exchanges prove the claimed class, so that no
// model has to look at them. Most classes and most effects cannot be proven in
// this way: that nothing speaks against a claim is not enough.
func ImpactShown(vulnClass, name string, cited []ImpactExchange) (class string, shown bool) {
	class, judge := impactClassOf(db.RecordFindingInput{VulnClass: vulnClass, Name: name})
	if judge == nil || len(cited) > maxImpactRefs {
		return class, false
	}
	exchanges, size := make([]citedExchange, 0, len(cited)), 0
	for _, x := range cited {
		if size += x.size(); size > maxImpactBytes || !impactReadable(x.AccessExchange) {
			return class, false
		}
		exchanges = append(exchanges, citedExchange{role: x.Role, AccessExchange: x.AccessExchange})
	}
	return class, judge(exchanges).shown
}

func (x ImpactExchange) size() int { return len(x.Body) + len(x.Answer.Body) }

// impactReadable reports an answer that is there as a whole. The messages of a
// stream are recorded apart from the exchange, whose body then looks empty.
func impactReadable(x traffic.AccessExchange) bool {
	contentType := strings.ToLower(citedExchange{AccessExchange: x}.header("Content-Type"))
	return x.Answer.Whole && x.Answer.Status != 0 && x.Answer.Status != 101 && !strings.HasPrefix(contentType, "text/event-stream")
}

func answerBytes(cited []citedExchange) (size int) {
	for _, x := range cited {
		size += len(x.Answer.Body)
	}
	return size
}

// costly reports answers that take seconds to compare each with each other.
func costly(cited []citedExchange) bool { return answerBytes(cited)*len(cited) > maxImpactCompared }

func (x citedExchange) succeeded() bool { return x.Answer.Status >= 200 && x.Answer.Status < 300 }

func (x citedExchange) toLogin() bool {
	u, err := url.Parse(x.header("Location"))
	return x.redirects() && err == nil && impactLoginPathRe.MatchString(u.Path)
}

func (x citedExchange) unauthorized() bool { return x.Answer.Status == 401 || x.Answer.Status == 403 }

// denies reports an answer that refuses or asks for a login.
func (x citedExchange) denies() bool {
	return x.unauthorized() || x.toLogin() || traffic.DeniesAccess(x.Answer.Body)
}

// blockPage reports a text like the one of a filter in front of the application.
func (x citedExchange) blockPage() bool {
	return traffic.ProbeBlocked(traffic.AccessAnswer{}, traffic.AccessAnswer{Body: x.Answer.Body})
}

// impactItem is a cited exchange with what its request sends and what its
// answer says apart from repeating the requests.
type impactItem struct {
	citedExchange
	proof    bool
	params   map[string]string // path, query and body
	head     map[string]string // headers and cookies
	segments int               // of the path
	text     string
	// saysNo reports a text that begins with something about a thing that is not
	// there or not allowed. It is read once.
	saysNo func() bool
}

// impactCase is a report as the judges read it.
type impactCase struct {
	items    []*impactItem
	complete bool // no limit cut a request value or left an echo in an answer
}

func newImpactCase(cited []citedExchange) *impactCase {
	c := &impactCase{complete: true}
	_, isProof := impactProofMask(cited)
	var params, head []string // the values that an answer could repeat
	for i, x := range cited {
		item := &impactItem{citedExchange: x, proof: isProof[i], params: map[string]string{}, head: map[string]string{}}
		values, complete := traffic.RequestValues(x.AccessExchange)
		c.complete = c.complete && complete
		for _, v := range values {
			into, payloads := item.params, &params
			if v.InHead() {
				into, payloads = item.head, &head
			}
			into[v.Place+" "+v.Name] = v.Value
			if v.Place == traffic.ProbeInPath {
				item.segments++
			}
			if len(v.Value) >= 6 && impactPayloadRe.MatchString(v.Value) && !slices.Contains(*payloads, v.Value) {
				*payloads = append(*payloads, v.Value)
			}
		}
		c.items = append(c.items, item)
	}
	fits := func(v string) bool { return len(v) <= maxImpactPayload }
	if len(params) > maxImpactPayloads || !every(params, fits) {
		c.complete = false
	}
	payloads := slices.DeleteFunc(append(params, head...), func(v string) bool { return !fits(v) })
	payloads = payloads[:min(len(payloads), maxImpactPayloads)]
	slices.SortStableFunc(payloads, func(a, b string) int { return len(b) - len(a) })
	for _, x := range c.items {
		x.text = traffic.PlainAnswer(x.Answer)
		for _, p := range payloads {
			x.text = traffic.RedactProbeSecret(x.text, p, "\n")
		}
		x.saysNo = sync.OnceValue(func() bool { return impactNoFileRe.MatchString(x.text[:min(len(x.text), maxImpactNotice)]) })
	}
	return c
}

// A value that is more than a word, a number or a name.
var impactPayloadRe = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

func (c *impactCase) proofs() []*impactItem {
	return slices.DeleteFunc(slices.Clone(c.items), func(x *impactItem) bool { return !x.proof })
}

func (c *impactCase) cites() []citedExchange {
	var out []citedExchange
	for _, x := range c.proofs() {
		out = append(out, x.citedExchange)
	}
	return out
}

func (c *impactCase) called() bool {
	return slices.ContainsFunc(c.items, func(x *impactItem) bool { return x.role != "baseline" && x.callbacks > 0 })
}

// values yields what the request sends, in a fixed order.
func (x *impactItem) values(yield func(string) bool) {
	for _, values := range []map[string]string{x.params, x.head} {
		for _, k := range slices.Sorted(maps.Keys(values)) {
			if !yield(values[k]) {
				return
			}
		}
	}
}

func (x *impactItem) anyValue(match func(value string) bool) bool {
	for v := range x.values {
		if match(v) {
			return true
		}
	}
	return false
}

func (c *impactCase) sends(re *regexp.Regexp) bool {
	return slices.ContainsFunc(c.items, func(x *impactItem) bool { return x.anyValue(re.MatchString) })
}

// sent reports whether a cited request holds the text in some form.
func (c *impactCase) sent(text string) bool {
	return slices.ContainsFunc(c.items, func(x *impactItem) bool {
		return strings.Contains(x.URL, text) || strings.Contains(string(x.Body), text) ||
			x.anyValue(func(v string) bool { return strings.Contains(v, text) })
	})
}

func (c *impactCase) inBaseline(match func(text string) bool) bool {
	return slices.ContainsFunc(c.items, func(x *impactItem) bool { return x.role == "baseline" && match(x.text) })
}

// Identity-bearing and response-selecting headers that must remain fixed across
// a baseline/proof comparison even when a request parameter differs.
var (
	impactIdentityHeaderRe      = regexp.MustCompile(`(?i)auth|token|session|cookie|key|secret|credential|jwt|csrf|xsrf|signature|user|account|principal|identity|role|tenant|org|impersonat`)
	impactResponseSelectHeaders = map[string]bool{
		"content-type":           true,
		"forwarded":              true,
		"if-match":               true,
		"if-modified-since":      true,
		"if-none-match":          true,
		"if-range":               true,
		"if-unmodified-since":    true,
		"origin":                 true,
		"range":                  true,
		"x-forwarded-for":        true,
		"x-forwarded-host":       true,
		"x-forwarded-prefix":     true,
		"x-forwarded-proto":      true,
		"x-http-method":          true,
		"x-http-method-override": true,
		"x-method-override":      true,
		"x-original-url":         true,
		"x-real-ip":              true,
		"x-requested-with":       true,
		"x-rewrite-url":          true,
	}
)

// impactStickyHead reports a head map key ("cookie ..." or "header ...") that
// carries identity or selects the response/route, and therefore must match even
// when a parameter differs.
func impactStickyHead(k, va, vb string) bool {
	if strings.HasPrefix(k, traffic.ProbeInCookie+" ") {
		return true
	}
	name, ok := strings.CutPrefix(k, traffic.ProbeInHeader+" ")
	if !ok {
		return false
	}
	if i := strings.LastIndexByte(name, '#'); i >= 0 && i+1 < len(name) {
		if _, err := strconv.Atoi(name[i+1:]); err == nil {
			name = name[:i]
		}
	}
	if impactResponseSelectHeaders[name] {
		return true
	}
	if name != "user-agent" && impactIdentityHeaderRe.MatchString(name) {
		return true
	}
	if (strings.Count(va, ".") >= 2 || strings.Count(vb, ".") >= 2) &&
		len(traffic.RequestJWTs(traffic.AccessExchange{Headers: []traffic.HARHeader{{Value: va}, {Value: vb}}})) > 0 {
		return true
	}
	return false
}

// hostOrigin returns the effective Host origin of the request, falling back to
// its URL origin when no Host header is present. Multiple conflicting Host
// headers yield a sentinel so pairs with ambiguous routing never match.
func (x *impactItem) hostOrigin() string {
	base := traffic.AccessOrigin(x.URL)
	scheme := ""
	if u, err := url.Parse(x.URL); err == nil {
		scheme = strings.ToLower(u.Scheme)
	}
	found := ""
	for _, h := range x.Headers {
		if !strings.EqualFold(strings.TrimSpace(h.Name), "Host") {
			continue
		}
		v := strings.TrimSpace(h.Value)
		cur := strings.ToLower(v)
		if scheme != "" {
			if origin := traffic.AccessOrigin(scheme + "://" + v); origin != "" {
				cur = origin
			}
		}
		if found != "" && found != cur {
			return "\x00multiple-host"
		}
		found = cur
	}
	if found == "" {
		return base
	}
	return found
}

// diff returns in how many values two requests differ, and that value in each
// when it is one. Identity-bearing and response-selecting headers always count,
// including additions and removals; unrelated metadata headers count only when
// everything else is equal and both requests send them, because a browser and a
// tool never send the same ones.
func (x *impactItem) diff(y *impactItem) (key, mine, theirs string, n int) {
	if x.Method != y.Method || traffic.AccessOrigin(x.URL) != traffic.AccessOrigin(y.URL) || x.hostOrigin() != y.hostOrigin() {
		return "", "", "", math.MaxInt
	}
	compare := func(a, b map[string]string, skip func(k string, inA, inB bool) bool) {
		keys := slices.AppendSeq(slices.Collect(maps.Keys(a)), maps.Keys(b))
		slices.Sort(keys)
		for _, k := range slices.Compact(keys) {
			va, inA := a[k]
			vb, inB := b[k]
			if (inA != inB || va != vb) && !skip(k, inA, inB) {
				key, mine, theirs = k, va, vb
				n++
			}
		}
	}
	otherPath := x.segments != y.segments
	if otherPath {
		key, mine, theirs, n = traffic.ProbeInPath, strings.TrimPrefix(x.path(), "/"), strings.TrimPrefix(y.path(), "/"), 1
	}
	compare(x.params, y.params, func(k string, _, _ bool) bool { return otherPath && strings.HasPrefix(k, traffic.ProbeInPath+" ") })
	// Compare identity-bearing and response-selecting headers even when a
	// parameter differs. Adding or removing one is never a single-value change.
	stickyPresenceDiff := false
	compare(x.head, y.head, func(k string, inA, inB bool) bool {
		if !impactStickyHead(k, x.head[k], y.head[k]) {
			return true
		}
		if inA != inB {
			stickyPresenceDiff = true
		}
		return false
	})
	if stickyPresenceDiff {
		return "", "", "", math.MaxInt
	}
	if n == 0 {
		compare(x.head, y.head, func(k string, inA, inB bool) bool {
			return !inA || !inB || impactStickyHead(k, x.head[k], y.head[k])
		})
	}
	return key, mine, theirs, n
}

// shownBy reports a proof with a sign of the effect that one value of its request
// asks for. A cited baseline has to be the same request up to this value, so that
// nothing else can be the reason.
func (c *impactCase) shownBy(sign func(x *impactItem) bool, asks func(p *impactItem, sent, original string) bool) bool {
	return c.complete && slices.ContainsFunc(c.proofs(), func(p *impactItem) bool {
		return sign(p) && slices.ContainsFunc(c.items, func(x *impactItem) bool {
			_, sent, original, n := p.diff(x)
			return x.role == "baseline" && n == 1 && asks(p, sent, original)
		})
	}) && !slices.ContainsFunc(c.items, func(x *impactItem) bool { return x.role == "baseline" && sign(x) })
}

// impactSign is a text that shows an effect. One of the needles is in every
// match: looking for them first keeps the large expressions off most pages.
type impactSign struct {
	re      *regexp.Regexp
	needles []string
}

func (s impactSign) in(text string) bool {
	return slices.ContainsFunc(s.needles, func(n string) bool { return strings.Contains(text, n) }) && s.re.MatchString(text)
}

// fresh reports whether a proof holds the sign, which no request sent and which
// no baseline shows.
func (c *impactCase) fresh(sign impactSign) bool {
	return slices.ContainsFunc(c.proofs(), func(p *impactItem) bool {
		return sign.in(p.text) && slices.ContainsFunc(sign.re.FindAllString(p.text, 8), func(m string) bool { return !c.sent(strings.TrimSpace(m)) })
	}) && !c.inBaseline(sign.in)
}

// fails reports whether a proof shows an error that no baseline shows.
func (c *impactCase) fails(in func(text string) bool) bool {
	return slices.ContainsFunc(c.proofs(), func(p *impactItem) bool { return in(p.text) }) && !c.inBaseline(in)
}

// sentExpression is a calculation in a request value. Its results tell that it
// was carried out; the weak ones are too short to tell.
type sentExpression struct {
	wrapped       string // with the template delimiters around it
	results, weak []string
	sure          bool // a page that only drops some characters does not give the result
}

var (
	impactArithmeticRe = regexp.MustCompile(`(\d+)\s*\\?([*+-])\s*(\d+)`)
	impactRepeatRe     = regexp.MustCompile(`(\d{1,2})\s*\*\s*(?:'([A-Za-z0-9]{1,16})'|"([A-Za-z0-9]{1,16})")`)
	impactConcatRe     = regexp.MustCompile(`['"]([A-Za-z0-9_]{2,32})['"]\s*(?:\|\||[+.~&]|\s)\s*['"]([A-Za-z0-9_]{2,32})['"]`)
	impactOpenRe       = regexp.MustCompile(`(?:\{\{-?|[$#*@]?\{|<%[=-]?|[@$]\(\(?)\s*$`)
	impactCloseRe      = regexp.MustCompile(`^\s*(?:-?\}\}|\}|%>|\)\)?)`)
	impactTemplateRe   = regexp.MustCompile(`\{\{|[$#*@]\{|<%|@\(|\{%|\[\[`)
)

func sentExpressions(value string) []sentExpression {
	var out []sentExpression
	add := func(from, to int, e sentExpression) {
		open, end := impactOpenRe.FindString(value[:from]), impactCloseRe.FindString(value[to:])
		if open != "" && end != "" {
			e.wrapped = value[from-len(open) : to+len(end)]
		}
		out = append(out, e)
	}
	for _, m := range impactArithmeticRe.FindAllStringSubmatchIndex(value, 16) {
		a, b, op := value[m[2]:m[3]], value[m[6]:m[7]], value[m[4]]
		before, after := strings.TrimRight(value[:m[0]], " "), strings.TrimLeft(value[m[1]:], " ")
		before = strings.TrimSuffix(strings.TrimSuffix(before, "{{-"), "<%-")
		// 2024-10-11, 3*4*5 and 1.5*22 are not one calculation of two numbers.
		if len(a) > 9 || len(b) > 9 || before != "" && strings.ContainsRune(".*/%^+-", rune(before[len(before)-1])) ||
			len(after) > 1 && strings.IndexByte(".*/%^+-", after[0]) >= 0 && (after[1] >= '0' && after[1] <= '9' || after[1] == '(') {
			continue
		}
		x, _ := strconv.ParseInt(a, 10, 64)
		y, _ := strconv.ParseInt(b, 10, 64)
		n, least := x*y, 1000
		switch op {
		case '+':
			n, least = x+y, 10000
		case '-':
			n, least = x-y, 10000
		}
		plain := strconv.FormatInt(n, 10)
		if n < int64(least) || len(a) < 2 || len(b) < 2 {
			add(m[0], m[1], sentExpression{weak: []string{plain}})
			continue
		}
		results := []string{plain}
		for _, sep := range []string{",", ".", " ", "'", "\xc2\xa0", "\xe2\x80\xaf", "\xe2\x80\x99"} {
			grouped := plain
			for i := len(plain) - 3; i > 0; i -= 3 {
				grouped = grouped[:i] + sep + grouped[i:]
			}
			results = append(results, grouped)
		}
		add(m[0], m[1], sentExpression{results: results, sure: true})
		if e := &out[len(out)-1]; op == '-' && e.wrapped == "" {
			*e = sentExpression{weak: results[:1]} // a range of prices or of ids looks the same
		}
	}
	for _, m := range impactRepeatRe.FindAllStringSubmatch(value, 4) {
		n, _ := strconv.Atoi(m[1])
		from := strings.Index(value, m[0])
		text := strings.Repeat(m[2]+m[3], n)
		weak := []string{}
		if y, err := strconv.ParseInt(m[2]+m[3], 10, 64); err == nil && len(m[2]+m[3]) <= 9 {
			weak = append(weak, strconv.FormatInt(int64(n)*y, 10))
		}
		if len(text) < 6 || n < 2 {
			add(from, from+len(m[0]), sentExpression{weak: append(weak, text)})
			continue
		}
		add(from, from+len(m[0]), sentExpression{results: []string{text}, weak: weak, sure: true})
	}
	for _, m := range impactConcatRe.FindAllStringSubmatch(value, 4) {
		if text := m[1] + m[2]; len(text) >= 6 {
			from := strings.Index(value, m[0])
			add(from, from+len(m[0]), sentExpression{results: []string{text}})
		}
	}
	return out
}

func (x *impactItem) expressions() []sentExpression {
	var out []sentExpression
	for v := range x.values {
		out = append(out, sentExpressions(v)...)
	}
	return out[:min(len(out), maxImpactTokens)]
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isWordByte(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// standsIn reports whether text holds s where no byte of the kind touches it.
func standsIn(text, s string, touches func(byte) bool) bool {
	for at := 0; s != ""; {
		i := strings.Index(text[at:], s)
		if i < 0 {
			return false
		}
		from := at + i
		to := from + len(s)
		if (from == 0 || !touches(text[from-1])) && (to == len(text) || !touches(text[to])) {
			return true
		}
		at = from + 1
	}
	return false
}

// computed reports whether a proof shows the result of an expression that any of
// the requests sent, which no request holds and no baseline shows.
func (c *impactCase) computed() bool {
	proofs, tried := c.proofs(), map[string]bool{}
	for _, x := range c.items {
		for _, e := range x.expressions() {
			if len(e.results) == 0 || tried[e.results[0]] || len(tried) == maxImpactTokens {
				continue
			}
			tried[e.results[0]] = true
			in := func(text string) bool {
				return slices.ContainsFunc(e.results, func(r string) bool { return standsIn(text, r, isDigit) })
			}
			if slices.ContainsFunc(proofs, func(p *impactItem) bool { return in(p.text) }) && !c.sent(e.results[0]) && !c.inBaseline(in) {
				return true
			}
		}
	}
	return false
}

// delaySplit reports whether the requests that ask for a delay took it: at
// least two of them against two others that differ from a proof in one value. One
// without a recorded time leaves no verdict (traffic.DelaySplit).
func (c *impactCase) delaySplit() bool {
	var group []*impactItem
	for _, x := range c.items {
		if slices.ContainsFunc(c.proofs(), func(p *impactItem) bool { _, _, _, n := p.diff(x); return n <= 1 }) {
			group = append(group, x)
		}
	}
	slices.SortStableFunc(group, func(a, b *impactItem) int { return cmp.Compare(a.DurationMs, b.DurationMs) })
	durations := make([]int64, len(group))
	for i, x := range group {
		durations[i] = x.DurationMs
	}
	for i := range group {
		if !traffic.DelaySplit(durations[:i], durations[i:]) {
			continue
		}
		return every(group[i:], func(slow *impactItem) bool {
			return slow.anyValue(impactDelayRe.MatchString) && every(group[:i], func(fast *impactItem) bool {
				_, _, _, n := slow.diff(fast)
				return n > 0 // the same request was fast, so the delay is not its own
			})
		})
	}
	return false
}

// asBaseline reports whether a proof that only adds a quote to the value of a
// baseline is answered exactly like it. Any other text, such as 2-1 for 1, can be
// the same value for a database.
func (c *impactCase) asBaseline(p *impactItem) bool {
	return slices.ContainsFunc(c.items, func(x *impactItem) bool {
		_, sent, original, n := p.diff(x)
		return x.role == "baseline" && n == 1 && (sent == original+"'" || sent == original+`"`) && traffic.SameAnswer(p.Answer, sent, x.Answer, original)
	})
}

// blocked reports a proof that a filter answered. A page that reads like the one
// of a filter by its own content does so in the baseline too.
func (c *impactCase) blocked(p *impactItem) bool {
	return !p.succeeded() && p.blockPage() && !slices.ContainsFunc(c.items, func(x *impactItem) bool {
		return x.role == "baseline" && x.succeeded() && x.blockPage()
	})
}

func every[T any](items []T, ok func(T) bool) bool {
	return !slices.ContainsFunc(items, func(x T) bool { return !ok(x) })
}

func onlyBaseline(what string) impactVerdict {
	return impactVerdict{doubt: what + " is claimed, and only a baseline exchange is cited."}
}

var (
	impactDelayRe        = regexp.MustCompile(`(?i)sleep|waitfor\s+delay|benchmark\s*\(|dbms_(?:pipe|lock|session)|randomblob|generate_series|\b(?:ping|timeout)[\s$]`)
	impactSQLRe          = regexp.MustCompile(`(?i)['"\x60\\;(]|--|/\*|\bunion\s+(?:all\s+)?select\b|\border\s+by\s+\d|\b(?:and|or|xor|having)\s[\s\S]*[=<>\d]`)
	impactSQLConditionRe = regexp.MustCompile(`(?i)(?:\b(?:and|or|xor|not|having|where|when|if|iif|case)\b|\|\||&&)[\s\S]*(?:[=<>]|\b(?:like|between|in|is|exists|rlike|regexp)\b|\d)`)
	impactSQLActsRe      = regexp.MustCompile(`(?i);\s*(?:insert|update|delete|exec|execute|create|drop|alter|copy|call|declare|select)\b|\b(?:load_file|(?:out|dump)file|utl_\w+|xp_\w+|dblink\w*|httpuritype)\b`)
	impactSQLVersionRe   = impactSign{regexp.MustCompile(`\d+\.\d+\.\d+[\w.-]*-MariaDB|PostgreSQL \d+(?:\.\d+)* on |Microsoft SQL Server \d{4}`), []string{"-MariaDB", "PostgreSQL ", "Microsoft SQL Server "}}
	impactAskVersionRe   = regexp.MustCompile(`(?i)version|@@`)
	impactSelectRe       = regexp.MustCompile(`(?i)\bselect\b|\w\(`)
	impactUnionRe        = regexp.MustCompile(`(?i)\bunion\b[\s\S]*\bselect\b`)
	impactLiteralRe      = regexp.MustCompile(`['"]([A-Za-z0-9_-]{6,64})['"]`)
	impactStatementRe    = regexp.MustCompile(`(?i)\b(?:select|with|insert|update|delete|show|explain)\b`)
)

func judgeSQLi(cited []citedExchange, quiet bool) impactVerdict {
	c := newImpactCase(cited)
	proofs := c.proofs()
	switch {
	case len(proofs) == 0:
		return onlyBaseline("SQL injection")
	case c.shownBy(func(x *impactItem) bool { return traffic.OpenQuoteErrorIn(x.text) }, func(p *impactItem, sent, original string) bool {
		// A page that is made to run statements, or that takes a condition of one,
		// reports the same error.
		return p.Answer.Status >= 500 && strings.ContainsAny(sent, `'"`) && !impactStatementRe.MatchString(sent) &&
			!strings.ContainsAny(original, `'"=<>`) && !traffic.BoundQuoteErrorIn(traffic.PlainAnswer(p.Answer), sent)
	}):
		return impactVerdict{shown: true}
	case c.called(), c.computed(), c.delaySplit(), c.markerShown(unionMarkers), c.changesQuery(),
		c.sends(impactAskVersionRe) && c.fresh(impactSQLVersionRe),
		c.fails(traffic.AnySQLErrorIn):
		return impactVerdict{}
	}
	if c.complete && !quiet && every(proofs, c.stopsQuery) {
		return impactVerdict{refuse: "SQL injection is claimed, but the target refused every request cited as proof, or answered it exactly like the baseline: " + impactStatuses(c.cites()) + "."}
	}
	return impactVerdict{doubt: "the cited exchanges do not show an injected query. Any of these does: a database error next to a baseline without it; a true and a false condition in the same parameter with a baseline that agrees with one of them; two delayed and two normal requests with their recorded times; or a value in the answer that the database computed."}
}

// stopsQuery reports an answer that says that the value was refused, or read as
// text.
func (c *impactCase) stopsQuery(p *impactItem) bool {
	switch {
	case p.anyValue(actsUnseen):
		return false
	case c.blocked(p):
		return true
	case p.anyValue(impactDelayRe.MatchString), p.anyValue(impactSQLConditionRe.MatchString), p.anyValue(impactSelectRe.MatchString):
		return false // no recorded time, half of a true/false pair, or a value of the database in the text of the refusal
	}
	return c.asBaseline(p) || p.unauthorized() && (p.empty() || traffic.DeniesAccess(p.Answer.Body)) && every(c.items, func(x *impactItem) bool {
		// Two refusals with another text can be the two answers of the query.
		_, sent, original, n := p.diff(x)
		return n != 1 || !x.unauthorized() || traffic.SameAnswer(p.Answer, sent, x.Answer, original)
	})
}

// actsUnseen reports a statement of its own, or one that calls out: it can work
// without a trace in the answer.
func actsUnseen(value string) bool {
	return impactSQLActsRe.MatchString(value) || strings.ContainsAny(value, `'"`) && (strings.Contains(value, ";") || callsOut(value))
}

// changesQuery reports SQL text in one value that changes the page like a part
// of a query, and not like another word to look for: with other SQL text in its
// place the page stays as it is (a true and a false condition, one quote and
// two), a login that was refused is accepted, or a UNION brings another page and
// its rows cannot be foreseen.
func (c *impactCase) changesQuery() bool {
	items, size := c.items[:0:0], 0
	for _, x := range c.items {
		if size += len(x.Answer.Body); size <= maxImpactPages && len(items) < maxImpactSplit {
			items = append(items, x)
		}
	}
	for _, x := range items {
		page, again := traffic.NewProbePage(x.Answer, "", ""), false
		agrees, differs := map[string]bool{}, map[string]string{}
		for _, y := range items {
			key, sent, original, n := y.diff(x)
			if y == x || n > 1 || n == 1 && !impactSQLRe.MatchString(sent) || traffic.ProbeBlocked(x.Answer, y.Answer) {
				continue
			}
			alike, known := traffic.AlikePages(traffic.NewProbePage(y.Answer, sent, original), page)
			switch {
			case !known:
			case n == 0:
				again = again || alike
			case alike:
				agrees[key] = true
			case x.denies() && !impactSQLRe.MatchString(original) && (y.succeeded() || y.redirects()) && !y.denies(),
				y.succeeded() && impactUnionRe.MatchString(sent) && len(unionMarkers(sent))+len(sentExpressions(sent)) == 0:
				return true
			default:
				differs[key] = original
			}
		}
		for key, own := range differs {
			// The same SQL text twice is not a normal page, but no chance either.
			if !x.unauthorized() && (agrees[key] || again && impactSQLRe.MatchString(own)) {
				return true
			}
		}
	}
	return false
}

// sentMarker is a word that a request makes the target print, with the word that
// asks for it.
type sentMarker struct{ command, marker string }

// unionMarkers returns the literals of a UNION SELECT.
func unionMarkers(value string) []sentMarker {
	var out []sentMarker
	if impactUnionRe.MatchString(value) {
		for _, m := range impactLiteralRe.FindAllStringSubmatch(value, maxImpactTokens) {
			out = append(out, sentMarker{command: "select", marker: m[1]})
		}
	}
	return out
}

func printedMarkers(value string) []sentMarker {
	var out []sentMarker
	for _, m := range impactPrintRe.FindAllStringSubmatch(value, maxImpactTokens) {
		out = append(out, sentMarker{command: strings.ToLower(m[1]), marker: m[2]})
	}
	return out
}

// markerShown reports whether a proof shows a marker of a request outside of a
// repetition of the request, and no baseline shows it. A page can also repeat it
// in a way of its own, so this proves nothing.
func (c *impactCase) markerShown(find func(value string) []sentMarker) bool {
	proofs, tried := c.proofs(), map[sentMarker]bool{}
	for _, x := range c.items {
		for v := range x.values {
			for _, m := range find(v) {
				if tried[m] || len(tried) == maxImpactTokens {
					continue
				}
				tried[m] = true
				if slices.ContainsFunc(proofs, func(p *impactItem) bool { return standsAlone(p.text, m) }) &&
					!c.inBaseline(func(text string) bool { return strings.Contains(text, m.marker) }) {
					return true
				}
			}
		}
	}
	return false
}

// standsAlone reports whether text holds the marker without the word that asks
// for it shortly before, which a page that repeats the request shows too.
func standsAlone(text string, m sentMarker) bool {
	for {
		before, after, found := strings.Cut(text, m.marker)
		if !found {
			return false
		}
		if !standsIn(strings.ToLower(before[max(0, len(before)-64):]), m.command, isWordByte) {
			return true
		}
		text = after
	}
}

// Objects of an engine or of its language, as a template prints them.
var impactEngineRe = impactSign{regexp.MustCompile(`<Config \{|<(?:class|module|built-in|bound method) |\bjava\.lang\.[A-Z]\w+`), []string{"<Config {", "<class ", "<module ", "<built-in ", "<bound method ", "java.lang."}}

func judgeSSTI(cited []citedExchange, quiet bool) impactVerdict {
	c := newImpactCase(cited)
	proofs := c.proofs()
	switch {
	case len(proofs) == 0:
		return onlyBaseline("template injection")
	case c.complete && len(cited) <= maxImpactSplit && answerBytes(cited) <= maxImpactPages && slices.ContainsFunc(proofs, c.rendered):
		return impactVerdict{shown: true}
	case c.called(), c.computed(), c.commandOutput(), c.fresh(impactEngineRe), c.fails(traffic.TemplateErrorIn):
		return impactVerdict{}
	}
	// The result can stand in another proof, on the page that shows it later.
	result := func(p *impactItem) bool {
		return slices.ContainsFunc(p.expressions(), func(e sentExpression) bool {
			return slices.ContainsFunc(slices.Concat(e.results, e.weak), func(r string) bool {
				return slices.ContainsFunc(proofs, func(x *impactItem) bool { return strings.Contains(x.text, r) })
			})
		})
	}
	if c.complete && !quiet && every(proofs, func(p *impactItem) bool { return p.literalTemplate() && !result(p) }) {
		return impactVerdict{refuse: "template injection is claimed, but every cited answer repeats the expression as it was sent and none holds its result: " + impactStatuses(c.cites()) + "."}
	}
	return impactVerdict{doubt: "no cited answer holds the result of an expression that its request sent, or only a short number, which a page can hold by chance. Send the product of two numbers of three or more digits and cite the answer that holds the result and not the expression."}
}

// rendered reports a proof that is the page of a baseline with the result of a
// template expression in the place of its value. A value without a letter is not
// enough: a calculator answers a number and a product alike. Nor is an interface
// that answers with data: it can be made to evaluate expressions.
func (c *impactCase) rendered(p *impactItem) bool {
	return p.shownAs() == shownAsPage && slices.ContainsFunc(c.items, func(x *impactItem) bool {
		_, sent, original, n := p.diff(x)
		return x.role == "baseline" && n == 1 && strings.ContainsFunc(original, unicode.IsLetter) &&
			slices.ContainsFunc(sentExpressions(sent), func(e sentExpression) bool {
				i := slices.IndexFunc(e.results, func(r string) bool { return strings.Contains(string(p.Answer.Body), r) })
				return i >= 0 && e.sure && impactTemplateRe.MatchString(e.wrapped) &&
					traffic.RenderedAnswer(p.Answer, sent, strings.Replace(sent, e.wrapped, e.results[i], 1), x.Answer, original)
			})
	})
}

// Digits of another script, in which a page can write a result.
var impactOtherDigitRe = regexp.MustCompile(`[^\P{Nd}0-9]`)

// literalTemplate reports a page that repeats every template expression of its
// request, each of them a plain calculation, as it was sent. An error can be the
// one of the engine, and what a request stores can be rendered later.
func (x *impactItem) literalTemplate() bool {
	if x.Method != "GET" || !x.succeeded() || impactOtherDigitRe.MatchString(x.text) {
		return false
	}
	plain := traffic.PlainAnswer(x.Answer)
	found := false
	for v := range x.values {
		rest := v
		for _, e := range sentExpressions(v) {
			if e.wrapped == "" {
				continue
			}
			// An engine can print a long result in another form, or cut it to 32 bits.
			if !strings.Contains(plain, e.wrapped) || len(e.results) > 0 && len(e.results[0]) > 9 {
				return false
			}
			found = true
			rest = strings.ReplaceAll(rest, e.wrapped, "")
		}
		if impactTemplateRe.MatchString(rest) {
			return false
		}
	}
	return found
}

var (
	impactCommandRe = impactSign{regexp.MustCompile(`uid=\d+(?:\([^)\s]{1,64}\))? gid=\d+|Linux \S{1,64} \d+\.\d+[^\n]{0,200}GNU/Linux|Microsoft Windows \[Version \d+\.|\bnt authority\\\w+|Volume Serial Number is|Windows IP Configuration` +
		`|(?m)^[d-]r[w-][x-][r-][w-][x-][r-][w-][x-]\S?\s+\d+\s|root:[^:\n]{0,128}:0:0:|PHP Version (?:</?[a-z][^>]*>)*\s*\d+\.\d+`), []string{"uid=", "GNU/Linux", "Microsoft Windows [", "nt authority\\", "Volume Serial", "Windows IP", "-r", "dr", "root:", "PHP Version"}}
	impactAccountRe    = impactSign{regexp.MustCompile(`(?m)^\W*(?:www-data|nobody|apache|nginx|root|daemon|tomcat|node|app|appuser|user|ubuntu|debian|ec2-user|postgres|mysql|redis|www|httpd|jenkins|git|nonroot|admin|service|iis apppool\\\w+)\W*$`), []string{"nobody", "apache", "nginx", "root", "daemon", "tomcat", "node", "app", "user", "ubuntu", "debian", "postgres", "mysql", "redis", "www", "jenkins", "git", "admin", "service", "http"}}
	impactAsksWhoamiRe = regexp.MustCompile(`(?i)whoami`)

	impactPrintRe = regexp.MustCompile(`(?i)\b(echo|printf|print|puts|write-output|write-host|println|console\.log)(?:\s|[('"\\+]|\$\{?IFS\}?(?:\$9)?)+([A-Za-z0-9_-]{6,64})`)
	// A value that prints one marker and does nothing else. The page can show the
	// output of another command alone, or that of the one that takes this output.
	impactOnlyPrintRe = regexp.MustCompile(`(?i)^[^a-z\x60$<>]*(?:echo|printf|print|puts|write-output|write-host|println|console\.log)(?:\s|[('"\\+]|\$\{?IFS\}?(?:\$9)?)+[a-z0-9_-]{6,64}[^a-z0-9\x60$<>|]*$`)
)

// commandOutput reports the output of a well-known command in a proof. An
// article about the command shows it too.
func (c *impactCase) commandOutput() bool {
	return c.fresh(impactCommandRe) || c.sends(impactAsksWhoamiRe) && c.fresh(impactAccountRe)
}

func judgeRCE(cited []citedExchange, quiet bool) impactVerdict {
	c := newImpactCase(cited)
	proofs := c.proofs()
	switch {
	case len(proofs) == 0:
		return onlyBaseline("code execution")
	case c.commandOutput(), c.called(), c.delaySplit(), c.markerShown(printedMarkers), c.computed():
		return impactVerdict{}
	}
	if c.complete && !quiet && every(proofs, (*impactItem).repeatsCommand) {
		return impactVerdict{refuse: "code execution is claimed, but the marker of the command stands in every cited answer only where the page repeats the command: " + impactStatuses(c.cites()) + "."}
	}
	return impactVerdict{doubt: "the cited exchanges do not show that a command ran. Cite an answer with its output, with a printed marker outside of the repeated command, or with a computed value; two delayed and two normal requests with their recorded times; or the request whose callback arrived."}
}

// repeatsCommand reports an answer in which the marker that its own request
// prints stands only inside the repeated command. A command that a request stores
// and a word without a digit, which can be the name of a constant, are not judged.
func (x *impactItem) repeatsCommand() bool {
	plain, rest := traffic.PlainAnswer(x.Answer), strings.ToLower(x.text)
	found := false
	for v := range x.values {
		for _, m := range printedMarkers(v) {
			if !strings.Contains(plain, m.marker) || strings.Contains(rest, strings.ToLower(m.marker)) ||
				!strings.ContainsAny(m.marker, "0123456789") || !impactOnlyPrintRe.MatchString(v) {
				return false
			}
			found = true
		}
	}
	return found && x.Method == "GET" && !x.anyValue(impactDelayRe.MatchString)
}

var (
	impactFileRe = impactSign{regexp.MustCompile(`root:[^:\n]{0,200}:(?:0:0|\d+:\d*:\d+):|cm9vdDp4OjA6MDpy|\[(?:boot loader|mci extensions)\]|; for 16-bit app support|<\?php\s|PD9waH|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----` +
		`|(?:PATH|HOME|HOSTNAME|PWD|USER)=[^\x00\n]{0,500}\x00|(?m)^(?:APP_KEY|DB_PASSWORD|SECRET_KEY|AWS_SECRET_ACCESS_KEY)=\S` +
		`|<web-app[\s>]|<system\.web>|<connectionStrings>|(?m)^127\.0\.0\.1\s+localhost|Linux version \d+\.\d+\.\d+|(?m)^(?:Tgid|PPid|VmRSS):\t`), []string{"root:", "cm9vdDp4", "[boot loader]", "[mci extensions]", "16-bit app", "<?php", "PD9waH", "PRIVATE KEY-----", "\x00", "APP_KEY=", "DB_PASSWORD=", "SECRET_KEY=", "SECRET_ACCESS_KEY=", "<web-app", "<system.web>", "<connectionStrings>", "127.0.0.1", "Linux version", "Tgid:", "PPid:", "VmRSS:"}}
	// The accounts of a Unix system and two start files of Windows, by their form
	// and by their names.
	impactWholeFileRe = regexp.MustCompile(`^\s*(?:root:[^:\n]*:0:0:[^\n]*\n[\w-]+:[^:\n]*:\d+:\d+:|; for 16-bit app support\s*\[|\[boot loader\]\s*timeout=)`)
	impactFileNameRe  = regexp.MustCompile(`(?i)passwd|(?:win|boot)\.ini`)
	impactOutsideRe   = regexp.MustCompile(`(?i)\.\.[/\\%]|\.\.$|%2e%2e|%2f|%5c|^/(?:etc|proc|sys|run|var|usr|opt|root|home|srv|app)/|^[a-z]:[\\/]|^\\\\|^(?:file|php|phar|zip|data|glob|jar|netdoc|compress\.\w+):`)
	impactNoFileRe    = regexp.MustCompile(`(?i)not found|no such file|does(?: not|n.t) exist|(?:cannot|can.t|could not|couldn.t|unable to|failed to) (?:be )?(?:find|found|open|read|load|locate)|(?:invalid|bad|illegal|missing) (?:file|path|request|parameter|name)|forbidden|access denied|permission denied|not allowed`)
	impactReachRe     = regexp.MustCompile(`(?i)failed to open stream|open_basedir|failed opening|permission denied|is a directory`)
	impactFileMagics  = []string{"\xca\xfe\xba\xbe", "\x7fELF"}
)

// file reports the content of a well-known file in a proof. The application can
// offer files of this kind itself.
func (c *impactCase) file() bool {
	return c.fresh(impactFileRe) || slices.ContainsFunc(c.proofs(), func(p *impactItem) bool {
		return slices.ContainsFunc(impactFileMagics, func(magic string) bool { return strings.HasPrefix(string(p.Answer.Body), magic) })
	})
}

// isFile reports an answer that is one of the well-known files itself, and not a
// page about it.
func (x *impactItem) isFile() bool { return impactWholeFileRe.Match(x.Answer.Body) }

// content reports an answer with something to read in it.
func (x *impactItem) content() bool {
	return x.succeeded() && !x.empty() && !x.saysNo() && !x.blockPage()
}

// noFile reports a refusal without a text of the application, which could hold the
// file as well.
func (x *impactItem) noFile() bool {
	return x.Answer.Status >= 400 && x.Answer.Status < 500 && (x.empty() || x.blockPage())
}

func judgeLFI(cited []citedExchange, quiet bool) impactVerdict {
	c := newImpactCase(cited)
	proofs := c.proofs()
	// missing looks for an exchange that asks the same for a path that is not there.
	missing := func(p *impactItem, ok func(x *impactItem, sent, original string) bool) bool {
		return slices.ContainsFunc(c.items, func(x *impactItem) bool {
			_, sent, original, n := p.diff(x)
			return !x.proof && n == 1 && (x.Answer.Status >= 400 || x.succeeded() && x.empty() || x.saysNo()) && ok(x, sent, original)
		})
	}
	switch {
	case len(proofs) == 0:
		return onlyBaseline("reading a file")
	case c.shownBy((*impactItem).isFile, func(_ *impactItem, sent, _ string) bool {
		// A page that is made to show the files of a system takes their plain paths.
		return strings.Contains(sent, "..") && impactFileNameRe.MatchString(sent)
	}):
		return impactVerdict{shown: true}
	case c.called(), c.file(), slices.ContainsFunc(proofs, func(p *impactItem) bool {
		return p.content() && missing(p, func(x *impactItem, sent, original string) bool {
			if !impactOutsideRe.MatchString(sent) {
				return false
			}
			if costly(cited) {
				return true
			}
			alike, known := traffic.AlikePages(traffic.NewProbePage(p.Answer, sent, original), traffic.NewProbePage(x.Answer, "", ""))
			return known && !alike
		})
	}):
		return impactVerdict{} // also for the content of an unknown file that a missing path does not have
	}
	if c.complete && !quiet && every(proofs, func(p *impactItem) bool {
		// A request that writes a file, or runs it, has nothing to show.
		if p.Method != "GET" || p.succeeded() && p.empty() || impactReachRe.MatchString(p.text) {
			return false
		}
		return p.noFile() && every(c.items, func(x *impactItem) bool {
			// Two refusals with another status tell which files are there.
			_, _, _, n := p.diff(x)
			return n != 1 || x.content() || x.Answer.Status == p.Answer.Status
		}) || missing(p, func(x *impactItem, sent, original string) bool {
			// docs/../a is the file a, whose text can speak of missing things.
			return (original == "" || !strings.HasSuffix(sent, original)) && traffic.SameAnswer(p.Answer, sent, x.Answer, original)
		})
	}) {
		return impactVerdict{refuse: "reading a file is claimed, but the target refused every request cited as proof, or answered it exactly like the request for a missing path: " + impactStatuses(c.cites()) + "."}
	}
	return impactVerdict{doubt: "the cited answers hold no content of a file that can be recognised. Cite as a baseline the same request for a path that does not exist, so that the two answers can be compared."}
}

// What the services of an internal network and of a cloud answer.
var impactInternalRe = impactSign{regexp.MustCompile(`"(?:AccessKeyId|SecretAccessKey)"\s*:|"access_token"\s*:\s*"ya29\.|\bami-id\b|\bcomputeMetadata\b|"azEnvironment"\s*:|SSH-2\.0-\S|redis_version:\d|-ERR (?:unknown command|wrong number of arguments)|"lucene_version"\s*:|"MinAPIVersion"\s*:|"kind"\s*:\s*"(?:PodList|APIVersions|NodeList|NamespaceList)"|STAT version \d`), []string{"AccessKey", "ya29.", "ami-id", "computeMetadata", "azEnvironment", "SSH-2.0-", "redis_version:", "-ERR ", "lucene_version", "MinAPIVersion", "\"kind\"", "STAT version"}}

var (
	impactAddressRe = regexp.MustCompile(`(?i)(?:[a-z][a-z0-9+.-]*:)?//[^\s"'<>]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b`)
	// The list of the metadata of a cloud machine, as the whole answer.
	impactMetadataRe = regexp.MustCompile(`^\s*ami-id\r?\n(?:[\w/-]+\r?\n?)+$`)
	// Addresses that nobody outside of the target's network can answer.
	impactInsideRe = regexp.MustCompile(`(?i)^(?:file:|(?:[a-z][a-z0-9+.-]*:)?//(?:localhost|[a-z0-9.-]+\.internal|(?:127|10|192\.168|169\.254|172\.(?:1[6-9]|2\d|3[01]))\.[\d.]+|0\.0\.0\.0|\[::1\])(?::\d*)?(?:[/?#]|$))`)
)

// asksInside reports a value that names an address inside, or a local file.
func asksInside(value string) bool {
	return slices.ContainsFunc(impactAddressRe.FindAllString(value, 32), impactInsideRe.MatchString)
}

// callsOut reports a value that names an address outside, whose callback may
// have arrived without a record.
func callsOut(value string) bool {
	return slices.ContainsFunc(impactAddressRe.FindAllString(value, 32), func(a string) bool { return !impactInsideRe.MatchString(a) })
}

// judgeSSRF never refuses: the status and the text of an answer can be those of
// the service inside that the target asked.
func judgeSSRF(cited []citedExchange, what string) impactVerdict {
	c := newImpactCase(cited)
	proofs := c.proofs()
	switch {
	case len(proofs) == 0:
		return onlyBaseline(what)
	case c.shownBy(func(x *impactItem) bool { return impactMetadataRe.Match(x.Answer.Body) || x.isFile() }, func(p *impactItem, sent, _ string) bool {
		return asksInside(sent) && (!p.isFile() || impactFileNameRe.MatchString(sent))
	}):
		return impactVerdict{shown: true}
	case c.called(), c.fresh(impactInternalRe), c.file(), slices.ContainsFunc(proofs, func(p *impactItem) bool {
		return p.content() && slices.ContainsFunc(c.items, func(x *impactItem) bool {
			_, sent, _, n := p.diff(x)
			return n == 1 && asksInside(sent) && (x.Answer.Status >= 400 || x.empty())
		})
	}):
		return impactVerdict{} // also for an address inside that answers where another value gets nothing
	}
	return impactVerdict{doubt: "the cited exchanges do not show that the server sent a request of its own. Cite the request whose callback arrived, or an answer with the content of an internal service or file next to a baseline without it."}
}

var impactPrivilegeRe = regexp.MustCompile(`(?i)privilege|permission|scope|role|admin`)

func judgeJWT(cited []citedExchange) impactVerdict {
	if costly(cited) {
		return impactVerdict{}
	}
	_, isProof := impactProofMask(cited)
	tokens := make([][]string, len(cited))
	denied := make([]func() bool, len(cited))
	for i, x := range cited {
		tokens[i] = traffic.RequestJWTs(x.AccessExchange)
		denied[i] = sync.OnceValue(func() bool { return x.deniedAgainst(cited) })
	}
	proofs, carried, refused := 0, 0, 0
	sameRoute := func(a, b citedExchange) bool {
		return a.Method == b.Method && traffic.AccessOrigin(a.URL) == traffic.AccessOrigin(b.URL) && a.path() == b.path()
	}
	for i, x := range cited {
		if !isProof[i] {
			continue
		}
		proofs++
		if len(tokens[i]) == 0 {
			continue
		}
		carried++
		// A token in the address or the body is the one of a link for a reset or a
		// confirmation, after which the application asks for a login.
		if x.redirects() && len(traffic.RequestJWTs(traffic.AccessExchange{URL: x.URL, Body: x.Body})) > 0 {
			continue
		}
		// A 403 can also say that the token is good and its role too low. So can a
		// refusal with another status or another login page than a control gets, or in
		// other words than another token gets: the user of the token is not known.
		passed := !denied[i]() || x.Answer.Status == 403 && impactPrivilegeRe.Match(x.Answer.Body)
		for j, y := range cited {
			passed = passed || y.role == "baseline" && sameRoute(x, y) && denied[j]() &&
				(y.Answer.Status != x.Answer.Status || y.header("Location") != x.header("Location") ||
					len(tokens[j]) > 0 && !traffic.SameAnswer(x.Answer, "", y.Answer, ""))
		}
		if !passed {
			refused++
		}
	}
	switch {
	case proofs == 0:
		return onlyBaseline("a forged token")
	case carried == 0:
		return impactVerdict{doubt: "a forged token is claimed, and no request cited as proof sends a JSON Web Token."}
	case refused == proofs:
		return impactVerdict{refuse: "a forged token is claimed, but the target refused every request that sends it: " + impactStatuses(impactProofs(cited)) + "."}
	}
	pages := make([]func() traffic.ProbePage, len(cited))
	for i, x := range cited {
		pages[i] = sync.OnceValue(func() traffic.ProbePage { return traffic.NewProbePage(x.Answer, "", "") })
	}
	opened, public := false, false
	for i, x := range cited {
		if !isProof[i] || len(tokens[i]) == 0 || !x.succeeded() || traffic.DeniesAccess(x.Answer.Body) {
			continue
		}
		for j, y := range cited {
			if i == j || !sameRoute(x, y) || slices.ContainsFunc(tokens[j], func(t string) bool { return slices.Contains(tokens[i], t) }) {
				continue
			}
			opened = opened || denied[j]()
			if len(tokens[j]) == 0 && !public {
				alike, known := traffic.AlikePages(pages[i](), pages[j]())
				public = known && alike
			}
		}
	}
	switch {
	case public:
		return impactVerdict{doubt: "the route gives the same answer without a token, so it may be public. Cite a route that refuses a request without a valid token."}
	case opened:
		return impactVerdict{} // who made the token, and whether it opened the route, is not visible here
	}
	return impactVerdict{doubt: "the cited exchanges hold no control. Cite the forged token being accepted, and as a baseline the same request with no token or a broken one being refused."}
}

func judgeRace(cited []citedExchange) impactVerdict {
	proofs := impactProofs(cited)
	if len(proofs) == 0 {
		return onlyBaseline("a race condition")
	}
	// The same request sent alone and refused.
	controlRefused := func(id string) bool {
		return slices.ContainsFunc(cited, func(x citedExchange) bool {
			return x.ID == id && slices.ContainsFunc(cited, func(y citedExchange) bool {
				return y.role == "baseline" && y.race == nil && refusedBySecond(y.Answer.Status) &&
					y.Method == x.Method && y.URL == x.URL && string(y.Body) == string(x.Body)
			})
		})
	}
	once := true
	for _, x := range proofs {
		if x.race != nil && x.race.wonTwice(x.ID, controlRefused) {
			return impactVerdict{}
		}
		once = once && x.race != nil && x.race == proofs[0].race && x.race.wonOnce()
	}
	if once {
		return impactVerdict{refuse: "a race condition is claimed, but the target accepted the repeated request only once in the whole cited batch: " + impactStatuses(proofs) + "."}
	}
	return impactVerdict{doubt: "the cited exchanges do not show that one state change happened more often than it may. Cite the accepted attempts of one RaceHTTP round, and as a baseline the same request being refused when it is repeated one after the other."}
}
