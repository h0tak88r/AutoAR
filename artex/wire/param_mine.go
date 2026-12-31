package wire

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/egress"
)

// This file finds parameters that the target reads although the request does not
// show them. It decides what goes out next and compares the answers.
// MineRequest.Send adds the parameters to the request, sends it and records it.

const (
	// MineMaxRequests bounds one run, calibration and confirmation included.
	MineMaxRequests = 16
	// MineMaxCandidates bounds the names of one run.
	MineMaxCandidates = 48

	mineGroup      = 16 // names in one request
	mineMaxBody    = 256 << 10
	mineMaxNewText = 160
)

// MineParam is one parameter to add to the request.
type MineParam struct {
	Name, Value string
	kind        string // what the value is: "" a random word, # a random number, / a random path, = as given
}

// MineAnswer is one answer, its body without transfer and content coding. Status
// 0 says that no complete answer came.
type MineAnswer struct {
	ExchangeID string
	Status     int
	Headers    []Header
	Body       []byte

	text string // of the redirect and the body, without what was sent and what changes by itself
}

// MineRequest is one search. An error of Send ends it, and its text is the reason.
type MineRequest struct {
	Candidates []MineParam // from MineCandidates
	Send       func(added []MineParam) (MineAnswer, error)
}

// MineHit is a parameter that changed the answer again when it was sent alone.
type MineHit struct {
	Param       string   `json:"param"`
	Value       string   `json:"value"`
	Changes     []string `json:"changes"`
	NewText     string   `json:"new_text,omitempty"`
	Status      int      `json:"status"`
	Location    string   `json:"location,omitempty"`
	ExchangeIDs []string `json:"exchange_ids"` // the first answer, then the one to it alone and the one to a random name
}

// MineResult is what a run found. A candidate that is in none of the lists was
// sent and made no difference that repeats.
type MineResult struct {
	Active         []MineHit `json:"active"`
	Unconfirmed    []string  `json:"unconfirmed,omitempty"` // an answer to it, or to a group with it, differed, and the run ended
	NotTested      []string  `json:"not_tested,omitempty"`
	BaselineStatus int       `json:"baseline_status"`
	BaselineIDs    []string  `json:"baseline_exchange_ids"` // twice unchanged, then with random names
	UnknownChanges bool      `json:"unknown_names_change_the_answer,omitempty"`
	RequestsSent   int       `json:"requests_sent"`
	Stopped        string    `json:"stopped,omitempty"`
}

// The names that are tried when none is given, with the kind of value that shows
// an effect best.
const (
	mineNames = "debug=true admin=true role id=# user_id=# redirect=/ next=/ url=/ callback format=json fields filter sort include expand " +
		"verbose=true test=true internal=true return_url=/ page=# limit=1 offset=# order q search lang version mode view action type file path " +
		"template user email account_id=# preview=true raw=true key source all=true"
	mineHeaderNames = "X-Debug=1 X-Debug-Mode=1 X-Admin=true X-Role X-User-Id=# X-User X-Username X-Remote-User X-Forwarded-User X-Account-Id=# " +
		"X-Tenant-Id=# X-Internal=true X-Internal-Request=true X-Test=1 X-Verbose=true X-Original-URL=/ X-Rewrite-URL=/ " +
		"X-Forwarded-For=127.0.0.1 X-Real-IP=127.0.0.1 X-Client-IP=127.0.0.1 X-Api-Version=# X-Env"
)

// MineCandidates reads names, each with an optional =value. A name without one
// gets a random value. Without names it returns the built-in list.
func MineCandidates(names []string, header bool) ([]MineParam, error) {
	builtIn := len(names) == 0
	if builtIn {
		names = strings.Fields(mineNames)
		if header {
			names = strings.Fields(mineHeaderNames)
		}
	}
	if len(names) > MineMaxCandidates {
		return nil, fmt.Errorf("give at most %d candidates, got %d", MineMaxCandidates, len(names))
	}
	out := make([]MineParam, 0, len(names))
	for i, entry := range names {
		name, value, given := strings.Cut(entry, "=")
		p := MineParam{Name: strings.TrimSpace(name), Value: value}
		switch {
		case p.Name == "" || len(p.Name) > 100 || len(value) > 200:
			return nil, fmt.Errorf("candidate %d has to be a name of 1 to 100 bytes, with an optional =value of at most 200", i)
		case slices.ContainsFunc(out, func(o MineParam) bool { return o.Name == p.Name || header && strings.EqualFold(o.Name, p.Name) }):
			return nil, fmt.Errorf("candidate %q is given twice", p.Name)
		case builtIn && (value == "#" || value == "/"):
			p.kind = value
		case given:
			p.kind = "="
		}
		out = append(out, p.fresh())
	}
	return out, nil
}

func mineWord() string {
	b := []byte("zq")
	for range 10 {
		b = append(b, byte('a'+rand.IntN(26)))
	}
	return string(b)
}

// fresh returns the parameter with a new value of its kind.
func (p MineParam) fresh() MineParam {
	switch p.kind {
	case "":
		p.Value = mineWord()
	case "#":
		p.Value = fmt.Sprint(9700000 + rand.IntN(100000))
	case "/":
		p.Value = "/" + mineWord()
	}
	return p
}

// control returns the parameter under a name that no target knows.
func (p MineParam) control() MineParam {
	p.Name = mineWord()
	return p.fresh()
}

// spec returns the candidate as MineCandidates expects it, keeping any fixed
// =value so retrying an unresolved entry preserves the original value.
func (p MineParam) spec() string {
	if p.kind == "=" {
		return p.Name + "=" + p.Value
	}
	return p.Name
}

type miner struct {
	MineRequest
	out     MineResult
	refs    []MineAnswer // to requests without a parameter that the target reads
	echo    int          // how often such an answer repeats one value
	later   []func()     // differing groups still to narrow, before sibling rechecks
	recheck []MineParam  // siblings from differing groups still to test without confirmed hits
}

// MineParams looks for the candidates that change the answer. Two unchanged
// requests and one with random names show what changes by itself and what any
// unknown name does. The names go out in groups, and a group that makes a
// difference is halved down to the name that makes it. A name counts when it does
// so again alone, right after a random name with the same kind of value did not.
func MineParams(req MineRequest) (MineResult, error) {
	m := &miner{MineRequest: req, out: MineResult{Active: []MineHit{}}}
	size, err := m.calibrate()
	if err != nil {
		return m.out, err
	}
	for params := range slices.Chunk(req.Candidates, size) {
		a, ok := m.send(params)
		if !ok {
			m.out.NotTested = append(m.out.NotTested, mineSpecsOf(params)...)
			continue
		}
		changes, differs := m.changes(a, params)
		switch {
		case differs && size == 1:
			m.narrow(params, a, changes)
		case differs: // every group is sent before one of them takes the other requests
			m.later = append(m.later, func() { m.narrow(params, a, changes) })
		}
	}
	for len(m.later) > 0 || len(m.recheck) > 0 {
		if len(m.later) > 0 {
			next := m.later[0]
			m.later = m.later[1:]
			next()
			continue
		}
		chunk := m.recheck[:min(len(m.recheck), size)]
		m.recheck = m.recheck[len(chunk):]
		m.probe(chunk)
	}
	return m.out, nil
}

// calibrate sends the requests that every answer is compared with, and returns
// how many names go into one request.
func (m *miner) calibrate() (int, error) {
	for range 2 {
		a, ok := m.send(nil)
		if !ok {
			reason := m.out.Stopped
			if reason == "" {
				reason = "incomplete_answer"
			}
			return 0, errors.New("the unchanged request got no complete answer: " + reason)
		}
		m.refs = append(m.refs, a)
		m.out.BaselineStatus = a.Status
		m.out.BaselineIDs = append(m.out.BaselineIDs, a.ExchangeID)
	}
	if first := m.refs[0].Status; first != m.out.BaselineStatus {
		return 0, fmt.Errorf("the unchanged request is answered differently every time: status %d, then %d", first, m.out.BaselineStatus)
	}
	// One value of each kind that the candidates have, under random names.
	makeControls := func() []MineParam {
		var controls []MineParam
		for _, p := range m.Candidates {
			same := func(o MineParam) bool { return o.kind == p.kind && (p.kind != "=" || o.Value == p.Value) }
			if len(controls) < mineGroup && !slices.ContainsFunc(controls, same) {
				controls = append(controls, p.control())
			}
		}
		return controls
	}
	var (
		controls []MineParam
		a        MineAnswer
		ok       bool
	)
	for range 2 {
		controls = makeControls()
		if a, ok = m.send(controls); ok || m.out.Stopped != "" {
			break
		}
	}
	if !ok {
		if m.out.Stopped != "" {
			return mineGroup, nil
		}
		return 0, errors.New("the random-name control got no complete answer: incomplete_answer")
	}
	m.out.BaselineIDs = append(m.out.BaselineIDs, a.ExchangeID)
	changes, _ := m.changes(a, controls)
	for key := range changes {
		// More text can be the names and values coming back. Anything else is
		// another page.
		if kind, _, _ := strings.Cut(key, " "); kind != "new" && kind != "more" && kind != "reflected" {
			m.out.UnknownChanges = true
		}
	}
	if !m.out.UnknownChanges {
		m.reference(a, controls)
		return mineGroup, nil
	}
	// That page is what a candidate has to differ from, and one unknown name in a
	// group would hide the others.
	m.refs = nil
	m.reference(a, controls)
	controls2 := makeControls()
	if a2, ok := m.send(controls2); ok {
		if a2.Status != m.refs[0].Status {
			return 0, fmt.Errorf("the random-name control is answered differently every time: status %d, then %d", m.refs[0].Status, a2.Status)
		}
		m.reference(a2, controls2)
	}
	return 1, nil
}

func (m *miner) reference(a MineAnswer, controls []MineParam) {
	m.refs = append(m.refs, a)
	for _, p := range controls {
		m.echo = max(m.echo, a.repeats(p))
	}
}

// send reports whether a complete answer came. Nothing more goes out once the run
// has stopped or its requests are used up.
func (m *miner) send(params []MineParam) (MineAnswer, bool) {
	if m.out.Stopped != "" || m.out.RequestsSent >= MineMaxRequests {
		return MineAnswer{}, false
	}
	m.out.RequestsSent++
	a, err := m.Send(params)
	if err != nil {
		m.out.Stopped = err.Error()
		return MineAnswer{}, false
	}
	h := http.Header{}
	for _, x := range a.Headers {
		h.Add(strings.TrimSpace(x.Name), x.Value)
	}
	// The headers of a bot check count under any status.
	if _, bot := egress.DetectBotCheckpoint(http.StatusForbidden, h, ""); bot || h.Get("X-Amzn-Waf-Action") != "" {
		m.out.Stopped = "bot_checkpoint"
	} else if egress.RateLimited(a.Status, h, a.Body) {
		m.out.Stopped = "rate_limit_or_bot_check"
	}
	a.Body = a.Body[:min(len(a.Body), mineMaxBody)]
	a.text = mineCutSent(h.Get("Location")+"\n"+string(a.Body), params)
	a.text = mineVaryingRe.ReplaceAllString(mineSentRe.ReplaceAllString(a.text, " "), " ")
	return a, a.Status != 0 && m.out.Stopped == ""
}

// probe sends a part of a group that made a difference.
func (m *miner) probe(params []MineParam) (differs, ok bool) {
	a, ok := m.send(params)
	if !ok {
		m.out.Unconfirmed = append(m.out.Unconfirmed, mineSpecsOf(params)...)
		return false, false
	}
	changes, differs := m.changes(a, params)
	if differs {
		m.narrow(params, a, changes)
	}
	return differs, true
}

// narrow looks for the names behind an answer that differs.
func (m *miner) narrow(params []MineParam, a MineAnswer, changes map[string]bool) {
	if len(params) == 1 {
		m.confirm(params[0], a, changes)
		return
	}
	// A value that comes back names its parameter.
	var rest []MineParam
	for _, p := range params {
		if key := "reflected " + p.Name; changes[key] {
			m.confirm(p, a, changes)
		} else {
			rest = append(rest, p)
		}
	}
	switch {
	case len(rest) == len(params):
		m.halve(params, a, changes)
	case len(rest) > 0:
		m.recheck = append(m.recheck, rest...)
	}
}

// halve looks for a name in a group of which one has to make a difference.
func (m *miner) halve(params []MineParam, a MineAnswer, changes map[string]bool) {
	if len(params) == 1 {
		m.confirm(params[0], a, changes)
		return
	}
	left, right := params[:len(params)/2], params[len(params)/2:]
	if differs, ok := m.probe(left); ok && !differs {
		m.halve(right, a, changes)
	} else {
		m.recheck = append(m.recheck, right...)
	}
}

// confirm sends a random name and then the candidate alone, both with a new value.
// What the candidate changes each time, and the random name does not, is its
// effect. The random name goes in between, so that a target which changed on the
// way does not look like one. Another number in the text is confirmed twice: a
// page can count or time itself and still show the same number a few times.
func (m *miner) confirm(p MineParam, first MineAnswer, changes map[string]bool) {
	changes = maps.Clone(changes)
	hit := MineHit{Param: p.Name, ExchangeIDs: []string{first.ExchangeID}}
	for round := 1; MineMaxRequests-m.out.RequestsSent >= 2; round++ {
		random, again := []MineParam{p.control()}, []MineParam{p.fresh()}
		control, ok := m.send(random)
		if !ok || control.Status != m.refs[0].Status {
			break
		}
		m.reference(control, random)
		answer, ok := m.send(again)
		if !ok {
			break
		}
		seen, _ := m.changes(answer, again)
		maps.DeleteFunc(changes, func(key string, _ bool) bool { return !seen[key] })
		if len(changes) == 0 {
			return
		}
		hit.ExchangeIDs = append(hit.ExchangeIDs, answer.ExchangeID, control.ExchangeID)
		if round == 1 && mineOnlyNumbers(changes) {
			continue
		}
		hit.Value, hit.Status = again[0].Value, answer.Status
		m.describe(&hit, changes, newMinePage(answer, again))
		m.out.Active = append(m.out.Active, hit)
		return
	}
	m.out.Unconfirmed = append(m.out.Unconfirmed, p.spec())
}

func mineOnlyNumbers(changes map[string]bool) bool {
	for key := range changes {
		if word, added := strings.CutPrefix(key, "new "); !added || !mineNumber(word) {
			return false
		}
	}
	return true
}

func (m *miner) describe(hit *MineHit, changes map[string]bool, page minePage) {
	before := newMinePage(m.refs[0], nil)
	text := false
	for _, key := range slices.Sorted(maps.Keys(changes)) {
		switch kind, name, _ := strings.Cut(key, " "); kind {
		case "status":
			hit.Changes = append(hit.Changes, fmt.Sprintf("status %d instead of %d", page.status, before.status))
		case "type":
			hit.Changes = append(hit.Changes, fmt.Sprintf("content type %q instead of %q", page.mime, before.mime))
		case "header":
			hit.Changes = append(hit.Changes, "new header "+name)
		case "without":
			hit.Changes = append(hit.Changes, "no header "+name)
		case "reflected":
			hit.Changes = append(hit.Changes, "the value comes back")
		default:
			text = true
		}
	}
	if text {
		hit.Changes = append(hit.Changes, "text")
	}
	var words []string
	for _, w := range page.order {
		if changes["new "+w] {
			words = append(words, w)
		}
	}
	hit.NewText = mineClip(strings.Join(words, " "))
	hit.Location = mineClip(page.location)
}

func mineClip(s string) string {
	if r := []rune(s); len(r) > mineMaxNewText {
		return string(r[:mineMaxNewText]) + "..."
	}
	return s
}

func mineSpecsOf(params []MineParam) []string {
	specs := make([]string, len(params))
	for i, p := range params {
		specs[i] = p.spec()
	}
	return specs
}

// repeats counts how often an answer holds a random value that was sent.
func (a MineAnswer) repeats(p MineParam) int {
	if p.kind == "=" {
		return 0
	}
	word := strings.TrimPrefix(p.Value, "/")
	n := strings.Count(strings.ToLower(string(a.Body)), word)
	for _, h := range a.Headers {
		n += strings.Count(strings.ToLower(h.Value), word)
	}
	return n
}

// minePage is what an answer says, without the names and values that were sent
// and without times, ids and long numbers.
type minePage struct {
	status   int
	mime     string
	location string
	headers  map[string]bool // names, and those of the cookies
	words    map[string]int  // of the redirect and the body, markup included
	order    []string
}

var (
	mineSentRe    = regexp.MustCompile(`(?i)(?:%2f|\\?/|&#x2f;|&#47;)?zq[a-z]{10}|\b97[0-9]{5}\b`)
	mineEqualsRe  = regexp.MustCompile(`=|%3[Dd]|&#0*61;|\\u003[Dd]`)
	mineVaryingRe = regexp.MustCompile(`(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|\b[0-9a-f]{16,}\b|\b[0-9]{9,}\b|[0-9]{1,4}(?:[-/:][0-9]{1,2}){2,}(?:\.[0-9]+)?`)
)

// mineNoise are headers that a cache or the transport adds and drops by itself.
var mineNoise = map[string]bool{
	"age": true, "alt-svc": true, "cf-cache-status": true, "cf-ray": true, "connection": true, "content-encoding": true, "content-length": true,
	"date": true, "etag": true, "expires": true, "keep-alive": true, "last-modified": true, "server-timing": true, "set-cookie": true,
	"transfer-encoding": true, "vary": true, "via": true, "x-cache": true, "x-cache-hits": true, "x-served-by": true, "x-timer": true,
}

func newMinePage(a MineAnswer, sent []MineParam) minePage {
	page := minePage{status: a.Status, headers: map[string]bool{}, words: map[string]int{}}
	for _, h := range a.Headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		switch name {
		case "location":
			page.location = h.Value
		case "content-type":
			page.mime, _, _ = strings.Cut(strings.ToLower(h.Value), ";")
		case "set-cookie":
			cookie, _, _ := strings.Cut(h.Value, "=")
			page.headers["cookie "+strings.TrimSpace(cookie)] = true
		}
		if !mineNoise[name] {
			page.headers[name] = true
		}
	}
	names := map[string]bool{}
	for _, p := range sent {
		names[strings.ToLower(p.Name)] = true
	}
	for _, w := range strings.FieldsFunc(mineCutSent(a.text, sent), mineSeparator) {
		if names[strings.ToLower(w)] {
			continue
		}
		if page.words[w]++; page.words[w] == 1 {
			page.order = append(page.order, w)
		}
	}
	return page
}

// mineCutSent takes the names that were sent out of a text where they stand
// before an equals sign, as in a link that repeats the query, with a value that was
// given. A name that is more than one word goes everywhere.
func mineCutSent(text string, sent []MineParam) string {
	var b strings.Builder
	end := 0 // of what is copied or cut
	for _, at := range mineEqualsRe.FindAllStringIndex(text, -1) {
		var p MineParam
		for _, q := range sent {
			if from := at[0] - len(q.Name); from >= end && len(q.Name) > len(p.Name) && strings.EqualFold(text[from:at[0]], q.Name) {
				p = q
			}
		}
		if p.Name == "" {
			continue
		}
		from := at[0] - len(p.Name)
		if from-3 >= end && (strings.EqualFold(text[from-3:from], "%26") || strings.EqualFold(text[from-3:from], "%3f")) {
			from -= 3
		}
		b.WriteString(text[end:from] + " ")
		end = at[1]
		if v := end + len(p.Value); p.kind == "=" && v <= len(text) && strings.EqualFold(text[end:v], p.Value) {
			end = v
		}
	}
	text = b.String() + text[end:]
	var whole []string
	for _, p := range sent {
		if strings.IndexFunc(p.Name, mineSeparator) >= 0 {
			whole = append(whole, regexp.QuoteMeta(p.Name))
		}
	}
	if len(whole) == 0 {
		return text
	}
	slices.SortFunc(whole, func(a, b string) int { return len(b) - len(a) })
	return regexp.MustCompile(`(?i)`+strings.Join(whole, "|")).ReplaceAllString(text, " ")
}

// mineNumber reports whether a word starts like a number.
func mineNumber(word string) bool { return word[0] >= '0' && word[0] <= '9' }

func mineSeparator(r rune) bool { return r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) }

// changes lists what an answer has and none of refs, or all of refs and not this
// answer. What differs among refs does not count. differs is false when there is
// no more new text than a page like this brings every time.
func (m *miner) changes(a MineAnswer, sent []MineParam) (changes map[string]bool, differs bool) {
	changes = map[string]bool{}
	got := newMinePage(a, sent)
	refs := make([]minePage, len(m.refs))
	for i, r := range m.refs {
		refs[i] = newMinePage(r, sent)
	}
	every := func(is func(minePage) bool) bool {
		return !slices.ContainsFunc(refs, func(r minePage) bool { return !is(r) })
	}
	usual := refs[0]
	if got.status != usual.status && every(func(r minePage) bool { return r.status == usual.status }) {
		changes["status"] = true
	}
	if got.mime != usual.mime && every(func(r minePage) bool { return r.mime == usual.mime }) {
		changes["type"] = true
	}
	for name := range got.headers {
		if every(func(r minePage) bool { return !r.headers[name] }) {
			changes["header "+name] = true
		}
	}
	for name := range usual.headers {
		if !got.headers[name] && every(func(r minePage) bool { return r.headers[name] }) {
			changes["without "+name] = true
		}
	}
	for word, n := range usual.words {
		if got.words[word] == n || mineNumber(word) || !every(func(r minePage) bool { return r.words[word] == n }) {
			continue
		}
		if got.words[word] < n {
			changes["less "+word] = true
		} else {
			changes["more "+word] = true
		}
	}
	for _, p := range sent {
		if a.repeats(p) > m.echo {
			changes["reflected "+p.Name] = true
		}
	}
	differs = len(changes) > 0

	// The first two references are answers to the same request, so what one of them
	// has alone is what a page like this brings every time.
	own := 0
	if len(refs) > 1 {
		for i := range 2 {
			n := 0
			for word := range refs[i].words {
				if refs[1-i].words[word] == 0 {
					n++
				}
			}
			own = max(own, n)
		}
	}
	added := 0
	for word := range got.words {
		if every(func(r minePage) bool { return r.words[word] == 0 }) {
			changes["new "+word] = true
			added++
		}
	}
	return changes, differs || added > own+own/2
}
