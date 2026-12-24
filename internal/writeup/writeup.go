// Package writeup writes the report of a finding the way a platform's triager needs it:
// a title with the impact, both CVSS versions, the test accounts, numbered steps and the
// captured requests and responses in full. Code builds the shape, the accounts and the
// requests, so none of that depends on an AI; the AI only writes the sentences around them
// and then checks the result with the skills in skills/.
//
// What belongs to AutoAR alone (evidence and traffic ids, hunt numbers, file paths, links)
// is kept next to a report, never in it: see internal.go.
//
// Passwords and tokens stand as {{secret-1}} in everything here. Vault has the values.
package writeup

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The kinds of a captured request, in the order a report shows them.
const (
	KindSetup    = "setup"    // makes what the bug needs, with its owner
	KindLogin    = "login"    // gets the session
	KindBefore   = "before"   // how it was before
	KindExploit  = "exploit"  // the bug
	KindReadback = "readback" // the owner, or the attacker, sees the effect
	KindControl  = "control"  // the same without the right: the boundary there should be
	KindCleanup  = "cleanup"
	KindOther    = "other"
)

var kinds = []string{KindSetup, KindLogin, KindBefore, KindExploit, KindReadback, KindControl, KindCleanup, KindOther}

var kindNames = map[string]string{KindSetup: "Setup", KindLogin: "Login", KindBefore: "Before", KindExploit: "Proof", KindReadback: "Verification",
	KindControl: "Control", KindCleanup: "Clean-up", KindOther: "Further request"}

// Kinds are the kinds of a captured request, in the order a report shows them.
func Kinds() []string { return slices.Clone(kinds) }

func IsKind(kind string) bool { return slices.Contains(kinds, kind) }

// Exchange is a captured request with its response.
type Exchange struct {
	Kind     string `json:"kind"`
	Shows    string `json:"shows,omitempty"` // what it proves, one sentence
	Method   string `json:"method"`
	URL      string `json:"url"`
	Status   int    `json:"status"`
	ReqHead  string `json:"req_head"`
	ReqBody  string `json:"req_body,omitempty"`
	RespHead string `json:"resp_head"`
	RespBody string `json:"resp_body,omitempty"`
	ReqSize  int64  `json:"req_size,omitempty"` // of the whole body, in bytes
	RespSize int64  `json:"resp_size,omitempty"`
	ReqCut   bool   `json:"req_cut,omitempty"` // the body here is only its beginning
	RespCut  bool   `json:"resp_cut,omitempty"`
	At       int64  `json:"at,omitempty"`  // when, in seconds since 1970
	Ref      string `json:"ref,omitempty"` // what AutoAR calls it; never in a report
	Skip     bool   `json:"skip,omitempty"`
}

// SignedIn tells whether the request carries a session or a key.
func (e Exchange) SignedIn() bool { return signInHeader.MatchString(e.ReqHead) }

// Account is a test account that a triager signs in with.
type Account struct {
	ID       int64  `json:"id"`
	Role     string `json:"role"` // attacker, victim, admin, user, other
	Login    string `json:"login"`
	Password string `json:"password,omitempty"`
	LoginURL string `json:"login_url,omitempty"`
	Note     string `json:"note,omitempty"`
	Mailbox  bool   `json:"mailbox,omitempty"` // its codes arrive in the operator's connected mailbox
}

// session is a header that signs captured requests in.
type session struct {
	header, value string
	used          []int // the requests with it, from 1
}

var signInHeader = regexp.MustCompile(`(?im)^(authorization|cookie|x-api-key|api-key|x-auth-token|x-access-token|x-session-token)[ \t]*:[ \t]*(\S.*?)[ \t\r]*$`)

// sessions are the different sign-ins of the requests that a report shows.
func sessions(list []Exchange) []session {
	var out []session
	for i, e := range list {
		if e.Skip {
			continue
		}
		for _, h := range signInHeader.FindAllStringSubmatch(e.ReqHead, -1) {
			at := slices.IndexFunc(out, func(s session) bool { return s.value == h[2] && strings.EqualFold(s.header, h[1]) })
			if at < 0 {
				out, at = append(out, session{header: h[1], value: h[2]}), len(out)
			}
			out[at].used = append(out[at].used, i+1)
		}
	}
	return out
}

// Left is an object that stays in the test accounts.
type Left struct {
	What    string `json:"what"`
	ID      string `json:"id"`
	Cleanup string `json:"cleanup,omitempty"`
}

// Draft is what the sentences of a report are made of.
type Draft struct {
	Title          string   `json:"title"`
	Class          string   `json:"class"`
	CWE            string   `json:"cwe"`
	Severity       string   `json:"severity"`
	SeverityReason string   `json:"severity_reason"`
	PolicyQuote    string   `json:"policy_quote"`
	CVSS40         string   `json:"cvss40"`
	CVSS31         string   `json:"cvss31"`
	Affected       []string `json:"affected"`
	Description    string   `json:"description"`
	Impact         string   `json:"impact"`
	NotShown       string   `json:"not_shown"`
	Setup          string   `json:"setup"`
	Left           []Left   `json:"left_in_place"`
	Steps          []string `json:"steps"`
	Recommendation string   `json:"recommendation"`
	StepsText      string   `json:"steps_text,omitempty"`  // steps as Markdown, when no AI wrote them one by one
	WhyChanged     string   `json:"why_changed,omitempty"` // for the tester, never in the report
}

// Material is everything a report is made from.
type Material struct {
	Exchanges []Exchange `json:"exchanges,omitempty"`
	Accounts  []Account  `json:"accounts,omitempty"`
	// Whose session it is, and until when it is valid, by the {{secret-1}} in it.
	Owners  map[string]int64 `json:"owners,omitempty"`
	Expires map[string]int64 `json:"expires,omitempty"`
}

func (m Material) owner(s session) int64 {
	for _, ref := range secretRef.FindAllString(s.value, -1) {
		if id := m.Owners[ref]; id > 0 {
			return id
		}
	}
	return 0
}

const (
	headingMax = 240
	// A body of this size is shown whole. Of a longer one the report has the beginning.
	wholeBody   = 10 << 10
	reportLimit = 360_000
)

// Order sorts the requests as a report shows them, and numbers go by this order.
func Order(list []Exchange) []Exchange {
	out := slices.Clone(list)
	for i := range out {
		if !slices.Contains(kinds, out[i].Kind) {
			out[i].Kind = KindOther
		}
	}
	slices.SortStableFunc(out, func(a, b Exchange) int {
		if a.Skip != b.Skip {
			if a.Skip {
				return 1
			}
			return -1
		}
		return slices.Index(kinds, a.Kind) - slices.Index(kinds, b.Kind)
	})
	return out
}

// Labels are the names of the requests in a report: "Proof 1", "Control 2".
func Labels(list []Exchange) []string {
	count := map[string]int{}
	out := make([]string, len(list))
	for i, e := range list {
		if e.Skip {
			continue
		}
		name := kindNames[e.Kind]
		if name == "" {
			name = kindNames[KindOther]
		}
		count[name]++
		out[i] = name + " " + strconv.Itoa(count[name])
	}
	return out
}

var requestRef = regexp.MustCompile(`\{\{request-(\d+)\}\}`)

// withLabels puts the names of the requests in for {{request-1}}. One that is not there goes.
func withLabels(text string, labels []string) string {
	text = requestRef.ReplaceAllStringFunc(text, func(ref string) string {
		n, _ := strconv.Atoi(requestRef.FindStringSubmatch(ref)[1])
		if n < 1 || n > len(labels) {
			return ""
		}
		return labels[n-1]
	})
	return strings.NewReplacer(" ()", "", "( ", "(", " )", ")").Replace(text)
}

var (
	readFence    = regexp.MustCompile("^[ \\t]*(`{3,}|~{3,})")
	readRequest  = regexp.MustCompile(`^([A-Z]{3,10}) (https?://\S+|/\S*)(?:[ \t]+HTTP/[\d.]+)?[ \t]*$`)
	readResponse = regexp.MustCompile(`^HTTP(?:/[\d.]+)?[ \t]+(\d{3})\b`)
	readHost     = regexp.MustCompile(`(?im)^host:[ \t]*(\S+)`)
	saysControl  = regexp.MustCompile(`(?i)\b(?:control|negative|unauthenticated|without|denied|refused|rejected|forbidden)\b`)
)

// eachFence gives fn every code block of a report, with the last line of text before it.
func eachFence(report string, fn func(before, block string)) {
	var block []string
	before, fence := "", ""
	for _, line := range strings.Split(strings.ReplaceAll(report, "\r\n", "\n"), "\n") {
		switch m := readFence.FindStringSubmatch(line); {
		case fence == "" && m != nil:
			fence, block = m[1], nil
		case fence != "" && m != nil && strings.HasPrefix(m[1], fence) && strings.Trim(line, " \t`~") == "":
			fn(before, strings.Join(block, "\n"))
			fence = ""
		case fence != "":
			block = append(block, line)
		case strings.HasPrefix(line, "#") || !strings.HasPrefix(before, "#") && strings.TrimSpace(line) != "":
			before = line // a heading says it best
		}
	}
}

// ReadExchanges are the raw requests with their responses that stand in a report, whoever
// wrote it. Their kind is what the heading above calls them.
func ReadExchanges(report string) []Exchange {
	var out []Exchange
	add := func(before, block string) {
		first, _, _ := strings.Cut(strings.TrimLeft(block, "\n"), "\n")
		head, body, _ := strings.Cut(strings.TrimLeft(block, "\n"), "\n\n")
		if m := readResponse.FindStringSubmatch(first); m != nil {
			if n := len(out) - 1; n >= 0 && out[n].RespHead == "" {
				out[n].RespHead, out[n].RespBody = head, body
				out[n].Status, _ = strconv.Atoi(m[1])
			}
			return
		}
		m := readRequest.FindStringSubmatch(first)
		if m == nil {
			return
		}
		e := Exchange{Method: m[1], URL: m[2], ReqHead: head, ReqBody: body}
		if host := readHost.FindStringSubmatch(head); host != nil && strings.HasPrefix(e.URL, "/") {
			e.URL = "https://" + host[1] + e.URL
		}
		title := strings.Trim(before, "# *")
		for kind, name := range kindNames {
			if strings.HasPrefix(strings.ToLower(title), strings.ToLower(name)) {
				e.Kind = kind
			}
		}
		if e.Kind == "" && saysControl.MatchString(title) {
			e.Kind = KindControl
		}
		out = append(out, e)
	}
	eachFence(report, func(before, block string) {
		lines := strings.Split(block, "\n")
		for i, line := range lines { // both in one block
			if i > 0 && readResponse.MatchString(line) && readRequest.MatchString(lines[0]) {
				add(before, strings.TrimRight(strings.Join(lines[:i], "\n"), "\n"))
				add(before, strings.Join(lines[i:], "\n"))
				return
			}
		}
		add(before, block)
	})
	for i := range out {
		if e := &out[i]; e.Kind == "" {
			if e.Kind = KindExploit; e.Status == 401 || e.Status == 403 || e.Status == 404 {
				e.Kind = KindControl
			}
		}
	}
	return out
}

// withoutResponses is a report without what the application answered.
func withoutResponses(report string) string {
	eachFence(report, func(_, block string) {
		if at := regexp.MustCompile(`(?m)^HTTP(?:/[\d.]+)?[ \t]+\d{3}\b`).FindStringIndex(block); at != nil {
			report = strings.Replace(report, block[at[0]:], "", 1)
		}
	})
	return report
}

// Compose writes the report. The exchanges must be in the order of Order.
func Compose(d Draft, m Material) string {
	labels := Labels(m.Exchanges)
	say := func(s string) string { return strings.TrimSpace(StripInternal(withLabels(s, labels))) }
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	line("# %s\n", firstOf(oneLine(say(d.Title)), "Untitled finding"))
	line("%s", severityLine(d))
	if at := affected(d, m.Exchanges); len(at) > 0 {
		line("**Affected:** %s", strings.Join(at, " · "))
	}

	line("\n### Description\n\n%s", firstOf(say(d.Description), missing))
	impact := say(d.Impact)
	if not := say(d.NotShown); not != "" {
		impact = strings.TrimSpace(impact + " " + not)
	}
	line("\n### Impact\n\n%s", firstOf(impact, missing))
	if why := say(d.SeverityReason); why != "" {
		line("\n**Severity:** %s", why)
		if q := oneLine(d.PolicyQuote); q != "" {
			line("\n> Program policy: %s", q)
		}
	}

	line("\n### Preconditions & testing accounts\n")
	b.WriteString(preconditions(d, m, labels, say))

	line("\n### Evidence\n")
	b.WriteString(evidenceList(m.Exchanges, labels, say))

	line("\n### Proof of concept\n")
	switch {
	case len(d.Steps) > 0:
		n := 0
		for _, s := range d.Steps {
			s = strings.TrimSpace(stepNumber.ReplaceAllString(say(s), ""))
			if s == "" {
				continue
			}
			n++
			// What follows the first line belongs to the step: its code too.
			line("%d. %s", n, strings.ReplaceAll(s, "\n", "\n   "))
		}
	default:
		line("%s", firstOf(say(d.StepsText), missing))
	}

	if fix := say(d.Recommendation); fix != "" {
		line("\n### Recommendation\n\n%s", fix)
	}

	if captured := capturedEvidence(m.Exchanges, labels, say, reportLimit-b.Len()); captured != "" {
		line("\n### Captured evidence\n")
		b.WriteString(captured)
	}
	return strings.TrimSpace(b.String()) + "\n"
}

// missing stands for a part that nobody wrote yet. The gate finds it.
const missing = "_Not written yet._"

var stepNumber = regexp.MustCompile(`^\s*(?:\d{1,2}[.)]|[-*])\s+`)

func severityLine(d Draft) string {
	parts := []string{"**Severity:** " + firstOf(title(d.Severity), "not set")}
	if cwe := cweID(d.CWE); cwe != "" {
		parts = append(parts, "**CWE:** "+cwe)
	}
	for _, v := range []struct{ name, vector string }{{"CVSS 4.0", d.CVSS40}, {"CVSS 3.1", d.CVSS31}} {
		if s, err := ParseCVSS(v.vector); err == nil {
			parts = append(parts, fmt.Sprintf("**%s:** %.1f %s (%s)", v.name, s.Score, s.Rating, s.Vector))
		}
	}
	return strings.Join(parts, " · ")
}

func affected(d Draft, list []Exchange) []string {
	var out []string
	add := func(s string) {
		if s = oneLine(StripInternal(s)); s != "" && !slices.Contains(out, s) && len(out) < 8 {
			out = append(out, s)
		}
	}
	for _, s := range d.Affected {
		add(s)
	}
	if len(out) == 0 {
		for _, e := range list {
			if e.Kind == KindExploit && !e.Skip {
				add(strings.TrimSpace(e.Method + " " + withoutQuery(e.URL)))
			}
		}
	}
	return out
}

func preconditions(d Draft, m Material, labels []string, say func(string) string) string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	all := sessions(m.Exchanges)
	signIn := func(s session) string {
		var names []string
		for _, n := range s.used {
			names = append(names, labels[n-1])
		}
		text := code(s.header+": "+s.value) + " (" + strings.Join(names, ", ") + ")"
		for _, ref := range secretRef.FindAllString(s.value, -1) {
			if at := m.Expires[ref]; at > 0 {
				text += ", valid until " + when(at)
				break
			}
		}
		return text
	}
	if len(m.Accounts) == 0 && len(all) == 0 {
		line("- No authentication required.")
	}
	for _, a := range m.Accounts {
		name := map[string]string{"attacker": "Attacker account", "victim": "Victim account", "admin": "Admin account"}[a.Role]
		if len(m.Accounts) == 1 || a.Role == "victim" && slices.ContainsFunc(all, func(s session) bool {
			return m.owner(s) == a.ID && slices.ContainsFunc(s.used, func(n int) bool { return m.Exchanges[n-1].Kind == KindExploit })
		}) {
			name = "" // it is on both sides
		}
		line("- **%s**", firstOf(name, "Test account"))
		line("  - Login: %s", code(a.Login))
		if a.Password != "" {
			line("  - Password: %s", code(a.Password))
		}
		if a.LoginURL != "" {
			line("  - Login URL: %s", a.LoginURL)
		}
		if note := AccountNote(a.Note); note != "" {
			line("  - Role and ids: %s", note)
		}
		if a.Mailbox {
			line("  - Sign-in codes go to this mailbox; ask me for a fresh one.")
		}
		for _, s := range all {
			if m.owner(s) == a.ID {
				line("  - Used in the requests: %s", signIn(s))
			}
		}
	}
	for _, s := range all {
		if id := m.owner(s); !slices.ContainsFunc(m.Accounts, func(a Account) bool { return a.ID == id }) {
			line("- Used in the requests: %s", signIn(s))
		}
	}
	if from, to := captured(m.Exchanges); from > 0 {
		if when(from) == when(to) {
			line("- Tested on %s.", when(from))
		} else {
			line("- Tested between %s and %s.", when(from), when(to))
		}
	}
	if s := say(d.Setup); s != "" {
		line("- How the test state was made: %s", oneLine(s))
	}
	if len(d.Left) > 0 {
		line("- Left in place in the test accounts, so that you can check it:")
		for _, l := range d.Left {
			text := strings.TrimRight(oneLine(say(l.What)), ". ")
			switch {
			case l.ID == "" || strings.Contains(text, l.ID):
			case text == "":
				text = code(l.ID)
			default:
				text = code(l.ID) + ": " + text
			}
			if c := oneLine(say(l.Cleanup)); c != "" {
				text += ". To remove it after triage: " + c
			}
			line("  - %s", text)
		}
	}
	return b.String()
}

func evidenceList(list []Exchange, labels []string, say func(string) string) string {
	var b strings.Builder
	for i, e := range list {
		if labels[i] == "" {
			continue
		}
		fmt.Fprintf(&b, "- **%s**: %s → %s", labels[i], code(e.Method+" "+clip(pathOf(e.URL), 160)), statusOf(e))
		if s := oneLine(say(e.Shows)); s != "" {
			b.WriteString(". " + strings.TrimSuffix(s, "."))
		}
		b.WriteString(".\n")
	}
	if b.Len() == 0 {
		return "No request was captured for this finding.\n"
	}
	b.WriteString("\nThe full requests and responses are under Captured evidence.\n")
	return b.String()
}

func capturedEvidence(list []Exchange, labels []string, say func(string) string, room int) string {
	limit, request := wholeBody, func(e Exchange, _ int) int { return len(e.ReqBody) }
	for size := 0; ; limit /= 2 {
		size = 0
		for _, e := range list {
			if !e.Skip {
				size += 700 + len(e.ReqHead) + len(e.RespHead) + min(len(e.ReqBody), request(e, limit)) + min(len(e.RespBody), bodyLimit(e, limit))
			}
		}
		if size < room || limit <= 256 {
			break
		}
		if limit <= 1<<10 {
			request = bodyLimit // very long requests, only now
		}
	}
	var b strings.Builder
	for i, e := range list {
		if labels[i] == "" {
			continue
		}
		fmt.Fprintf(&b, "#### %s: %s → %s\n\n", labels[i], clip(strings.TrimSpace(e.Method+" "+e.URL), headingMax), statusOf(e))
		if s := say(e.Shows); s != "" {
			b.WriteString(s + "\n\n")
		}
		b.WriteString(httpBlock(e.ReqHead, e.ReqBody, e.ReqSize, e.ReqCut, request(e, limit)))
		b.WriteString("\n")
		if e.RespHead == "" && e.RespBody == "" {
			b.WriteString("No response was captured.\n\n")
			continue
		}
		b.WriteString(httpBlock(statusLine(e.RespHead), e.RespBody, e.RespSize, e.RespCut, bodyLimit(e, limit)))
		b.WriteString("\n")
	}
	return b.String()
}

var bareStatus = regexp.MustCompile(`^HTTP (\d{3})[ \t]*(?:\r?\n|$)`)

// statusLine writes "HTTP 200", as the hunts' recorder has it, the way it is on the wire.
func statusLine(head string) string {
	m := bareStatus.FindStringSubmatch(head)
	if m == nil {
		return head
	}
	code, _ := strconv.Atoi(m[1])
	return strings.TrimSpace("HTTP/1.1 "+m[1]+" "+http.StatusText(code)) + "\n" + head[len(m[0]):]
}

// bodyLimit gives the requests that prove the bug twice the room of the others.
func bodyLimit(e Exchange, limit int) int {
	if e.Kind == KindExploit || e.Kind == KindReadback {
		return 2 * limit
	}
	return limit
}

// httpBlock is one side of an exchange as a code block. What is left out is said, with the
// size of the whole.
func httpBlock(head, body string, size int64, cut bool, limit int) string {
	text := strings.TrimRight(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	body = strings.ReplaceAll(body, "\r\n", "\n")
	if len(body) > limit {
		body, cut = cutText(body, limit), true
	}
	if size < int64(len(body)) && !cut {
		size = int64(len(body))
	}
	if strings.TrimSpace(body) != "" {
		text += "\n\n" + strings.TrimRight(body, "\n")
	}
	if cut {
		text += fmt.Sprintf("\n... (truncated, %d bytes total)", size)
	}
	fence := "```"
	for strings.Contains(text, fence) {
		fence += "`"
	}
	return fence + "http\n" + text + "\n" + fence + "\n"
}

// cutText cuts to at most n bytes, never inside a character or a {{secret-1}}.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	s = s[:n]
	if at := strings.LastIndex(s, "{{"); at >= 0 && !strings.Contains(s[at:], "}}") && n-at < 20 {
		s = s[:at]
	}
	return s
}

func captured(list []Exchange) (from, to int64) {
	for _, e := range list {
		if e.Skip || e.At <= 0 {
			continue
		}
		if from == 0 || e.At < from {
			from = e.At
		}
		to = max(to, e.At)
	}
	return from, to
}

func when(at int64) string { return time.Unix(at, 0).UTC().Format("2006-01-02 15:04 UTC") }

func statusOf(e Exchange) string {
	if e.Status == 0 {
		return "no response"
	}
	return strconv.Itoa(e.Status)
}

func pathOf(at string) string {
	u, err := url.Parse(at)
	if err != nil || u.Host == "" {
		return at
	}
	return u.RequestURI()
}

func withoutQuery(at string) string {
	at, _, _ = strings.Cut(at, "?")
	return at
}

// code sets text as code, also when it holds a backtick itself.
func code(s string) string {
	s = oneLine(s)
	if !strings.Contains(s, "`") {
		return "`" + s + "`"
	}
	return "`` " + s + " ``"
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func title(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func firstOf(list ...string) string {
	for _, s := range list {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

var cweNumber = regexp.MustCompile(`(?i)\b(?:cwe[- ]?)?(\d{1,5})\b`)

func cweID(s string) string {
	if m := cweNumber.FindStringSubmatch(s); m != nil {
		return "CWE-" + m[1]
	}
	return ""
}

var (
	readTitle    = regexp.MustCompile(`(?m)^#[ \t]+(.+?)[ \t]*$`)
	readSeverity = regexp.MustCompile(`(?i)\*{0,2}severity:?\*{0,2}:?[ \t]*\**(critical|high|medium|low|info)`)
	readVector   = regexp.MustCompile(`CVSS:(3\.1|4\.0)/[A-Za-z:/]+`)
	readReason   = regexp.MustCompile(`(?im)^[ \t>*_-]*severity(?: rationale| reason| justification)?[ \t*_]*:[ \t*_]*(.{25,})$|^#{1,6}[ \t]+severity\b.*\n+([^#\n].{24,})$`)
	readQuote    = regexp.MustCompile(`(?m)^> Program policy: (.+)$`)
)

// ReadDraft takes over what a person changed in the text of a report: its title, severity
// and vectors.
func ReadDraft(report string, d Draft) Draft {
	if m := readTitle.FindStringSubmatch(report); m != nil {
		d.Title = m[1]
	}
	head, _, _ := strings.Cut(report, "\n### Description")
	if m := readSeverity.FindStringSubmatch(head); m != nil {
		d.Severity = strings.ToLower(m[1])
	}
	for _, m := range readVector.FindAllStringSubmatch(head, -1) {
		if m[1] == "4.0" {
			d.CVSS40 = strings.TrimRight(m[0], "/")
		} else {
			d.CVSS31 = strings.TrimRight(m[0], "/")
		}
	}
	d.SeverityReason, d.PolicyQuote = "", ""
	eachProse(report, func(s string) string {
		for _, m := range readReason.FindAllStringSubmatch(s, -1) {
			if why := m[1] + m[2]; !strings.Contains(why, "CVSS") && !strings.Contains(why, "CWE") {
				d.SeverityReason = firstOf(d.SeverityReason, why)
			}
		}
		if m := readQuote.FindStringSubmatch(s); m != nil {
			d.PolicyQuote = m[1]
		}
		return s
	})
	d.Description = report // looked through for what nothing captured shows
	d.Impact, d.NotShown, d.Setup, d.Recommendation, d.StepsText, d.Steps, d.Left = "", "", "", "", "", nil, nil
	return d
}
