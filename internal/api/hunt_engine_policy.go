package api

import (
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// What a program's policy asks of a tester, read from its text: the rules, which
// the agents get in words, and what every request has to carry, which the engine
// puts on every request itself.

const (
	huntNotesMax    = 40
	huntNoteLenMax  = 300
	huntListLenMax  = 2500 // a rule with the list below it
	huntListTextMax = 3000
)

var (
	// huntPolicyLine picks the lines that tell a tester what to do or not to do.
	huntPolicyLine = regexp.MustCompile(`(?i)\b(must|do not|don't|never|not allowed|not permitted|prohibited|forbidden|only|avoid|refrain|at most|no more than|maximum|exceed|rate.?limit|requests? per|per second|automated|scanners?|user.?agent|headers?|test accounts?|denial|brute|social engineering|out of scope|excluded|exclusions?|ineligible|not (?:be )?(?:eligible|accepted|rewarded))\b`)
	// huntPolicyList picks the headings whose whole section is such rules.
	huntPolicyList = regexp.MustCompile(`(?i)\b(out.of.scope|not (?:be )?(?:accepted|eligible|allowed|permitted|rewarded)|non.?qualifying|non.?eligible|exclu(?:ded|sions?)|ineligible|prohibited|forbidden|known issues|rules|engagement|testing (?:requirements|guidelines|instructions)|do(?:'?s| not| and don'?ts?)|don'?ts)\b`)

	huntListMark    = regexp.MustCompile(`^(?:[*+•-]\s|\d{1,2}[.)]\s|\|)`)
	huntHTMLTag     = regexp.MustCompile(`(?i)</?(?:p|br|ul|ol|li|div|span|strong|b|em|i|u|s|a|code|pre|h[1-6]|table|thead|tbody|tr|td|th|blockquote|hr|img|section)\b[^<>]*>`)
	huntHTMLHeading = regexp.MustCompile(`(?i)<h[1-6]\b[^<>]*>`)
	huntHTMLItem    = regexp.MustCompile(`(?i)<li\b[^<>]*>`)
	huntHTMLBreak   = regexp.MustCompile(`(?i)<br\b[^<>]*>|</(?:p|div|li|h[1-6]|tr|pre|ul|ol)>`)
	huntHTMLCode    = regexp.MustCompile(`(?i)</?code\b[^<>]*>`)
	huntMDEscape    = regexp.MustCompile(`\\([<>\[\]{}_*|#.-])`)
)

// huntPolicyPlain turns a policy into plain markdown. Only tags of HTML itself go:
// "<username>" is a place to fill in.
func huntPolicyPlain(policy string) string {
	s := strings.ReplaceAll(policy, "\r\n", "\n")
	if strings.Contains(s, "</") && huntHTMLTag.MatchString(s) {
		s = huntHTMLHeading.ReplaceAllString(s, "\n# ")
		s = huntHTMLItem.ReplaceAllString(s, "\n* ")
		s = huntHTMLBreak.ReplaceAllString(s, "\n")
		s = huntHTMLCode.ReplaceAllString(s, "`")
		s = huntHTMLTag.ReplaceAllString(s, "")
	}
	return huntMDEscape.ReplaceAllString(html.UnescapeString(s), "$1")
}

// huntBareLine takes the marks of a list, a quote, a table or a heading off a line.
// A ">" at its end belongs to a place to fill in.
func huntBareLine(line string) string {
	return strings.TrimSpace(strings.TrimRight(strings.TrimLeft(line, "*-•#>|_` "), "*-•#|_` "))
}

// huntPolicyRules are the rules of a policy, each on its own. A list stays with the
// line above it: "every request carries this header:" says nothing alone.
func huntPolicyRules(policy string) []string {
	var out, items []string
	head, section, size, code := "", "", 0, false
	flush := func() {
		if len(items) > 0 {
			out = append(out, head+" "+strings.Join(items, "; "))
		} else if head != section {
			out = append(out, head)
		}
		head, items, size = section, nil, 0
	}
	for _, raw := range strings.Split(huntPolicyPlain(policy), "\n") {
		mark := strings.TrimSpace(raw)
		if strings.HasPrefix(mark, "```") {
			code = !code
			continue
		}
		line := strings.Join(strings.Fields(huntBareLine(mark)), " ")
		if !strings.ContainsAny(strings.ToLower(line), "abcdefghijklmnopqrstuvwxyz") {
			continue
		}
		bold := len(mark) < 120 && (strings.HasPrefix(mark, "**") && strings.HasSuffix(mark, "**") || strings.HasPrefix(mark, "__") && strings.HasSuffix(mark, "__"))
		if !code && (strings.HasPrefix(mark, "#") || bold) {
			section = "" // of the new heading only when it is a list of rules
			if head != "" {
				flush()
			}
			if head = ""; huntPolicyList.MatchString(line) {
				section = strings.TrimSuffix(line, ":") + ":"
				head = section
			}
			continue
		}
		item := code || huntListMark.MatchString(mark) || strings.HasPrefix(raw, "    ") || strings.HasPrefix(raw, "\t")
		if head != "" && (item || section != "" && !strings.HasSuffix(line, ":")) && size < huntListLenMax {
			line = clipRunes(line, huntNoteLenMax)
			items, size = append(items, line), size+len(line)
			continue
		}
		if head != "" {
			flush()
		}
		if !huntPolicyLine.MatchString(line) {
			continue
		}
		if strings.HasSuffix(line, ":") {
			head = clipRunes(line, huntNoteLenMax)
			continue
		}
		out = append(out, huntRuleSentences(line))
	}
	if head != "" {
		flush()
	}
	return out
}

var huntSentenceEnd = regexp.MustCompile(`([.!?])\s+`)

// huntRuleSentences shortens a long paragraph to its sentences that are rules.
func huntRuleSentences(line string) string {
	if len([]rune(line)) <= huntNoteLenMax {
		return line
	}
	var keep []string
	for _, s := range strings.Split(huntSentenceEnd.ReplaceAllString(line, "$1\n"), "\n") {
		if huntPolicyLine.MatchString(s) {
			keep = append(keep, s)
		}
	}
	return clipRunes(strings.Join(keep, " "), 2*huntNoteLenMax)
}

// huntHeader is one header line.
type huntHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// huntIdentity is what every request of a hunt carries because the program wants
// it, and the most requests a second it allows (0: it names none).
type huntIdentity struct {
	Headers   []huntHeader `json:"headers,omitempty"`
	UserAgent string       `json:"user_agent,omitempty"` // added to what the client sends
	PerSecond float64      `json:"per_second,omitempty"`
}

func (id huntIdentity) empty() bool {
	return len(id.Headers) == 0 && id.UserAgent == "" && id.PerSecond == 0
}

// words is the identity for people and agents.
func (id huntIdentity) words() string {
	var parts []string
	for _, h := range id.Headers {
		parts = append(parts, h.Name+": "+h.Value)
	}
	if id.UserAgent != "" {
		parts = append(parts, "a User-Agent that ends in "+id.UserAgent)
	}
	if id.PerSecond > 0 {
		parts = append(parts, "at most "+strconv.FormatFloat(id.PerSecond, 'f', -1, 64)+" requests a second in all")
	}
	return strings.Join(parts, "; ")
}

func (id *huntIdentity) set(name, value string) {
	if strings.EqualFold(name, "User-Agent") {
		id.UserAgent = value
		return
	}
	for i := range id.Headers {
		if strings.EqualFold(id.Headers[i].Name, name) {
			id.Headers[i].Value = value
			return
		}
	}
	id.Headers = append(id.Headers, huntHeader{name, value})
}

const (
	huntBountyWord = `(?:bounty|hackerone|hacker|bugcrowd|intigriti|yeswehack|researcher|research|pentest)`
	huntHeaderName = `(?:X-[A-Za-z0-9][A-Za-z0-9_-]{1,60}|[A-Za-z0-9_-]*` + huntBountyWord + `[A-Za-z0-9_]*-[A-Za-z0-9_-]+|[A-Za-z0-9_-]+-` + huntBountyWord + `[A-Za-z0-9_-]*|User-Agent)`
	// A value in running text ends at a space, unless that is inside brackets.
	huntHeaderValue = "(?:<[^<>\n]{1,60}>|\\[[^\\[\\]\n]{1,60}\\]|\\{[^{}\n]{1,60}\\}|[^\\s<>\\[\\]{}|`\"'“”,;])+"
)

var (
	huntHeaderWhole  = regexp.MustCompile(`(?i)^(` + huntHeaderName + `)\s*:\s*(\S.{0,200})$`)
	huntHeaderInline = regexp.MustCompile("(?i)(?:^|[\\s`\"'“(|*])(" + huntHeaderName + ")[`\"'*”]*\\s*:\\s*[`\"'“*]*(" + huntHeaderValue + ")")
	huntHeaderAlone  = regexp.MustCompile(`(?i)^` + huntHeaderName + `$`)
	huntBountyName   = regexp.MustCompile(`(?i)` + huntBountyWord + `|\bh1\b|\bbbp?\b|\bvdp\b`)
	huntQuoted       = regexp.MustCompile("`([^`\n]{2,200})`|\"([^\"\n]{2,200})\"|“([^”\n]{2,200})”|(?:^|\\s)'([^'\n]{2,200})'")
	// huntNoIdentity are headers a policy names for other reasons.
	huntNoIdentity = regexp.MustCompile(`(?i)^x-(?:frame-options|xss-protection|content-type-options|powered-by|forwarded-.*|real-ip|client-ip|originating-ip|original-.*|rewrite-url|api-key|api-token|auth-.*|access-token|session-.*|(?:c|x)srf-token|requested-with|request-id|amz-.*|aws-.*|goog-.*|permitted-cross-domain-policies|http-method-override|robots-tag|ua-compatible|download-options|dns-prefetch-control)$`)

	huntAsksAll     = regexp.MustCompile(`(?i)\b(?:every|each|all|any)\b[^.]{0,60}\b(?:requests?|traffic|calls?|testing|tests|scans?|tools?)\b|\bidentif(?:y|ies|ication|iable)\b`)
	huntAsksAgent   = regexp.MustCompile(`(?i)\b(?:append|add|include|contain|end|set|use|identify|suffix|put|provide|change|customi[sz]e|carry|send|must have)\w*\b`)
	huntAsksNot     = regexp.MustCompile(`(?i)\b(?:do not|don't|never|must not|no need to)\s+(?:use|send|add|include|set)\b`)
	huntAsksExample = regexp.MustCompile(`(?i)\b(?:examples?|e\.g|such as|for instance|user ?name|handle|nickname|your (?:\w+ )?(?:id|name|account|profile))\b`)
	huntAsksName    = regexp.MustCompile(`(?i)\b(?:your|the)\b[^.]{0,30}\b(?:username|user name|handle|nickname)\b`)
	huntAgentWord   = regexp.MustCompile(`(?i)user.?agent`)

	huntPlace      = regexp.MustCompile(`<([^<>]+)>|\[([^\[\]]+)\]|\{\{?([^{}]+)\}?\}|%([A-Za-z][A-Za-z _-]+)%`)
	huntPlaceName  = regexp.MustCompile(`(?i)\b(?:user ?name|user|handle|nick ?name|nick|login|researcher|hacker)\b|^(?:your |my )?(?:h1|hackerone|bugcrowd|intigriti|yeswehack|ywh)(?: id| account| profile)?$`)
	huntPlaceOther = regexp.MustCompile(`(?i)mail|token|key|random|uuid|guid|sha|hash|\bip\b|date|program|report|company|version|tool|number`)
	huntPlaceWord  = regexp.MustCompile(`(?i:\b(?:your|my)[-_ ]?(?:(?:h1|hackerone|bugcrowd|bc|intigriti|yeswehack|ywh|hacker|researcher|platform)[-_ ]?)?(?:user[-_ ]?name|handle|nick(?:name)?)\b)|\b(?:[A-Z0-9]+_)+(?:USERNAME|USER|HANDLE|NICKNAME)\b|(?i:\b(?:user[-_]?name|handle|nickname)\b)`)
	huntHeaderText = regexp.MustCompile(`^[\x21-\x7e](?:[\x20-\x7e]{0,198}[\x21-\x7e])?$`)
)

// huntFill puts user in the place that a policy leaves for it. place tells that
// there was one; ok is false when the value needs anything else.
func huntFill(value, user string) (out string, place, ok bool) {
	ok = true
	fill := func(string) string {
		place = true
		if user == "" {
			ok = false
		}
		return user
	}
	out = huntPlace.ReplaceAllStringFunc(value, func(m string) string {
		inner := strings.Join(strings.FieldsFunc(strings.Trim(m, "<>[]{}%"), func(r rune) bool { return r == '-' || r == '_' || r == ' ' || r == '\'' || r == '.' }), " ")
		if huntPlaceOther.MatchString(inner) || !huntPlaceName.MatchString(inner) {
			place, ok = true, false
			return m
		}
		return fill(m)
	})
	if !place {
		out = huntPlaceWord.ReplaceAllStringFunc(value, fill)
	}
	return out, place, ok && huntHeaderText.MatchString(out)
}

// huntPolicyIdentity reads from a policy what every request must carry. user is the
// hunter's name on the platform, "" when AutoAR does not know it. What the policy
// demands and cannot be filled in is in missing, in the policy's own words: a value
// is never made up.
func huntPolicyIdentity(policy, user string) (id huntIdentity, missing []string) {
	type candidate struct {
		name, value, text string
		place, ok         bool
	}
	var found []candidate
	take := func(name, value, context string, sure bool) {
		value = strings.TrimSpace(strings.Trim(strings.TrimSpace(value), "`\"'“”*"))
		if !strings.ContainsAny(value, "<[{") {
			value = strings.TrimRight(value, ".,;:)")
		}
		agent := strings.EqualFold(name, "User-Agent")
		if value == "" || huntNoIdentity.MatchString(name) || !sure && !agent && !huntBountyName.MatchString(name) && !huntAsksAll.MatchString(context) {
			return
		}
		out, place, ok := huntFill(value, user)
		if agent && !place && !sure && !huntBountyName.MatchString(value) && !huntAsksAll.MatchString(context) {
			return // the User-Agent of a sample request
		}
		if !place && huntAsksExample.MatchString(context) && !slices.Contains([]string{"true", "yes", "1"}, strings.ToLower(value)) {
			ok = false // somebody else's name, as an example
		}
		found = append(found, candidate{name, out, name + ": " + value, place, ok})
	}

	var lines []string
	for _, l := range strings.Split(huntPolicyPlain(policy), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "```") {
			lines = append(lines, l)
		}
	}
	for i, line := range lines {
		plain := huntBareLine(line)
		context := line
		if i > 0 {
			context = lines[i-1] + "\n" + line
		}
		if huntAsksNot.MatchString(line) {
			continue
		}
		var spans []string
		for _, m := range huntQuoted.FindAllStringSubmatch(line, -1) {
			spans = append(spans, strings.TrimSpace(m[1]+m[2]+m[3]+m[4]))
		}
		before := len(found)
		if m := huntHeaderWhole.FindStringSubmatch(plain); m != nil && (!strings.Contains(huntPlace.ReplaceAllString(m[2], ""), " ") || len(strings.Fields(m[2])) < 5) {
			take(m[1], m[2], context, false)
		} else {
			for _, s := range spans {
				if m := huntHeaderWhole.FindStringSubmatch(s); m != nil {
					take(m[1], m[2], context, false)
				}
			}
			if len(found) == before {
				for _, m := range huntHeaderInline.FindAllStringSubmatch(line, -1) {
					take(m[1], m[2], context, false)
				}
			}
		}
		// "Send your username in the `X-Bug-Bounty` header."
		if len(found) == before && huntAsksName.MatchString(line) {
			for _, s := range spans {
				if huntHeaderAlone.MatchString(s) && !strings.EqualFold(s, "User-Agent") {
					take(s, "<username>", context, false)
				}
			}
		}
		// "Append this to your User-Agent: `text`", or the text on the next line.
		if !huntAgentWord.MatchString(line) || !huntAsksAgent.MatchString(line) ||
			slices.ContainsFunc(found[before:], func(c candidate) bool { return strings.EqualFold(c.name, "User-Agent") }) {
			continue
		}
		spans = slices.DeleteFunc(spans, func(s string) bool {
			return huntAgentWord.MatchString(s) || huntHeaderWhole.MatchString(s) || huntHeaderAlone.MatchString(s)
		})
		switch {
		case len(spans) > 0:
			take("User-Agent", spans[0], huntQuoted.ReplaceAllString(line, " "), true)
		case len(found) > before:
		case strings.HasSuffix(plain, ":") && i+1 < len(lines) && !huntHeaderWhole.MatchString(strings.Trim(lines[i+1], "`* ")):
			if next := strings.Trim(lines[i+1], "`\"' "); len(strings.Fields(next)) <= 4 {
				take("User-Agent", next, line, true)
			}
		case huntAsksName.MatchString(line):
			take("User-Agent", "<username>", line, true)
		}
	}

	for i, c := range found {
		same := func(o candidate) bool { return strings.EqualFold(o.name, c.name) }
		if slices.ContainsFunc(found[:i], same) {
			continue
		}
		// Of the ways the policy writes one header, the one with a place for the name counts.
		best := -1
		for j, o := range found {
			if same(o) && o.ok && (best < 0 || o.place && !found[best].place) {
				best = j
			}
		}
		if best < 0 || !found[best].place && slices.ContainsFunc(found, func(o candidate) bool { return same(o) && o.place }) {
			at := slices.IndexFunc(found, func(o candidate) bool { return same(o) && (o.place || !c.place) })
			missing = append(missing, found[at].text)
			continue
		}
		id.set(found[best].name, found[best].value)
	}
	id.PerSecond = huntPolicyRate(lines)
	return id, missing
}

var (
	huntRate       = regexp.MustCompile(`(?i)\b(\d{1,5}(?:\.\d+)?|one|two|three|four|five|six|seven|eight|nine|ten)\b\s*(?:(?:http|https|web|api|automated)\s+)?(?:requests?|reqs?|calls?|hits|queries|packets)?\s*(?:/|per|an?|each|every)\s*(?:1\s*)?(seconds?|secs?|s|minutes?|mins?|hours?)\b|\b(\d{1,5})\s*(?:rps|req/s)\b`)
	huntRateLimit  = regexp.MustCompile(`(?i)\b(?:limit\w*|max\w*|exceed\w*|no more|not more|less|below|under|up to|at most|throttle\w*|keep|stay|rate|cap)\b`)
	huntRateOf     = regexp.MustCompile(`(?i)\b(?:requests?|reqs?|rps|calls?|hits|queries|packets|traffic|scan\w*)\b|req/s`)
	huntNumberWord = map[string]float64{"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10}
)

// huntPolicyRate is the lowest rate a policy sets for a tester's requests, a second.
func huntPolicyRate(lines []string) float64 {
	low := 0.0
	for _, line := range lines {
		if !huntRateLimit.MatchString(line) || !huntRateOf.MatchString(line) {
			continue
		}
		for _, m := range huntRate.FindAllStringSubmatch(line, -1) {
			n, word := huntNumberWord[strings.ToLower(m[1])]
			if !word {
				n, _ = strconv.ParseFloat(m[1]+m[3], 64)
			}
			switch unit := strings.ToLower(m[2]); {
			case strings.HasPrefix(unit, "m"):
				n /= 60
			case strings.HasPrefix(unit, "h"):
				n /= 3600
			}
			if n > 0 && (low == 0 || n < low) {
				low = n
			}
		}
	}
	return float64(int(low*1000)) / 1000
}

// huntOwnIdentity are the finished header lines a person wrote in the instructions,
// each on a line of its own. They win over what the policy says.
func huntOwnIdentity(instructions string) []huntHeader {
	var out []huntHeader
	for _, line := range strings.Split(instructions, "\n") {
		m := huntHeaderWhole.FindStringSubmatch(strings.TrimSpace(strings.Trim(strings.TrimSpace(line), "`*-•>\"'")))
		if m == nil || huntNoIdentity.MatchString(m[1]) || huntPlace.MatchString(m[2]) || !huntHeaderText.MatchString(m[2]) {
			continue
		}
		out = append(out, huntHeader{m[1], m[2]})
	}
	return out
}

var huntPlatformName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// hunter is the owner's name on the program's platform: of the one account AutoAR
// has there, else of the one that sees this program, else of the one that is the
// owner's own. "" when it cannot tell: a wrong name is worse than none.
func (p *huntProgram) hunter() string {
	type account struct {
		name, label string
		own         bool
	}
	var list []account
	seen := map[string]bool{}
	for _, plat := range p.id.platforms {
		_, code, copied := strings.Cut(plat, ":")
		if !copied {
			code = plat
		}
		if code = accounts.Canonical(code); code == "" || code == importedPlatform || seen[code] {
			continue
		}
		seen[code] = true
		rows, err := db.ListBBPAccounts(code)
		if err != nil {
			return ""
		}
		for _, r := range rows {
			if r.Enabled && huntPlatformName.MatchString(r.Username) {
				list = append(list, account{r.Username, r.Label, r.MoneyShare == 100})
			}
		}
		for _, a := range accounts.For(code) {
			if a.Source == "env" && huntPlatformName.MatchString(a.Username) {
				list = append(list, account{a.Username, a.Label, true})
			}
		}
	}
	one := func(keep func(account) bool) string {
		name := ""
		for _, a := range list {
			if !keep(a) || strings.EqualFold(name, a.name) {
				continue
			}
			if name != "" {
				return ""
			}
			name = a.name
		}
		return name
	}
	var labels []string
	for _, a := range append(slices.Clone(p.In), p.Out...) {
		labels = append(labels, a.Accounts...)
	}
	return firstNonEmptyStr(one(func(account) bool { return true }),
		one(func(a account) bool { return huntHasFold(labels, a.label) }),
		one(func(a account) bool { return a.own }))
}

// identity is what every request to this program must carry, and what of it
// AutoAR cannot fill in.
func (p *huntProgram) identity(instructions string) (huntIdentity, []string) {
	name := p.hunter()
	id, missing := huntPolicyIdentity(p.policy, name)
	if p.userAgent != "" { // what the platform itself names comes first
		missing = slices.DeleteFunc(missing, func(m string) bool { return strings.HasPrefix(m, "User-Agent:") })
		if ua, _, ok := huntFill(p.userAgent, name); ok {
			id.UserAgent = ua
		} else {
			missing = append(missing, "User-Agent: "+p.userAgent)
		}
	}
	for _, h := range huntOwnIdentity(instructions) {
		id.set(h.Name, h.Value)
		missing = slices.DeleteFunc(missing, func(m string) bool { return strings.HasPrefix(strings.ToLower(m), strings.ToLower(h.Name)+":") })
	}
	return id, missing
}

// pageNotes are the notes a person reads before the start: first what AutoAR does
// about the policy by itself, or needs for it.
func (p *huntProgram) pageNotes() []string {
	var out []string
	id, missing := p.identity("")
	if !id.empty() {
		out = append(out, "AutoAR does this on every request of a hunt: "+id.words())
	}
	for _, m := range missing {
		out = append(out, "Every request has to carry \""+m+"\" and AutoAR does not know what to fill in. Write the finished line in the instructions, or save your username with your platform account in Settings.")
	}
	if strings.TrimSpace(p.policy) == "" {
		out = append(out, "AutoAR has no policy text of this program. Read it on the platform and put its limits into the instructions.")
	}
	return append(out, p.Notes...)
}
