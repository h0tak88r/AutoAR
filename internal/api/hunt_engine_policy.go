package api

import (
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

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
	huntHeaderName = `(?:X-[A-Za-z0-9][A-Za-z0-9_-]{1,60}|(?:[A-Za-z][A-Za-z0-9_-]*)?` + huntBountyWord + `[A-Za-z0-9_]*-[A-Za-z0-9_-]+|[A-Za-z][A-Za-z0-9_-]*-` + huntBountyWord + `[A-Za-z0-9_-]*|User[- ]Agent)`
	// A value in running text ends at a space, unless that is inside brackets or a
	// place to fill in comes next.
	huntHeaderValue  = "(?:<[^<>\n]{1,60}>|\\[[^\\[\\]\n]{1,60}\\]|\\{[^{}\n]{1,60}\\}|[^\\s<>\\[\\]{}|`\"'“”,;])+(?: <[A-Za-z][A-Za-z0-9 _'-]{1,40}>)?"
	huntPlatformWord = `(?:h1|hackerone|bugcrowd|bc|intigriti|yeswehack|ywh|hacker|researcher|platform)`

	// A word with a place to fill in, "acme-<your username>", and the small words that may
	// stand between it and the User-Agent it belongs in.
	huntPlaceInWord = `([A-Za-z0-9][\w./+-]*(?:<[^<>]{1,60}>|\[[^\[\]]{1,60}\]|\{[^{}]{1,60}\})[\w./+-]*)`
	huntSmallWords  = `to|in|into|as|at|on|of|the|an?|your|own|all|each|every|any|custom|https?|requests?|headers?|strings?|values?|fields?|suffix|end`
)

var (
	huntHeaderWhole  = regexp.MustCompile(`(?i)^(` + huntHeaderName + `)\s*:\s*(\S.{0,200})$`)
	huntHeaderInline = regexp.MustCompile("(?i)(?:^|[\\s`\"'“(|*])(" + huntHeaderName + ")[`\"'*”]*\\s*:\\s*[`\"'“*]*(" + huntHeaderValue + ")")
	huntHeaderAlone  = regexp.MustCompile(`(?i)^` + huntHeaderName + `$`)
	huntBountyName   = regexp.MustCompile(`(?i)` + huntBountyWord + `|\bh1\b|\bbbp?\b|\bvdp\b`)
	huntQuoted       = regexp.MustCompile("`([^`\n]{2,200})`|\"([^\"\n]{2,200})\"|“([^”\n]{2,200})”|(?:^|\\s)'([^'\n]{2,200})'")
	// "User agent - acme-<username>": a dash is prose more often than a colon, so it counts
	// only before a place for the name.
	huntAgentDash = regexp.MustCompile("(?i)\\buser[- ]agent[`*_]*\\s*[-–—]+[`*_]*\\s+[`*_]*(" + huntHeaderValue + ")")
	// "* User agent - [name]" is a line of a report to fill in.
	huntOnlyName = regexp.MustCompile(`(?i)^[<\[{]+(?:your |my )?name[>\]}]`)
	// "adding acme-<username> to your User-Agent", and "a User-Agent such as acme-<username>".
	// With any other word between the two it can be the name of a test account.
	huntWordForAgent = regexp.MustCompile("(?i)\\b(?:(?:append|add|contain|end|sett?|suffix|putt?|send)(?:s|ed|ing)?|(?:includ|us|plac|provid|chang|customi[sz])(?:e|es|ed|ing)|(?:identif|carr)(?:y|ies|ying)|must have)\\b" +
		"[^<>\\[\\]{}]{0,60}[\\s(*]" + huntPlaceInWord + "[\\s)*]+(?:(?:" + huntSmallWords + "|part|default|existing|(?:browser|tool|scanner|client)(?:['’]?s)?)\\b[\\s*`\"'“(]+)*user.?agent")
	huntAgentAndWord = regexp.MustCompile("(?i)user.?agents?[\\s,:=(*_`\"'”–—-]*(?:(?:" + huntSmallWords + "|with|for|is|be|are|must|should|has|have|set|contain(?:s|ing)?|includ(?:e|es|ing)|ends?|ending|us(?:e|es|ing)|append(?:ed)?|this|that|which|following|format|form|unique|like|such|e\\.?g|i\\.?e|example|identif(?:y|ies|ying)|you)\\b[\\s,:=(*_`\"'”–—-]*)*" +
		"[\\s(*]" + huntPlaceInWord + "(?:$|[\\s,;:)*])")
	// huntNoIdentity are headers a policy names for other reasons.
	huntNoIdentity = regexp.MustCompile(`(?i)^x-(?:frame-options|xss-protection|content-type-options|powered-by|forwarded-.*|real-ip|client-ip|originating-ip|original-.*|rewrite-url|api-key|api-token|auth-.*|access-token|session-.*|(?:c|x)srf-token|requested-with|request-id|amz-.*|aws-.*|goog-.*|permitted-cross-domain-policies|http-method-override|robots-tag|ua-compatible|download-options|dns-prefetch-control)$`)

	huntAsksAll     = regexp.MustCompile(`(?i)\b(?:every|each|all|any)\b[^.]{0,60}\b(?:requests?|traffic|calls?|testing|tests|scans?|tools?)\b|\bidentif(?:y|ies|ication|iable)\b`)
	huntAsksAgent   = regexp.MustCompile(`(?i)\b(?:append|add|include|contain|end|set|use|identify|suffix|put|place|provide|change|customi[sz]e|carry|send|must have)\w*\b`)
	huntAsksNot     = regexp.MustCompile(`(?i)\b(?:do not|don't|never|must not|no need to)\s+(?:use|send|add|include|set)\b`)
	huntAsksNoMore  = regexp.MustCompile(`(?i)\bno (?:longer|need)\b|(?:\bnot|\bnever|n['’]t)\s+(?:need|have to|required|necessary|append|put|place)\b`)
	huntAsksExample = regexp.MustCompile(`(?i)\b(?:examples?|e\.g|such as|for instance|user ?name|handle|nickname|your (?:\w+ )?(?:id|name|account|profile))\b`)
	huntAsksName    = regexp.MustCompile(`(?i)\b(?:your|the)\b[^.]{0,30}\b(?:username|user name|handle|nickname)\b`)
	huntGivesSample = regexp.MustCompile(`(?i)\b(?:examples?|e\.g|such as|for instance|one of|any of)\b`)
	huntAgentWord   = regexp.MustCompile(`(?i)user.?agent`)

	// huntPlace is a place that a policy leaves to fill in. What it wants is judged
	// by its letters and digits alone: "<your_H1-username>" is "yourh1username".
	huntPlace     = regexp.MustCompile(`<([^<>]+)>|\[([^\[\]]+)\]|\{\{?([^{}]+)\}?\}|%([A-Za-z][A-Za-z _-]+)%`)
	huntPlaceName = regexp.MustCompile(`^(?:insert|enter|the|your|my|own)*(?:h1|hackerone|bugcrowd|bc|intigriti|yeswehack|ywh|platform|bbp|vdp|bugbounty|hacker|researcher|tester|account|profile)*(?:username|user|handle|nickname|nick|login|name|id|alias)?(?:hackerone|h1|here)?$`)
	huntPlaceWho  = regexp.MustCompile(`user|handle|nick|login|h1|hackerone|bugcrowd|intigriti|yeswehack|ywh|hacker|researcher|^(?:your|my)?name$`)
	huntPlaceTool = regexp.MustCompile(`^(?:nameof)?(?:the|your|my)?[a-z]{0,12}(?:tool|scanner)s?(?:oragent|oragents)?(?:name|used|identifier)?$`)
	// The same places without brackets. In "HackerOne-username" only the last word is one.
	huntPlaceWord = regexp.MustCompile(`(^|[^A-Za-z0-9])((?i:(?:replace[-_ ]with[-_ ])?(?:your|my)[-_ ]?(?:` + huntPlatformWord + `[-_ ]?)?(?:user[-_ ]?name|handler?|nick(?:name)?|name)|(?:` + huntPlatformWord + `_?)?(?:user[-_]?name|handler?|nickname))|(?:[A-Z0-9]+_)+(?:USERNAME|USER|HANDLE|NICKNAME))($|[^A-Za-z0-9])`)
	huntToolWord  = regexp.MustCompile(`(?i)\b(?:your[-_ ]?)?(?:tool|scanner)[-_ ]?name\b`)
	huntYourWord  = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(?:(?i:your|my)[-_ ][A-Za-z]|(?:your|my)[A-Z])`)

	huntAlias      = regexp.MustCompile(`(?i)^(?:[a-z]+ ){0,3}(@wearehackerone\.com)(?: (?:e-?mail|alias|address))*$`)
	huntAgentOwn   = regexp.MustCompile(`(?i)user.?agent|browser|^[.…]+$`)
	huntBrowser    = regexp.MustCompile(`(?i)[\s;,|-]*\bMozilla/\d[\d.]*(?:[^<\[{]*?(?:Safari|Firefox)/[\d.]+(?:\s*(?:Edg|OPR)/[\d.]+)?|[\s.…]*)`)
	huntPlainWords = regexp.MustCompile(`(?i)^[\s_./()-]*(?:(?:h1|hackerone|bugcrowd|intigriti|yeswehack|ywh|bug|bounty|bugbounty|hunter|hacker|research(?:er)?|security|pentest(?:er|ing)?|test(?:er|ing)?|vdp|bbp|scan(?:ner|ning)?|true|yes|1)[\s_./()-]*)+$`)
	huntCellWord   = regexp.MustCompile(`(?i)^(?:required|optional|mandatory|recommended|string|text|header|value|description|yes|no|n/a|-+)$`)
	huntSentence   = regexp.MustCompile(`[.!?][=*_)"”]*\s+`)
	huntShortForms = strings.NewReplacer("e.g. ", "e.g ", "i.e. ", "i.e ") // which end no sentence
	huntHeaderText = regexp.MustCompile(`^[\x21-\x7e](?:[\x20-\x7e]{0,198}[\x21-\x7e])?$`)
)

// What a header line of a policy leaves to fill in.
const (
	huntFillNothing = iota
	huntFillOther   // something that is not the hunter's name
	huntFillName
)

// huntFill puts user in the place that a policy leaves for it, and AutoAR in the one
// for the tool. ok is false when the value needs anything else.
func huntFill(value, user string) (out string, place int, ok bool) {
	ok = true
	name := func() string {
		place = huntFillName
		if user == "" {
			ok = false
		}
		return user
	}
	other := func() { place = max(place, huntFillOther) }
	out = huntPlace.ReplaceAllStringFunc(value, func(m string) string {
		inner, alias := strings.ToLower(strings.Trim(m, "<>[]{}%")), ""
		if s, found := strings.CutSuffix(inner, "@wearehackerone.com"); found {
			inner, alias = s, "@wearehackerone.com"
		}
		inner = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, inner)
		switch {
		case huntPlaceName.MatchString(inner) && huntPlaceWho.MatchString(inner):
			return name() + alias
		case huntPlaceTool.MatchString(inner):
			other()
			return "AutoAR"
		}
		other()
		ok = false
		return m
	})
	if place != huntFillName {
		out = huntPlaceWord.ReplaceAllStringFunc(out, func(m string) string {
			p := huntPlaceWord.FindStringSubmatch(m)
			return p[1] + name() + p[3]
		})
	}
	if place != huntFillNothing {
		out = huntToolWord.ReplaceAllString(out, "AutoAR")
	}
	if huntYourWord.MatchString(huntPlace.ReplaceAllString(huntPlaceWord.ReplaceAllString(value, "$1$3"), "")) {
		other() // "your-unique-identifier"
		ok = false
	}
	return out, place, ok && huntHeaderText.MatchString(out)
}

// huntValue cleans a header's value: the marks around it, the end of the sentence it
// stands in, and of a User-Agent what the client sends anyway.
func huntValue(value string, agent bool) string {
	marks := func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("`\"'“”*", r) }
	if agent {
		value = strings.Trim(huntBrowser.ReplaceAllString(value, " "), " ")
		own := huntPlace.ReplaceAllStringFunc(value, func(m string) string {
			if huntAgentOwn.MatchString(strings.Trim(m, "<>[]{}%")) {
				return ""
			}
			return m
		})
		if own != value {
			value = strings.Trim(own, " -_/;,|")
		}
	}
	for {
		v := strings.TrimRight(strings.TrimFunc(value, marks), ".,;:")
		if strings.HasSuffix(v, ")") && strings.Count(v, "(") < strings.Count(v, ")") {
			v = v[:len(v)-1]
		}
		if v == value {
			break
		}
		value = v
	}
	if m := huntAlias.FindStringSubmatch(value); m != nil {
		return "<username>" + strings.ToLower(m[1])
	}
	if n := len(value); n > 2 && strings.ContainsAny(value[n-1:], "-_") {
		value += "<username>" // the page swallowed the place behind it
	}
	return value
}

// huntNameWord is the word with a place for the name that a sentence without quotes puts in
// the User-Agent: "adding acme-<your username> to your User-Agent".
func huntNameWord(line string) string {
	for _, s := range huntSentence.Split(huntShortForms.Replace(line), -1) {
		if huntAsksNoMore.MatchString(s) {
			continue
		}
		for _, m := range append(huntWordForAgent.FindAllStringSubmatch(s, -1), huntAgentAndWord.FindAllStringSubmatch(s, -1)...) {
			if _, place, _ := huntFill(m[1], "x"); place == huntFillName {
				return m[1]
			}
		}
	}
	return ""
}

// huntToken tells a key that a program gives out from a name.
func huntToken(value string) bool {
	digits := 0
	for _, r := range value {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return len(value) >= 16 && digits >= 4 && !strings.ContainsAny(value, " @")
}

// huntPolicyIdentity reads from a policy what every request must carry. user is the
// hunter's name on the platform, "" when AutoAR does not know it. What the policy
// demands and cannot be filled in is in missing, in the policy's own words: a value
// is never made up.
func huntPolicyIdentity(policy, user string) (id huntIdentity, missing []string) {
	type candidate struct {
		name, value, text string
		place, block      int
		vague             int // see below
		ok, sample        bool
	}
	var (
		found   []candidate
		shapes  []string // quoted text around here with a place for the name
		block   int      // the table or the line that is read
		vague   int      // how it is written: 0 as a header, 1 in a sentence, 2 only described
		context string
	)
	take := func(name, value string, quoted, asked bool) {
		agent := huntAgentWord.MatchString(name)
		if agent {
			name = "User-Agent"
		}
		value = huntValue(value, agent)
		if value == "" || huntNoIdentity.MatchString(name) || !asked && !agent && !huntBountyName.MatchString(name) && !huntAsksAll.MatchString(context) {
			return
		}
		out, place, ok := huntFill(value, user)
		if agent && place == huntFillNothing && !asked && !huntBountyName.MatchString(value) && !(quoted && huntAsksAll.MatchString(context)) {
			return // the User-Agent of a sample request
		}
		if place == huntFillNothing && huntAsksExample.MatchString(context) && !huntPlainWords.MatchString(value) && !huntToken(value) {
			// Somebody else's name, as an example. The shape of it may stand next to it.
			ok = false
			for _, s := range shapes {
				at := huntPlace.FindStringIndex(s)
				if at != nil && at[0] > 1 && strings.HasPrefix(value, s[:at[0]]) && strings.HasSuffix(value, s[at[1]:]) {
					value = s
					out, place, ok = huntFill(s, user)
					break
				}
			}
		}
		found = append(found, candidate{name, out, name + ": " + value, place, block, vague, ok, huntGivesSample.MatchString(context)})
	}
	whole := func(s string, quoted bool) bool {
		m := huntHeaderWhole.FindStringSubmatch(s)
		if m == nil {
			return false
		}
		v := m[2]
		if huntAgentWord.MatchString(m[1]) {
			v = huntBrowser.ReplaceAllString(v, " ")
		}
		if !quoted && strings.Contains(huntPlace.ReplaceAllString(v, ""), " ") && len(strings.Fields(v)) >= 5 {
			return false // a sentence
		}
		take(m[1], m[2], quoted, false)
		return true
	}

	var lines []string
	for _, l := range strings.Split(huntPolicyPlain(policy), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "```") {
			lines = append(lines, l)
		}
	}
	table := -1
	var last []string
	for i, line := range lines {
		plain := huntBareLine(line)
		block, context, vague = i, line, 0
		if i > 0 {
			context = lines[i-1] + "\n" + line
		}
		var spans []string
		for _, m := range huntQuoted.FindAllStringSubmatch(line, -1) {
			spans = append(spans, strings.TrimSpace(m[1]+m[2]+m[3]+m[4]))
		}
		shapes = nil
		for _, s := range append(slices.Clone(last), spans...) {
			if _, place, _ := huntFill(s, "x"); place == huntFillName && !huntHeaderWhole.MatchString(s) {
				shapes = append(shapes, s)
			}
		}
		last = spans
		if huntAsksNot.MatchString(line) {
			continue
		}
		before := len(found)
		if !strings.HasPrefix(line, "|") {
			table = -1
		} else {
			if table < 0 {
				table = i
			}
			block, context = table, strings.Join(slices.Compact([]string{lines[max(table-1, 0)], lines[table], line}), "\n")
			cells := strings.Split(strings.Trim(line, "| "), "|")
			for j := range cells {
				cells[j] = strings.Trim(cells[j], " `*")
			}
			for j, cell := range cells {
				if whole(cell, false) || j+1 == len(cells) || !huntHeaderAlone.MatchString(strings.TrimRight(cell, ": ")) {
					continue
				}
				// The name in one cell, the value in the next.
				next := cells[j+1]
				_, place, _ := huntFill(next, "x")
				if next != "" && !huntHeaderWhole.MatchString(next) && !huntCellWord.MatchString(next) && (place != huntFillNothing || !strings.Contains(next, " ")) {
					take(strings.TrimRight(cell, ": "), next, false, false)
				}
			}
		}
		if len(found) == before && !whole(plain, false) {
			for _, s := range spans {
				whole(s, true)
			}
			if len(found) == before {
				for _, m := range huntHeaderInline.FindAllStringSubmatch(line, -1) {
					take(m[1], m[2], false, false)
				}
				for _, m := range huntAgentDash.FindAllStringSubmatch(line, -1) {
					if _, place, _ := huntFill(m[1], "x"); place == huntFillName && !huntOnlyName.MatchString(m[1]) {
						take("User-Agent", m[1], false, false)
					}
				}
			}
		}
		// A quoted word is a header's name when it looks like nothing else, or the text says so.
		header := func(s string) bool {
			if !huntHeaderAlone.MatchString(s) {
				return false
			}
			if len(s) > 1 && strings.EqualFold(s[:2], "x-") || huntAgentWord.MatchString(s) {
				return true
			}
			at := strings.Index(line, s)
			ahead, behind := strings.ToLower(line[:at]), strings.ToLower(strings.TrimLeft(line[at+len(s):], "`\"'”*) "))
			return strings.HasPrefix(behind, "header") || strings.HasPrefix(behind, "http header") || strings.HasPrefix(behind, "request header") ||
				strings.HasSuffix(strings.TrimRight(ahead, "`\"'“*(: "), "header") || strings.HasSuffix(strings.TrimRight(ahead, "`\"'“*(: "), "header named")
		}
		// "Send your username in the `X-Bug-Bounty` header."
		if len(found) == before && huntAsksName.MatchString(line) {
			vague = 2
			for _, s := range spans {
				if header(s) && !huntAgentWord.MatchString(s) {
					take(s, "<username>", true, false)
				}
			}
			vague = 0
		}
		// "Append this to your User-Agent: `text`", or the text on the next line.
		if !huntAgentWord.MatchString(line) || !huntAsksAgent.MatchString(line) ||
			slices.ContainsFunc(found[before:], func(c candidate) bool { return c.name == "User-Agent" }) {
			continue
		}
		spans = slices.DeleteFunc(spans, func(s string) bool {
			return huntAgentWord.MatchString(s) || huntHeaderWhole.MatchString(s) || header(s)
		})
		named := huntNameWord(line)
		switch {
		case len(spans) > 0:
			for _, s := range huntSentence.Split(line, -1) {
				if at := strings.Index(s, spans[0]); at >= 0 {
					if m := huntAgentWord.FindStringIndex(s); m != nil {
						at = max(at, m[1])
					}
					context = huntQuoted.ReplaceAllString(s[:at], " ")
					break
				}
			}
			take("User-Agent", spans[0], true, true)
		case len(found) > before:
		case named != "":
			vague = 1
			take("User-Agent", named, true, true)
		case strings.HasSuffix(plain, ":") && i+1 < len(lines) && !huntHeaderWhole.MatchString(strings.Trim(lines[i+1], "`* ")):
			if next := strings.Trim(lines[i+1], "`\"' "); len(strings.Fields(next)) <= 4 {
				if m := huntAgentDash.FindStringSubmatch(next); m != nil {
					// "User agent - acme-bounty". One with a place for the name is read by itself.
					if _, place, _ := huntFill(m[1], "x"); place != huntFillName && !huntCellWord.MatchString(m[1]) {
						next = m[1]
					} else {
						next = ""
					}
				}
				context = line
				take("User-Agent", next, true, true)
			}
		case huntAsksName.MatchString(line):
			context, vague = line, 2
			take("User-Agent", "<username>", true, true)
		}
	}

	// Of the ways the policy writes one header, the one with a place for the name
	// counts, and what it writes out before what a sentence says or only describes.
	rank := func(o candidate) int { return 3*o.place - o.vague }
	var unfilled []candidate
	for i, c := range found {
		same := func(o candidate) bool { return strings.EqualFold(o.name, c.name) }
		if slices.ContainsFunc(found[:i], same) {
			continue
		}
		best := -1
		for j, o := range found {
			if same(o) && o.ok && (best < 0 || rank(o) > rank(found[best])) {
				best = j
			}
		}
		most := c
		for _, o := range found {
			if same(o) && rank(o) > rank(most) {
				most = o
			}
		}
		if best < 0 || found[best].place < most.place {
			unfilled = append(unfilled, most)
			continue
		}
		id.set(found[best].name, found[best].value)
	}
	for _, c := range unfilled {
		// Of several examples in one place, the one with the hunter's name is enough.
		if c.place == huntFillName || !c.sample || !slices.ContainsFunc(found, func(o candidate) bool { return o.block == c.block && o.place == huntFillName }) {
			missing = append(missing, c.text)
		}
	}
	id.PerSecond = huntPolicyRate(lines)
	return id, missing
}

var (
	huntRate       = regexp.MustCompile(`(?i)\b(\d{1,5}(?:\.\d+)?|one|two|three|four|five|six|seven|eight|nine|ten)\b\s*(?:(?:http|https|web|api|automated)\s+)?(?:requests?|reqs?|calls?|hits|queries|packets)?\s*(?:/|per|an?|each|every)\s*(?:1\s*)?(seconds?|secs?|s|minutes?|mins?|hours?)\b|\b(\d{1,5})\s*(?:rps|req/s)\b`)
	huntRateLimit  = regexp.MustCompile(`(?i)\b(?:limit\w*|max\w*|exceed\w*|no more|not more|less|below|under|up to|at most|throttle\w*|keep|stay|rate|cap)\b`)
	huntRateOf     = regexp.MustCompile(`(?i)\b(?:requests?|reqs?|rps|calls?|hits|queries|packets|traffic|scan\w*)\b|req/s`)
	huntItalicCell = regexp.MustCompile(`\|\s*\*[^*|]+\*\s*(?:\||$)`)
	huntNumberWord = map[string]float64{"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10}
)

// huntPolicyRate is the lowest rate a policy sets for a tester's requests, a second.
func huntPolicyRate(lines []string) float64 {
	low := 0.0
	for _, line := range lines {
		if strings.HasPrefix(line, "|") { // a cell all in italics is the example of a report
			line = huntItalicCell.ReplaceAllString(line, "|")
		}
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
		name := m[1]
		if huntAgentWord.MatchString(name) {
			name = "User-Agent"
		}
		out = append(out, huntHeader{name, m[2]})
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
	for _, plat := range append(slices.Clone(p.id.platforms), p.id.home()) {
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
