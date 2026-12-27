package db

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Which of the things that stopped a check need a person, and which of them are one and the
// same. A question, a failed check and a request for a host say so by what they are. A
// blocked fact is free text of an agent, so its rules are careful: it stays a note only when
// it says that the target does not offer something and names nothing a person could give, or
// when it needs nothing but the reservation of a host (OnlyLease). What is unclear is shown.

var (
	// What the target does not offer, or only the target or its program can change.
	targetLacks = regexp.MustCompile(`(?i)` + strings.Join([]string{
		// no sign-up
		`\b(?:sign[- ]?ups?|registrations?)\b[^.;,]{0,40}\b(?:clos(?:ed|es)|disabled|unavailable|not (?:offered|available|open|possible|enabled|public)|(?:re-?)?open(?:s|ed)?|enabled|becomes? available)\b`,
		`\b(?:no|closed|disabled)\b (?:public |open |self[- ]?)?(?:sign[- ]?ups?|registrations?)\b`,
		`\b(?:does not|doesn't|do not) (?:offer|allow|have) (?:a |any |public |open |self[- ]?)*(?:sign[- ]?ups?|registrations?)\b`,
		// its firewall refuses every request
		`\bblocked by (?:(?:the|a|an|its|their) )?(?:[\w-]+ ){0,2}(?:waf|firewall)\b`,
		// no name in DNS
		`\bnxdomain\b|\bservfail\b|\bno dns\b|\bdns (?:records?|entry|entries|name|answers?)\b|\bno (?:a|aaaa|address) records?\b`,
		`\b(?:not|n't|no longer|never|fails? to|starts? to|to) resolve\b|\bresolv(?:es|ing)\b`,
		// the host is gone
		`\b(?:is|are|was|stays?|comes?|goes) (?:\w+ )?(?:down|offline|retired|decommissioned|gone|back(?: online| up)?|online)\b|\bno longer exists?\b|\bdoes not exist\b`,
		// not in the program
		`\b(?:out[- ]of|not in|outside|not within|not part of|in|into|within)\b (?:of )?(?:the )?(?:program(?:'s|me's|me)? )?scope\b`,
		`\bscope\b[^.;]{0,40}\b(?:add|includ|extend|widen|expand|list|cover)\w*|\bnot listed\b`,
		`\b(?:add|includ|list|cover)\w*\b[^.;]{0,60}\b(?:scope|program)\b`,
	}, "|"))

	// What a person can give or do.
	personHas = regexp.MustCompile(`(?i)\b(?:operator|person|human|someone|you|manual(?:ly)?|provid\w*|suppl\w*|giv\w*|grant\w*|` +
		`accounts?|credentials?|passwords?|log[- ]?ins?|logs? in|sign(?:s|ed|ing)?[- ](?:in|on)|sessions?|cookies?|tokens?|keys?|codes?|captchas?|phones?|sms|2fa|mfa|totp|otp|` +
		`e-?mails?|mailbox|inbox|cards?|pay\w*|paid|purchas\w*|orders?|plans?|subscri\w*|licen[cs]es?|trials?|invit\w*|roles?|admin\w*|tenants?|members?|` +
		`permissions?|approv\w*|allow\w*|consent|vpn|proxy|devices?|apk|ipa|files?|documents?|certificates?|contracts?|support|contact\w*)\b`)
	personAsked = regexp.MustCompile(`(?i)\b(?:needs?|needed|requires?|required|without|wants?|ask(?:s|ed)? for|wait(?:s|ing)? for|only with)\b`)

	// An account to sign in with, and what belongs to one that only its owner has at hand.
	accountNeed = regexp.MustCompile(`(?i)\b(?:accounts?|credentials?|passwords?|log[- ]?ins?|sign[- ]?ins?|(?:second|another|other|two|different) (?:\w+ )?(?:users?|tenants?|members?|customers?|roles?|identit(?:y|ies)))\b`)
	ownersOnly  = regexp.MustCompile(`(?i)\b(?:codes?|captchas?|2fa|mfa|totp|otp|phones?|sms|mailbox|inbox|links?)\b`)

	// "so that an account can be made": what it would be good for, not what is needed.
	purpose = regexp.MustCompile(`(?i)\b(?:so|in order to|which|then)\b.*`)

	// A need for a way to a host.
	opensHost = regexp.MustCompile(`(?i)\b(?:open|opens|opened|allow\w*|approv\w*|access|egress|reach\w*|scope|unblock\w*|permi\w*|network)\b`)

	// A need for exactly that: the way to a host is opened.
	asksToOpen = regexp.MustCompile(`(?i)\b(?:open(?:s|ed|ing)?|unblock\w*|allow\w*|approv\w*|permi\w*|grant\w*|access|egress|reach\w*|scope)\b`)
	// One name of the Internet, bare or as an address without anything behind it.
	plainHost = regexp.MustCompile(`(?i)^(?:https?://)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9]))/?$`)

	// The addresses for sign-ups that a hunt has are used up (AutoAR's refusal and what
	// agents make of it).
	signupsUsed = regexp.MustCompile(`(?i)\b(?:sign[- ]?ups?|addresses)\b[^.;]{0,60}\b(?:used[- ]up|exhausted|all used)\b|` +
		`\b(?:used up|exhausted|used (?:all|its))\b[^.;,]{0,40}\b(?:sign[- ]?ups?|addresses)\b|\bno (?:more )?(?:sign[- ]?ups?|addresses)(?: are| is)? (?:left|remain\w*)\b|\bhas had its \d+ addresses\b`)

	// The words of personHas for the click itself, and what stands between two needs.
	clicks    = regexp.MustCompile(`(?i)\b(?:operator|person|human|someone|you|manual(?:ly)?|provid\w*|giv\w*|grant\w*|permissions?|approv\w*|allow\w*|consent)\b`)
	nextNeeds = regexp.MustCompile(`(?i)[,;]|\.\s|\b(?:and|or|plus)\b`)
)

// onlyNote reports whether a blocked fact is about what the target does not offer.
func onlyNote(summary, needs string) bool {
	if needs = strings.TrimSpace(needs); needs == "" {
		asks := personAsked.FindStringIndex(summary)
		return targetLacks.MatchString(summary) && (asks == nil || !personHas.MatchString(summary[asks[1]:]))
	}
	return !personHas.MatchString(targetLacks.ReplaceAllString(purpose.ReplaceAllString(needs, ""), " ")) &&
		(targetLacks.MatchString(needs) || targetLacks.MatchString(summary))
}

// needsPerson leaves out of all what no person can do anything about, and puts together what
// asks for the same. hosts are the requests of the hunt for a host.
func needsPerson(all []Blocker, hosts []HostAsk) []Blocker {
	var out []Blocker
	// The most direct way to an answer stands for the others: a question, then a click.
	rank := func(b Blocker) int {
		return slices.Index([]string{BlockerQuestion, BlockerHost, BlockerFailed, BlockerFact}, b.Kind)
	}
	slices.SortStableFunc(all, func(a, b Blocker) int { return rank(a) - rank(b) })
	for _, b := range all {
		b.First = b.Since
		if b.Kind == BlockerFact {
			// A question about it is shown: its check stands still until somebody answers.
			if OnlyLease(b.need()) {
				continue
			}
			b.Needs = WithoutLease(b.Needs)
			if ask := hostNeeded(b, hosts); ask != nil && !ask.Open {
				if (ask.Decided.After(b.Since) || ask.Denied) && onlyOpens(b, ask.Host) {
					continue // a person has decided about that host since, or refused it before
				}
			} else if ask != nil {
				i := slices.IndexFunc(out, func(o Blocker) bool { return o.Kind == BlockerHost && o.Host == ask.Host })
				if i >= 0 {
					out[i].join(b)
					continue
				}
			}
			if onlyNote(b.Text, b.Needs) && !signupsUsed.MatchString(b.Text+"\n"+b.Needs) {
				continue
			}
		}
		if i := slices.IndexFunc(out, func(o Blocker) bool { return sameNeed(o, b) || saidAgain(o, b) }); i >= 0 {
			out[i].join(b)
			continue
		}
		out = append(out, b)
	}
	slices.SortStableFunc(out, func(a, b Blocker) int { return b.Since.Compare(a.Since) })
	return out
}

// join adds one that needs the same.
func (b *Blocker) join(other Blocker) {
	b.Same = append(b.Same, other.ID)
	if other.Since.Before(b.First) {
		b.First = other.Since
	}
}

// hostNeeded is the request for the host that a blocked fact wants opened.
func hostNeeded(b Blocker, hosts []HostAsk) *HostAsk {
	if !opensHost.MatchString(b.Needs + " " + b.Text) {
		return nil
	}
	named := names(b.Needs)
	if len(named) == 0 {
		named = names(b.Text)
	}
	for i, h := range hosts {
		if slices.Contains(named, h.Host) {
			return &hosts[i]
		}
	}
	return nil
}

// onlyOpens reports whether a blocked fact needs nothing of a person but the way to host.
func onlyOpens(b Blocker, host string) bool {
	text := cmp.Or(b.Needs, b.Text)
	if slices.ContainsFunc(names(text), func(name string) bool { return name != host && strings.Contains(name, ".") }) {
		return false // it is about another host as well
	}
	if b.Needs == "" {
		asks := personAsked.FindStringIndex(text)
		if asks == nil {
			return true
		}
		text = text[asks[1]:]
	}
	return !slices.ContainsFunc(nextNeeds.Split(purpose.ReplaceAllString(text, ""), -1), func(need string) bool {
		return !slices.Contains(names(need), host) && personHas.MatchString(clicks.ReplaceAllString(need, " "))
	})
}

// sameNeed reports whether one answer does for both: the same error of two checks, or the
// same need, where one may say a little more than the other. Hosts, addresses and numbers
// in it have to be the same.
func sameNeed(a, b Blocker) bool {
	if a.Kind == BlockerHost || b.Kind == BlockerHost {
		return false
	}
	if a.Kind == BlockerFailed || b.Kind == BlockerFailed {
		return a.Kind == b.Kind && a.Text != "" && a.Text == b.Text
	}
	x, y := a.need(), b.need()
	if x == y {
		return x != ""
	}
	if !slices.Equal(names(x), names(y)) {
		return false
	}
	v, w := words(x), words(y)
	if len(v) > len(w) {
		v, w = w, v
	}
	if len(v) == 0 || (len(v) == 1 || a.Needs == "" && b.Needs == "") && len(v) != len(w) {
		return false
	}
	for _, word := range v {
		if !slices.Contains(w, word) {
			return false
		}
	}
	return len(v)*10 >= len(w)*6
}

// saidAgain reports whether two blocked facts of one check need the same, where one leaves
// something out: the check wrote it down again, corrected or shorter.
func saidAgain(a, b Blocker) bool {
	if a.Kind != BlockerFact || b.Kind != BlockerFact || a.IntentID == 0 || a.IntentID != b.IntentID {
		return false
	}
	x, y := purpose.ReplaceAllString(a.need(), ""), purpose.ReplaceAllString(b.need(), "")
	within := func(less, more []string) bool {
		return !slices.ContainsFunc(less, func(s string) bool { return !slices.Contains(more, s) })
	}
	v, w := words(x), words(y)
	return len(v) > 0 && len(w) > 0 && (within(v, w) && within(names(x), names(y)) || within(w, v) && within(names(y), names(x)))
}

// WantsAccount reports whether a test account that AutoAR has may be all that is needed.
func (b Blocker) WantsAccount() bool {
	need := nameLike.ReplaceAllString(purpose.ReplaceAllString(b.need(), ""), " ")
	return (b.Kind == BlockerQuestion || b.Kind == BlockerFact) && accountNeed.MatchString(need) && !ownersOnly.MatchString(need)
}

// WantsSignups reports whether a blocker is about the addresses for sign-ups, which its hunt may
// have used up. An admin can allow more.
func (b Blocker) WantsSignups() bool {
	text := b.Text + "\n" + b.Needs
	return (b.Kind == BlockerQuestion || b.Kind == BlockerFact) && (strings.Contains(text, "signup_mail") || signupsUsed.MatchString(text))
}

// HostToOpen is the one host that a blocker asks a person to open, "" when it is not that
// clear. The name comes out of an agent's text and one click opens it, so there is nothing to
// guess: no second name, no address, no port, no pattern and no other sign beside the name.
func (b Blocker) HostToOpen() string {
	if b.Kind != BlockerQuestion && b.Kind != BlockerFact {
		return ""
	}
	need, host := purpose.ReplaceAllString(b.need(), ""), ""
	for _, word := range strings.FieldsFunc(need, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("\"'`,;()<>“”‘’–—", r)
	}) {
		if word = strings.TrimRight(word, ".:!?"); !strings.ContainsAny(word, ".:/@*%\\[]") {
			continue // a word like any other
		}
		name := plainHost.FindStringSubmatch(word)
		if name == nil || host != "" && host != strings.ToLower(name[1]) || len(name[1]) > 253 {
			return ""
		}
		host = strings.ToLower(name[1])
	}
	if host == "" {
		return ""
	}
	for _, part := range nextNeeds.Split(need, -1) {
		before, after, here := strings.Cut(strings.ToLower(part), host)
		// "an account with access to ..." asks for the account.
		if here && asksToOpen.MatchString(before+" "+after) && !accountNeed.MatchString(before) && !ownersOnly.MatchString(before) {
			return host
		}
	}
	return ""
}

// need is what a blocker asks for, in its own words.
func (b Blocker) need() string {
	if b.Needs != "" {
		return b.Needs
	}
	text, _, _ := strings.Cut(b.Text, " (this intent is pausing;")
	return strings.TrimPrefix(text, "OPERATOR INPUT REQUESTED: ")
}

var nameLike = regexp.MustCompile(`[\w+-]+(?:[.@:/][\w+-]+)+|\b\w*\d\w*\b`)

// names are the hosts, addresses, paths and numbers in s.
func names(s string) []string {
	out := nameLike.FindAllString(strings.ToLower(s), -1)
	slices.Sort(out)
	return slices.Compact(out)
}

// fillers carry nothing of what is needed.
var fillers = strings.Fields("a an the of in on at to for from by with and or is are be been was it its this that these there " +
	"can must should would will need require please operator person human someone provide supply give valid work which i we you my")

// words are the others in s, without fillers and endings.
func words(s string) []string {
	var out []string
	s = nameLike.ReplaceAllString(strings.ToLower(s), " ")
	for _, word := range strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) }) {
		out = append(out, stem(word))
	}
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), func(word string) bool {
		return slices.ContainsFunc(fillers, func(f string) bool { return stem(f) == word })
	})
}

func stem(word string) string {
	for _, end := range []string{"ing", "ied", "ies", "ed", "es", "y", "s", "e"} {
		if short, ok := strings.CutSuffix(word, end); ok && len(short) > 2 {
			return short
		}
	}
	return word
}

// The reservation of a host (package intercept): one check at a time changes something on a
// host, and the others wait for it. No person can do anything about that.
var (
	// The reservation itself. The word alone may be what a target offers: a flat, a hotel.
	leaseWord  = regexp.MustCompile(`(?i)\bleases?\b|\bwait_for_lease\b|\b(?:mutation|mutating|host) reservations?\b`)
	leaseSense = regexp.MustCompile(`(?i)\b(?:mutation|mutating|per[- ]host|wait_for_lease|intents?|holders?|held|free|freed|releas\w+|stale|heartbeats?)\b`)
	// Who has it, and what else a part of a need that is only about it says.
	leaseHolder = regexp.MustCompile(`(?i)\b(?:leases?|reserv\w+|hold\w*|held|intents?|checks?|workers?|free\w*|releas\w+|stale|expir\w+|laps\w+|heartbeats?|ttl|wait\w*)\b`)
	leaseTalk   = regexp.MustCompile(`(?i)\b(?:` + strings.Join([]string{
		`(?:an)?other (?:running )?(?:intents?|checks?|workers?|holders?)|no longer|any ?more|right now|tim(?:es?|ed) ?out`,
		`wait_for_lease|leases?|reserv(?:ations?|ed|es)|mutation|mutating|stateful|exclusive|write|per|hosts?|targets?`,
		`hold(?:ers?|s|ing)?|held|intents?|checks?|workers?|heartbeats?|ttl`,
		`free[ds]?|releas(?:e|ed|es|ing)|stale|expir(?:e|ed|es|y)|laps(?:e|ed|es)|clear(?:s|ed)?|gone`,
		`finish(?:e[ds])?|complet(?:e|ed|es)|end(?:s|ed)?|stop(?:s|ped)?|done|available|acquir(?:e|ed|able)|obtain(?:ed|able)?|returns?|succeeds?|taken?|gets?|got|becomes?`,
		`wait(?:s|ed|ing)?|retry|re-?run|resume|continue|try|again|once|when|whenever|while|until|till|unless|if|after|before|first|still|yet|currently|current|active|running|concurrent|same`,
		`a|an|the|it|its|their|this|that|is|are|was|be|been|being|has|have|had|of|on|for|from|to|by|with|without|in|at|as|or|no|none|not|any|seconds?|secs?|minutes?|mins?|s`,
	}, "|") + `)\b`)
	// What only the reservation has, whatever else the part says.
	leaseOwn   = regexp.MustCompile(`(?i)\b(?:(?:mutation|mutating|host) (?:leases?|reservations?)|wait_for_lease|lease_status|holder(?:_intent_id|s)?|heartbeat\w*)\b`)
	compounds  = regexp.MustCompile(`\w+(?:-\w+)+`) // "cookie-only" needs no cookie, "cookie-only with" asks for nothing
	leaseNames = regexp.MustCompile(`(?i)(?:https?://)?\b[\w-]+(?:\.[\w-]+)+(?::\d+)?(?:/[\w./-]*)?|#?\b\d\w*\b`)

	// "then run it again": what the check does itself once it has the host, unless that asks
	// for something after all.
	ownStep = regexp.MustCompile(`(?i)^(?:go(?:es)? on|(?:re-?)?(?:try|run|play|send|do|test|read|start|check|issue|submit|apply)|continue|proceed|resume|repeat|perform|execute|finish|complete|` +
		`fire|verify|compare|probe|call|create|delete|update|change|patch|post|put|get|attempt|launch|exercise|measure|observe|restore|revert)\b`)
	stepAsks = regexp.MustCompile(`(?i)\b(?:(?:an?|one|two|new|fresh|second|third|another|other|different|valid|paid|real|working) (?:[\w-]+ ){0,2}|test )` +
		`(?:accounts?|credentials?|passwords?|log[- ]?ins?|sessions?|cookies?|tokens?|keys?|cards?|plans?|subscriptions?|licen[cs]es?|invit\w+|roles?|admins?|tenants?|members?|users?|devices?|apk|ipa|hosts?)\b`)
	// The same without an article ("with admin credentials", "as tenant B"), and a host that has
	// to be open. What the check has already asks for nothing.
	stepWith = regexp.MustCompile(`(?i)\bopen(?:s|ed)?\b|\b(?:with|using|as|needs?) (?:[\w-]+ ){0,3}?` +
		`(?:accounts?|credentials?|passwords?|log[- ]?ins?|sessions?|cookies?|tokens?|keys?|cards?|plans?|subscriptions?|licen[cs]es?|invit\w+|roles?|admins?|tenants?|members?|devices?|apk|ipa|files?|documents?|certificates?)\b`)
	goesOn  = regexp.MustCompile(`(?i)^(?:go(?:es)? on|continue|proceed|resume) with\b`)
	stepHas = regexp.MustCompile(`(?i)\b(?:same|existing|current|own|my|its|saved|stored|recorded)\b`)
)

// asksInStep reports whether what a check does itself needs something that it may not have.
// It reads the codes that come to its own addresses with signup_mail.
func asksInStep(text string) bool {
	return clicks.MatchString(text) || ownersOnly.MatchString(text) && !strings.Contains(text, "signup_mail") || personAsked.MatchString(compounds.ReplaceAllString(text, " ")) || stepAsks.MatchString(text) ||
		slices.ContainsFunc(stepWith.FindAllString(goesOn.ReplaceAllString(text, ""), -1), func(s string) bool { return !stepHas.MatchString(s) })
}

// OnlyLease reports whether a need is nothing but the reservation of a host: nothing is left
// of it without the words about the reservation, who has it, the host, the wait and what the
// check does afterwards. What is unclear is more than that.
func OnlyLease(need string) bool {
	return strings.TrimSpace(need) != "" && WithoutLease(need) == ""
}

// WithoutLease is a need without its parts that are only about the reservation of a host.
func WithoutLease(need string) string {
	if !leaseWord.MatchString(need) || !leaseSense.MatchString(need) {
		return need
	}
	var out []needPart
	parts := needParts(need)
	dropped, after := false, false // the part before is left out, and "then" came: what the check does itself, to the end of the line
	for i, p := range parts {
		after = after && !p.first
		names := leaseNames.FindAllString(p.text, -1)
		rest := leaseNames.ReplaceAllString(p.text, " ")
		only := !strings.Contains(p.text, "@") && !hasLetter(leaseTalk.ReplaceAllString(rest, " "))
		gives := personHas.MatchString(compounds.ReplaceAllString(rest, " "))
		if dropped && !p.first && (p.lead == "so" || p.lead == "then" || p.lead == "to") {
			after = true
		}
		switch {
		case after:
			only = !asksInStep(p.text) && (ownStep.MatchString(p.text) || !gives)
		case only && leaseHolder.MatchString(rest):
			// "app.example.com is free": the reservation, when the part beside it says so.
			only = leaseWord.MatchString(rest) || dropped || i+1 < len(parts) && leaseWord.MatchString(parts[i+1].text)
		case dropped && only && len(names) == 0: // "and continue"
		case dropped && only && !hasLetter(rest):
			only = goesOnWith(parts[i-1].text, names[0])
		default:
			only = leaseOwn.MatchString(rest) && !gives && !strings.Contains(p.text, "@")
		}
		if dropped = only; !only {
			out = append(out, p)
		}
	}
	if len(out) == len(parts) {
		return need
	}
	var b strings.Builder
	for i, p := range out {
		if i > 0 {
			b.WriteString(strings.TrimRight(" "+p.lead, " ") + " ")
		}
		b.WriteString(p.text)
	}
	return strings.TrimRight(b.String(), " ,;")
}

// goesOnWith reports whether name is one more of the hosts or checks that a part ends with,
// and not a host that is needed besides.
func goesOnWith(part, name string) bool {
	at := leaseNames.FindAllStringIndex(part, -1)
	if len(at) == 0 {
		return false
	}
	last := at[len(at)-1]
	return strings.Trim(part[last[1]:], " ,") == "" && strings.Contains(part[last[0]:last[1]], ".") == strings.Contains(name, ".")
}

// needPart is one of the things a need lists, and the word that joins it to the one before.
type needPart struct {
	lead, text string
	first      bool // of its line
}

// needParts takes a need apart at the signs and words between two needs. What stands in
// brackets belongs to the part before it; "or" leaves a choice, so that stays together.
func needParts(need string) []needPart {
	var out []needPart
	for _, line := range strings.Split(need, "\n") {
		var part needPart
		var text []string
		end := func(lead string) {
			if len(text) > 0 {
				part.text = strings.Join(text, " ")
				out = append(out, part)
				part, text = needPart{}, nil
			}
			part.lead = lead
		}
		part.first = true
		depth, all := 0, strings.Fields(line)
		for i, word := range all {
			if low := strings.ToLower(word); depth == 0 &&
				(low == "and" || low == "plus" || low == "then" || low == "so" || low == "to" && i+1 < len(all) && ownStep.MatchString(all[i+1])) {
				end(low)
				continue
			}
			text = append(text, word)
			depth = max(0, depth+strings.Count(word, "(")-strings.Count(word, ")"))
			if depth == 0 && strings.ContainsAny(word[len(word)-1:], ",;.") {
				end("")
			}
		}
		end("")
	}
	return out
}

func hasLetter(s string) bool { return strings.ContainsFunc(s, unicode.IsLetter) }
