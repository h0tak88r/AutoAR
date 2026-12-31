package db

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Which of the things that stopped a check need a person, and which of them are one and the
// same. A question, a failed check and a request for a host say so by what they are. A
// blocked fact is free text of an agent, so its rules are careful: it stays a note only when
// it says that the target does not offer something and names nothing a person could give, or
// when it needs nothing but the reservation of a host (OnlyLease) or what the hunt gets by
// itself (ownWay). What is unclear is shown.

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

	// A need for exactly that: the way to a host is opened. \x00 stands for its name (hostLists).
	asksToOpen = regexp.MustCompile(`(?i)\b(?:open(?:s|ed|ing)?|unblock\w*|allow\w*|approv\w*|permi\w*|grant\w*|access|egress|reach\w*|scope|(?:white|allow)list\w*)\b|` +
		`\badd(?:s|ed|ing)?\s(?:[^.;]{0,60}\b(?:exact_)?hosts?\b|\x00)`)
	aboutHosts = regexp.MustCompile(`(?i)\b(?:hosts?|exact_host|network_access|egress|scope|(?:white|allow)list\w*)\b`)
	anyHosts   = regexp.MustCompile(`(?i)\b(?:hosts|exact_host|egress)\b`)

	// One name of the Internet, bare or as an address without anything behind it.
	plainHost = regexp.MustCompile(`(?i)^(?:https?://)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9]))/?$`)
	// Something like one that no click opens: a pattern, a port, a path, an address, a wrong sign.
	oddHost = regexp.MustCompile(`(?i)[*@\\\[]|%[0-9a-f]{2}|://|\w\.\w\w|^\d+\.\d+\.\d+\.\d+`)
	// mut.py and shared/hosts.json are files of the hunt, although .py and .sh are countries.
	fileName = regexp.MustCompile(`(?i)^(?:[\w-]+/)*[\w-]+\.(?:json|txt|csv|py|sh|js|md|log|zip|html?|xml|ya?ml|map)$`)
	// What parts the words in which a name can stand, and what stands between two of a list.
	hostWord = regexp.MustCompile("[^\\s\\p{Z}\"'`,;()<>“”‘’–—]+")
	hostGap  = regexp.MustCompile("(?i)^[\\s\"'`“”‘’]*(?:\\([^()]{0,80}\\))?[\\s,()\"'`“”‘’]*(?:(?:and|or|plus|&|/|as well as)[\\s\"'`“”‘’]*)?$")

	// What says that a host is closed for the hunt, and what only sounds like it.
	saysClosed = regexp.MustCompile(`(?i)\b(?:closed|den(?:y|ies|ied)|refus(?:ed|es)|unlisted|not (?:listed|open|opened|approved|allowed)|` +
		`(?:out[- ]of|outside|not (?:in|within|part of))[- ](?:of )?(?:the |its |this )?(?:[\w']+ )?scope|blocked by (?:the )?(?:[\w-]+ )?(?:guard|gate|scope|egress))\b`)
	otherwise = regexp.MustCompile(`(?i)\b(?:sign[- ]?ups?|registrations?|connections?)\b[^.;,]{0,20}\b(?:closed|refused|denied)\b`)
	// "a.example.org is closed" and "a.example.org (closed)" are about the name before it, and so
	// is what a new part of the sentence follows on: "a.example.org, which the guard denied, and
	// b.example.org".
	closedIsIt = regexp.MustCompile(`(?i)^\W*(?:(?:each|both|all) )?(?:is|are|was|were|stays?|stayed|remains?|returned|returns|answered|answers|got|gets)\s+(?:[\w-]+\s+){0,2}(?:\w+=)?$|^\s*(?:[(:=→]|->|-)[^()]*$`)
	nextClause = regexp.MustCompile(`(?i)[,:)]\s*\w|\b(?:and|but|while|so|because|whereas)\b`)
	sentences  = regexp.MustCompile(`[;\n]|\.\s`)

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
		b.First, b.Hosts = b.Since, b.hostsToOpen()
		if b.Kind == BlockerFact {
			// A question about it is shown: its check stands still until somebody answers.
			if OnlyLease(b.need()) {
				continue
			}
			if ownWay(b.Text, b.Needs) {
				continue
			}
			b.Needs = WithoutLease(b.Needs)
			if ask, done := hostNeeded(b, hosts); done {
				continue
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
		if i := slices.IndexFunc(out, func(o Blocker) bool {
			return sameNeed(o, b) || saidAgain(o, b) || stillBlocked(o, b) || o.opensAny() && b.opensAny()
		}); i >= 0 {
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
	for _, host := range other.Hosts {
		if b.Kind != BlockerHost && !slices.Contains(b.Hosts, host) {
			b.Hosts = append(b.Hosts, host)
		}
	}
}

// hostNeeded looks for the hosts that a blocked fact wants opened among the requests. It is
// done when a person has decided about all of them since, or refused them before, and it needs
// nothing else. ask is a request that still waits, when every host has one or is decided.
func hostNeeded(b Blocker, hosts []HostAsk) (ask *HostAsk, done bool) {
	if !opensHost.MatchString(b.Needs + " " + b.Text) {
		return nil, false
	}
	named := b.Hosts
	if len(named) < 2 {
		if len(named) == 0 {
			named = names(b.Needs)
		}
		if len(named) == 0 {
			named = names(b.Text)
		}
		i := slices.IndexFunc(hosts, func(h HostAsk) bool { return slices.Contains(named, h.Host) })
		if i < 0 {
			return nil, false
		}
		named = []string{hosts[i].Host}
	}
	for _, name := range named {
		i := slices.IndexFunc(hosts, func(h HostAsk) bool { return h.Host == name })
		switch {
		case i < 0:
			return nil, false
		case hosts[i].Open:
			ask = cmp.Or(ask, &hosts[i])
		case !hosts[i].Denied && !hosts[i].Decided.After(b.Since):
			return nil, false
		}
	}
	return ask, ask == nil && onlyOpens(b, named)
}

// onlyOpens reports whether a blocked fact needs nothing of a person but the way to hosts.
func onlyOpens(b Blocker, hosts []string) bool {
	text := cmp.Or(b.Needs, b.Text)
	if slices.ContainsFunc(names(text), func(name string) bool { return !slices.Contains(hosts, name) && strings.Contains(name, ".") }) {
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
		here := slices.ContainsFunc(names(need), func(name string) bool { return slices.Contains(hosts, name) })
		return !here && personHas.MatchString(clicks.ReplaceAllString(need, " "))
	})
}

// opensAny reports whether all that a blocker needs is that new hosts are opened, in general:
// it names none. Such needs are one, however each check words it.
func (b Blocker) opensAny() bool {
	if b.Kind != BlockerQuestion && b.Kind != BlockerFact {
		return false
	}
	need := purpose.ReplaceAllString(b.need(), "")
	_, lists, odd := hostLists(need)
	return len(lists) == 0 && !odd && asksToOpen.MatchString(need) && anyHosts.MatchString(need) && onlyOpens(Blocker{Needs: need}, nil)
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

var (
	staysBlocked = regexp.MustCompile(`(?i)\b(?:still|remains?|stays?)\s+blocked\b`)
	nodeNumber   = regexp.MustCompile(`#(\d+)\b`)
	supersedes   = regexp.MustCompile(`(?i)\bsupersed(?:es|ing)\s+(?:the\s+)?(?:(?:blocked|open|earlier|older)\s+)*(?:facts?|blockers?)\s+(` + proofNumbers + `)`)
)

// stillBlocked reports whether the later of two blocked facts says that the other one is
// blocked still: the hunt tried another way and needs the same as before.
func stillBlocked(a, b Blocker) bool {
	if a.Kind != BlockerFact || b.Kind != BlockerFact {
		return false
	}
	if a.ID < b.ID {
		a, b = b, a
	}
	return slices.ContainsFunc(proofParts.Split(a.Text, -1), func(part string) bool {
		return staysBlocked.MatchString(part) && slices.ContainsFunc(nodeNumber.FindAllStringSubmatch(part, -1), func(m []string) bool {
			return m[1] == strconv.FormatInt(b.ID, 10)
		})
	})
}

// supersededBy returns the numbers of the facts before the fact id that its summary replaces.
// One that replaces only a part of another leaves it open.
func supersededBy(id int64, summary string) (out []int64) {
	for _, m := range supersedes.FindAllStringSubmatch(summary, -1) {
		for _, d := range proofDigits.FindAllString(m[1], -1) {
			if n, err := strconv.ParseInt(d, 10, 64); err == nil && n < id {
				out = append(out, n)
			}
		}
	}
	return out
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

// hostsToOpen are the hosts that a blocker asks a person to open. The names come out of an
// agent's text and a click opens them, so there is nothing to guess: only plain names, no
// address, port, pattern or other sign with them. A need that names none may be about the
// hosts that the text says are closed.
func (b Blocker) hostsToOpen() (out []string) {
	if b.Kind != BlockerQuestion && b.Kind != BlockerFact {
		return nil
	}
	add := func(hosts []string) {
		for _, host := range hosts {
			if !slices.Contains(out, host) {
				out = append(out, host)
			}
		}
	}
	marked, lists, odd := hostLists(purpose.ReplaceAllString(b.need(), ""))
	asks, next := false, 0
	for _, part := range nextNeeds.Split(marked, -1) {
		before, _, here := strings.Cut(part, "\x00")
		// "an account with access to ..." asks for the account.
		if asksToOpen.MatchString(part) && !accountNeed.MatchString(before) && !ownersOnly.MatchString(before) {
			if asks = true; here {
				add(lists[next])
			}
		}
		next += strings.Count(part, "\x00")
	}
	if about := aboutHosts.MatchString(b.Needs + " " + b.Text); about && len(out) == 0 && (b.Needs == "" || asks && len(lists) == 0 && !odd) {
		add(closedHosts(b.Text))
	}
	return out
}

// hostLists finds the plain host names in s, those of one list together. marked is s with \x00
// for each list. odd reports that s also has something like a name that is none.
func hostLists(s string) (marked string, lists [][]string, odd bool) {
	var b strings.Builder
	end := 0 // of the last list, in s
	for _, at := range hostWord.FindAllStringIndex(s, -1) {
		word := strings.TrimRight(s[at[0]:at[1]], ".:!?")
		name := plainHost.FindStringSubmatch(word)
		if file := fileName.MatchString(word) && word != "crt.sh"; file || name == nil || len(name[1]) > 253 {
			odd = odd || !file && oddHost.MatchString(word)
			continue
		}
		host := strings.ToLower(name[1])
		if n := len(lists); n > 0 && hostGap.MatchString(s[end:at[0]]) {
			lists[n-1] = append(lists[n-1], host)
		} else {
			b.WriteString(s[end:at[0]] + "\x00")
			lists = append(lists, []string{host})
		}
		end = at[0] + len(word)
	}
	return b.String() + s[end:], lists, odd
}

// closedHosts are the hosts in text that it says are closed for the hunt. A host that it only
// names beside them is none.
func closedHosts(text string) (out []string) {
	for _, sentence := range sentences.Split(otherwise.ReplaceAllString(text, " "), -1) {
		marked, lists, _ := hostLists(sentence)
		closed := make([]bool, len(lists))
		for i, words := range strings.Split(marked, "\x00") { // before list i
			for _, at := range saysClosed.FindAllStringIndex(words, -1) {
				if i < len(lists) && (i == 0 || !closedIsIt.MatchString(words[:at[0]]) && !nextClause.MatchString(words[at[1]:])) {
					closed[i] = true
				} else if i > 0 {
					closed[i-1] = true
				}
			}
		}
		for i, list := range lists {
			if closed[i] {
				out = append(out, list...)
			}
		}
	}
	return out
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
	// The same said as something that is done then: "and mut.py executed", "and the DELETE test run".
	ownStepDone = regexp.MustCompile(`(?i)(?:\b(?:scripts?|probes?|tests?|matrix|sequence|battery|replays?)|[\w-]\.(?:py|sh|js)) (?:(?:is|are|was|were|has|have|been|be|to|can|then) ){0,3}` +
		`(?:(?:re-?)?(?:executed|run|sent|performed|played|tried|tested)|completed|finished|done)(?: (?:again|once|there))?[\s,;.]*$`)
	// "a session must be created by an intent holding the lease": another check signs in.
	checkSignsIn = regexp.MustCompile(`(?i)\b(?:sessions?|log[- ]?ins?|sign[- ]?ins?|cookies?)\b.*\bby (?:an?|another|any) (?:intent|check|worker) (?:that |which )?(?:holding|holds|has|with) the (?:\S+ ){0,3}?(?:leases?|reservations?)\b`)
	goesOn       = regexp.MustCompile(`(?i)^(?:go(?:es)? on|continue|proceed|resume) with\b`)
	stepHas      = regexp.MustCompile(`(?i)\b(?:same|existing|current|own|my|its|saved|stored|recorded)\b`)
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
	signsIn := false               // another check does what the part before says
	for i, p := range parts {
		after = after && !p.first
		other := signsIn && !p.first && strings.HasPrefix(strings.ToLower(p.text), "or ") // what would do as well
		names := leaseNames.FindAllString(p.text, -1)
		rest := leaseNames.ReplaceAllString(p.text, " ")
		only := !strings.Contains(p.text, "@") && !hasLetter(leaseTalk.ReplaceAllString(rest, " "))
		gives := personHas.MatchString(compounds.ReplaceAllString(rest, " "))
		if dropped && !p.first && (p.lead == "so" || p.lead == "then" || p.lead == "to") {
			after = true
		}
		said := compounds.ReplaceAllString(p.text, " ")
		signsIn = checkSignsIn.MatchString(p.text) && !clicks.MatchString(said) && !ownersOnly.MatchString(said)
		switch {
		case signsIn || other:
			only = true
		case after:
			only = !asksInStep(p.text) && (ownStep.MatchString(p.text) || !gives)
		case only && leaseHolder.MatchString(rest):
			// "app.example.com is free": the reservation, when the part beside it says so.
			only = leaseWord.MatchString(rest) || dropped || i+1 < len(parts) && leaseWord.MatchString(parts[i+1].text)
		case dropped && only && len(names) == 0: // "and continue"
		case dropped && only && !hasLetter(rest):
			only = goesOnWith(parts[i-1].text, names[0])
		case dropped && ownStepDone.MatchString(p.text):
			only = !gives && !strings.Contains(p.text, "@") && !asksInStep(rest)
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

// What a hunt waits for without a person: its own check of deletions, the end of a block or of
// a limit on sign-ins, and a session of one of its accounts that has run out.
var (
	engineNeed = regexp.MustCompile(`(?i)\b(?:delet(?:e|ion)|overwrite)[- ]guard\b|\b(?:hunt|engine)(?:[- ]engine)? (?:must|has to|needs to|should|would have to) (?:recogni[sz]e|accept|allow|permit|know)\b`)
	blockEnds  = regexp.MustCompile(`(?i)\bwaf\b[^.;]{0,100}\b(?:lift(?:s|ed)|clear(?:s|ed)?|ends|ended|gone|expire[ds]?)\b|\bunblocked by (?:the )?(?:[\w-]+ )?waf\b|\b(?:log[- ]?in|sign[- ]?in|per-ip)\s(?:rate )?(?:throttl\w*|limits?)\b`)
	signsAgain = regexp.MustCompile(`(?i)\bsessions?\b.*\bre-?(?:auth\w*|log[- ]?in)\b`)
	// A token of an account it has, and what only the report writer among the agents can do.
	mintsToken = regexp.MustCompile(`(?i)\b(?:tokens?|pats?)\s+can\s+be\s+(?:minted|created|made|issued)\b`)
	writerOnly = regexp.MustCompile(`\b(?:bind_finding_traffic|update_finding_report)\b`)
	sessionFor = regexp.MustCompile(`(?i)^(?:an? )?(?:(?:valid|fresh|live|new|working) )?(?:[\w./-]+ ){0,4}sessions?\b`)
	// What only a person has, or a further account. "(or operator grants)" is about a reservation,
	// which no person can give.
	personOnly = regexp.MustCompile(`(?i)\b(?:operator|person|human|someone|somebody|you|manual(?:ly)?|linked browser|captchas?|phones?|sms|2fa|mfa|totp|otp|codes?|purchas\w*|pay\w*|paid|cards?|plans?|subscri\w*|licen[cs]es?|apk|ipa|devices?|vpn|proxy|(?:white|allow)list\w*|approv\w*)\b|` +
		`\b(?:second|third|another|additional|other|different|extra|new) (?:[\w-]+ ){0,2}(?:accounts?|users?|tenants?|members?|identit(?:y|ies)|mailbox(?:es)?|addresses)\b`)
	leaseGrant = regexp.MustCompile(`(?i)\blease free \(or (?:an? |the )?operator grants?[^)]*\)`)
	// A Host header that names a host outside the scope: its request is never sent, and the check
	// does as well with a name that nobody owns (server.checkRaw).
	hostHeader = regexp.MustCompile(`(?i)\bhost[- ]headers?\b|\bvhosts?\b`)
	guardsHost = regexp.MustCompile(`(?i)\b(?:scope|egress)[- ]guard\b|\b(?:out[- ]of|outside|not in)\b[^.;]{0,20}\bscope\b|\begress denied\b`)
)

// ownWay reports whether the hunt gets what a blocked fact needs by itself, or nobody can give it.
func ownWay(text, needs string) bool {
	needs = strings.TrimSpace(leaseGrant.ReplaceAllString(needs, "lease free"))
	if needs == "" {
		return writerOnly.MatchString(text)
	}
	if hostHeader.MatchString(needs) && guardsHost.MatchString(text+"\n"+needs) && !accountNeed.MatchString(needs) && !ownersOnly.MatchString(needs) {
		return true
	}
	if personOnly.MatchString(needs) {
		return false
	}
	return writerOnly.MatchString(needs) || mintsToken.MatchString(needs) || engineNeed.MatchString(needs) || blockEnds.MatchString(needs) || signsAgain.MatchString(needs) || sessionFor.MatchString(needs) && blockEnds.MatchString(text)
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
