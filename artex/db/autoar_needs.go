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
// it says that the target does not offer something and names nothing a person could give.
// What is unclear is shown.

var (
	// What the target does not offer, or only the target or its program can change.
	targetLacks = regexp.MustCompile(`(?i)` + strings.Join([]string{
		// no sign-up
		`\b(?:sign[- ]?ups?|registrations?)\b[^.;,]{0,40}\b(?:clos(?:ed|es)|disabled|unavailable|not (?:offered|available|open|possible|enabled|public)|(?:re-?)?open(?:s|ed)?|enabled|becomes? available)\b`,
		`\b(?:no|closed|disabled)\b (?:public |open |self[- ]?)?(?:sign[- ]?ups?|registrations?)\b`,
		`\b(?:does not|doesn't|do not) (?:offer|allow|have) (?:a |any |public |open |self[- ]?)*(?:sign[- ]?ups?|registrations?)\b`,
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
			if ask := hostNeeded(b, hosts); ask != nil && !ask.Open {
				if ask.Decided.After(b.Since) || ask.Denied && onlyOpens(b, ask.Host) {
					continue // a person has decided about that host since, or refused it before
				}
			} else if ask != nil {
				i := slices.IndexFunc(out, func(o Blocker) bool { return o.Kind == BlockerHost && o.Host == ask.Host })
				if i >= 0 {
					out[i].join(b)
					continue
				}
			}
			if onlyNote(b.Text, b.Needs) {
				continue
			}
		}
		if i := slices.IndexFunc(out, func(o Blocker) bool { return sameNeed(o, b) }); i >= 0 {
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

// WantsAccount reports whether a test account that AutoAR has may be all that is needed.
func (b Blocker) WantsAccount() bool {
	need := nameLike.ReplaceAllString(purpose.ReplaceAllString(b.need(), ""), " ")
	return (b.Kind == BlockerQuestion || b.Kind == BlockerFact) && accountNeed.MatchString(need) && !ownersOnly.MatchString(need)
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
