package cloudgraph

import (
	"encoding/binary"
	"maps"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// awsActions are the actions that the rules ask for. An action is known by its number, so
// that a statement can say with a few bits which of them it is about. The tables of rules
// fill the list when the program starts; it does not change after that.
var (
	awsActions   = []string{"*"}
	awsActionNum = map[string]int{"*": 0}
)

// awsEverything is the number of all actions together.
const awsEverything = 0

func awsAction(name string) int {
	key := strings.ToLower(name)
	n, ok := awsActionNum[key]
	if !ok {
		n = len(awsActions)
		awsActionNum[key] = n
		awsActions = append(awsActions, name)
	}
	return n
}

// awsMask is a set of actions.
type awsMask [4]uint64

func (m *awsMask) add(o awsMask) {
	for i := range m {
		m[i] |= o[i]
	}
}

func (m *awsMask) set(n int)      { m[n/64] |= 1 << (n % 64) }
func (m *awsMask) has(n int) bool { return m[n/64]&(1<<(n%64)) != 0 }

// awsRule is a statement, prepared for questions.
type awsRule struct {
	*awsStatement
	source    string // the policy, as it is shown
	policy    string // its ARN; empty for an inline policy
	number    int    // position in the policy, from 1
	variables bool
	about     awsMask
	tests     []awsTest
}

// awsTest is a condition with its operator taken apart.
type awsTest struct {
	*awsCondition
	key      string // in lower case
	base     string // the operator in lower case, without the parts below
	set      string // forallvalues, foranyvalue or empty
	not      bool
	ifExists bool
}

const (
	awsForAll = "forallvalues"
	awsForAny = "foranyvalue"
)

func newAWSTest(c *awsCondition) awsTest {
	t := awsTest{awsCondition: c, key: strings.ToLower(c.Key), base: strings.ToLower(c.Operator)}
	if set, base, ok := strings.Cut(t.base, ":"); ok {
		t.set, t.base = set, base
	}
	t.base, t.ifExists = strings.CutSuffix(t.base, "ifexists")
	if t.not = strings.Contains(t.base, "not"); t.not {
		t.base = strings.Replace(t.base, "not", "", 1)
	}
	return t
}

// compile prepares the statements of a policy. It leaves out what no rule asks for.
func (v *awsView) compile(doc *awsDocument, from awsRule) []*awsRule {
	if doc == nil {
		return nil
	}
	if doc.Unreadable {
		v.b.note(noteAWSUnreadable)
	}
	var out []*awsRule
	for i := range doc.Statements {
		r := from
		r.awsStatement, r.number, r.variables = &doc.Statements[i], i+1, doc.Variables
		if !v.b.spend(1 + len(r.Actions) + len(r.NotActions) + len(r.Resources) + len(r.NotResources) + len(r.Conditions)) {
			break
		}
		for _, pattern := range r.Actions {
			r.about.add(v.mask(pattern))
		}
		if len(r.NotActions) > 0 {
			var but awsMask
			for _, pattern := range r.NotActions {
				but.add(v.mask(pattern))
			}
			for n := range awsActions {
				if n != awsEverything && !but.has(n) {
					r.about.set(n)
				}
			}
		}
		if r.Deny {
			r.about.set(awsEverything) // it takes something away from everything
		}
		if r.about == (awsMask{}) {
			continue
		}
		for j := range r.Resources {
			r.Resources[j] = completeARN(r.Resources[j])
		}
		for j := range r.NotResources {
			r.NotResources[j] = completeARN(r.NotResources[j])
		}
		for j := range r.Conditions {
			r.tests = append(r.tests, newAWSTest(&r.Conditions[j]))
		}
		out = append(out, &r)
	}
	return out
}

// mask gives the actions that a pattern stands for.
func (v *awsView) mask(pattern string) awsMask {
	pattern = strings.ToLower(pattern)
	if pattern == "*:*" {
		pattern = "*" // the same with the service written out
	}
	m, ok := v.masks[pattern]
	if !ok {
		for n, name := range awsActions {
			if v.b.like(pattern, strings.ToLower(name)) {
				m.set(n)
			}
		}
		v.masks[pattern] = m
	}
	return m
}

// completeARN adds the fields that a short ARN in a policy leaves out.
func completeARN(s string) string {
	if n := strings.Count(s, ":"); n < 5 && strings.HasPrefix(s, "arn:") {
		return s + strings.Repeat(":*", 5-n)
	}
	return s
}

// awsAsk is one question about an identity.
type awsAsk struct {
	action   int
	resource string // an ARN, a pattern for many ARNs, or "*" for an action that has no resource
	// some says that one of the pattern is enough, because the caller chooses the name of what
	// it creates. Without it the answer is about each of them.
	some    bool
	given   bool                // a trust policy names the identity, so that only limits count
	user    bool                // with given: it is a user, whom a missing allow in the boundary does not limit
	loose   bool                // as if the conditions had the values that allow the most
	context map[string][]string // values of condition keys, in lower case; no value: the key is absent
}

// awsReason is what an answer rests on. It becomes a text only when an edge needs it.
type awsReason struct {
	rule     *awsRule
	action   int
	resource string
	cond     *awsCondition
	text     string // the whole text when there is no rule
	open     bool
}

// awsVerdict is the answer to a question.
type awsVerdict struct {
	answer   answer
	mixed    bool // it is not the same for all that the pattern stands for; the answer is unknown then
	verified bool
	by       []awsReason
	blocked  *awsReason // what takes away a right that a policy gives
	part     bool       // with some: it holds for a part of the names only
}

// and gives the answer when both are needed.
func (a awsVerdict) and(b awsVerdict) awsVerdict {
	if a.answer == no {
		return a
	}
	if b.answer == no {
		return b
	}
	return awsVerdict{
		answer: min(a.answer, b.answer), mixed: a.mixed || b.mixed, verified: a.verified && b.verified,
		by: slices.Concat(a.by, b.by), part: a.part || b.part,
	}
}

// or gives the better one of two alternatives.
func (a awsVerdict) or(b awsVerdict) awsVerdict {
	rank := func(x awsVerdict) int {
		switch {
		case x.answer == yes && x.verified:
			return 5
		case x.answer == yes:
			return 4
		case x.mixed:
			return 3
		case x.answer == unknown:
			return 2
		case x.blocked != nil:
			return 1
		}
		return 0
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// ask evaluates one question. Of the managed policies that somebody can attach, two give every
// right, so a condition has to keep out both.
func (v *awsView) ask(s *awsSubject, q awsAsk) awsVerdict {
	out := v.settled(s, q)
	if out.answer != yes && strings.HasPrefix(awsActions[q.action], "iam:Attach") {
		q.context = maps.Clone(q.context)
		if q.context == nil {
			q.context = map[string][]string{}
		}
		q.context["iam:policyarn"] = []string{"arn:" + s.partition + ":iam::aws:policy/IAMFullAccess"}
		out = out.or(v.settled(s, q))
	}
	if awsActions[q.action] == "iam:UpdateAssumeRolePolicy" && strings.Contains(q.resource, "*") && slices.ContainsFunc(out.by, func(r awsReason) bool {
		return r.cond != nil && strings.EqualFold(r.cond.Key, "iam:PermissionsBoundary")
	}) {
		out.mixed = true // each role has a boundary of its own
	}
	return out
}

// settled gives an answer that holds for one name when the caller can choose it. Each statement by
// itself may leave a part of the names, and all together none.
func (v *awsView) settled(s *awsSubject, q awsAsk) awsVerdict {
	out := v.answer(s, q)
	if out.answer == no || !out.part {
		return out
	}
	q.some = false
	return v.oneName(s, []awsStep{{{action: q.action}}}, "", q.resource, q.context, out.answer, func(name string) awsVerdict {
		q.resource = name
		return v.answer(s, q)
	})
}

// oneName gives the best answer that a name of a new resource gets for all steps about its type.
// No name gets a better one than most. The names that the simulator was asked about come first,
// because it confirms its answers. A name that a user or a role has already is none for a new one.
func (v *awsView) oneName(s *awsSubject, steps []awsStep, on, whole string, context map[string][]string, most answer, ask func(name string) awsVerdict) awsVerdict {
	var best awsVerdict
	var patterns []string
	try := func(name string) bool {
		if (on == "user" || on == "role") && v.names[awsName(s.account, on, name)] != nil && slices.ContainsFunc(patterns, func(p string) bool {
			return !strings.ContainsAny(lastPart(p), "*?") && v.b.like(p, name) // otherwise the name stands for many, and most of them are free
		}) {
			return v.b.spend(1)
		}
		if one := ask(name); !one.mixed { // the simulator can be asked about a pattern, which has to hold as a whole then
			best = best.or(one)
		}
		return best.answer < most && v.b.spend(1)
	}
	patterns, needs := v.choices(s, steps, on, whole, context)
	for _, step := range steps {
		for _, act := range step {
			for _, d := range s.decided[act.action] {
				if act.on == on && d.Decision == "allowed" && d.Resource != "*" && v.b.like(whole, d.Resource) && !try(d.Resource) {
					best.part = true
					return best
				}
			}
		}
	}
	key := whole + "\n" + strings.Join(patterns, "\n") // many identities have the same policies
	for _, need := range needs {
		key += "\n\n" + strings.Join(need, "\n")
	}
	known := v.fresh[key]
	again := v.b.spend(1+len(key)/16) && !slices.ContainsFunc(known.texts, func(name string) bool { return !try(name) })
	if again && !known.all {
		i := 0
		found := v.b.names(whole, patterns, needs, func(name string) bool {
			i++
			return i <= len(known.texts) || try(name)
		})
		size := len(key)
		for _, text := range found.texts {
			size += len(text) + 16
		}
		if v.b.spend(awsKept / 8 * size) { // for the memory
			v.fresh[key] = found
		}
		known = found
	}
	if best.answer == no && known.more {
		best = awsOpen("the policies have too many patterns to find a name that all of them allow")
	}
	best.part = true
	return best
}

// choices gives the patterns about these steps that some names for a new resource fit and others do
// not. A name has to fit at least one pattern of each list in needs, because nothing else in a
// policy or in a limit allows the step.
func (v *awsView) choices(s *awsSubject, steps []awsStep, on, whole string, context map[string][]string) (patterns []string, needs [][]string) {
	for _, step := range steps {
		from := func(rules []*awsRule, limits bool) {
			var need []string
			for _, act := range step {
				if act.on != on || len(s.decided[act.action]) > 0 {
					limits = false // it does without a name, or without a policy
				}
				if act.on != on || !v.b.spend(len(rules)/awsScanned) {
					continue
				}
				q := &awsAsk{action: act.action, resource: whole, context: context}
				for _, r := range rules {
					if !r.about.has(q.action) {
						continue
					}
					limits = limits && (r.Deny || len(r.NotResources) == 0)
					for _, list := range [][]string{r.Resources, r.NotResources} {
						for _, pattern := range list {
							state := yes
							if r.variables {
								pattern, state = v.expand(pattern, s, q)
							}
							if state == no {
								continue
							}
							if v.contains(pattern, whole) {
								limits = limits && r.Deny
							} else if v.meets(pattern, whole, true) {
								patterns = append(patterns, pattern)
								if !r.Deny {
									need = append(need, pattern)
								}
							}
						}
					}
				}
			}
			if limits {
				slices.Sort(need)
				needs = append(needs, slices.Compact(need))
			}
		}
		from(s.rules, true)
		if s.limit != nil {
			from(s.limit.rules, !s.limit.missing)
		}
		for _, level := range s.levels {
			from(level.rules, level.complete)
		}
		for _, act := range step {
			for _, d := range s.decided[act.action] {
				if act.on == on && d.Resource != "*" && v.b.like(whole, d.Resource) {
					patterns = append(patterns, d.Resource)
				}
			}
		}
	}
	slices.Sort(patterns)
	return slices.Compact(patterns), needs
}

// awsNames are texts that fit a pattern. All says that the search went to its end and does not have
// to be repeated, and more that this end was its bound, so that there may be others that differ.
type awsNames struct {
	texts     []string
	all, more bool
}

// awsNameSteps bounds the search for names in one list of patterns. Real policies need a few
// thousand steps, but the sets of patterns that a text can fit can also double with each pattern.
const awsNameSteps = 1 << 18

// names walks through all patterns together, one character after the other, and gives a shortest
// text for each set of patterns that a text can fit. Every text fits whole, in which a "*" stands for
// at least one character and never for a colon. Behind a colon it is a region, a revision or a name
// without a path, so it has no slash either, and no name ends with one. The text also fits a pattern
// of each list in needs. The search ends when use gives false.
func (b *builder) names(whole string, patterns []string, needs [][]string, use func(text string) bool) (out awsNames) {
	all := append([]string{strings.ReplaceAll(whole, "*", "?*")}, patterns...)
	needs = needs[:min(64, len(needs))]
	needed := make([]uint64, len(all)) // the lists that a pattern is in, as bits
	for n, need := range needs {
		for _, pattern := range need {
			if p, ok := slices.BinarySearch(patterns, pattern); ok {
				needed[p+1] |= 1 << n
			}
		}
	}
	flat := make([]bool, len(all[0]))
	for i := range flat {
		flat[i] = strings.HasSuffix(strings.TrimRight(all[0][:i], "?*"), ":")
	}
	colons := make([][]int, len(all)) // that are still to come from a position on
	for p, pattern := range all {
		colons[p] = make([]int, len(pattern)+1)
		for i := len(pattern) - 1; i >= 0; i-- {
			if colons[p][i] = colons[p][i+1]; pattern[i] == ':' {
				colons[p][i]++
			}
		}
	}
	// A place is the number of a pattern and a position in it.
	place := func(p, i int) uint64 { return uint64(p)<<32 | uint64(i) }
	at := func(x uint64) (p, i int, next byte) {
		p, i = int(x>>32), int(uint32(x))
		if i < len(all[p]) {
			next = all[p][i]
		}
		return p, i, next
	}
	type state struct {
		text   string
		places []uint64 // where the rest of the text can go on, sorted
	}
	var queue []state
	seen, ends := map[string]bool{}, map[string]bool{}
	first := func(set map[string]bool, places []uint64, slash bool) bool {
		key := make([]byte, 0, 1+4*len(places))
		if slash {
			key = append(key, '/')
		}
		for _, x := range places {
			key = binary.AppendUvarint(key, x)
		}
		if set[string(key)] {
			return false
		}
		set[string(key)] = true
		return true
	}
	enter := func(places []uint64, p, i int) []uint64 {
		places = append(places, place(p, i))
		for ; i < len(all[p]) && all[p][i] == '*'; i++ { // it can stand for nothing
			places = append(places, place(p, i+1))
		}
		return places
	}
	push := func(text string, places []uint64) {
		slices.Sort(places)
		if places[0]>>32 != 0 {
			return // it is no name of this kind
		}
		places = slices.Compact(places)
		_, i, _ := at(places[0])
		left := colons[0][i]
		// Behind a "*" that was reached, the places before it add nothing. In whole they do,
		// because its "*" does not stand for everything.
		keep, passed, fits := len(places), 0, uint64(0)
		for _, x := range slices.Backward(places) {
			p, i, next := at(x)
			if p > 0 && (p == passed || colons[p][i] > left) { // a name brings no colon
				continue
			}
			if next == '*' {
				passed = p
			}
			keep--
			places[keep] = x
			fits |= needed[p]
		}
		if places = places[keep:]; bits.OnesCount64(fits) == len(needs) && first(seen, places, strings.HasSuffix(text, "/")) {
			queue = append(queue, state{text, places})
		}
	}
	var begin []uint64
	for p := range all {
		begin = enter(begin, p, 0)
	}
	push("", begin)
	steps := 0
	for n := 0; n < len(queue); n++ {
		now := queue[n]
		queue[n].places = nil
		var next []byte // the characters that make a difference
		var fits []uint64
		free, end := false, false
		for _, x := range now.places {
			p, i, c := at(x)
			switch {
			case i == len(all[p]):
				end = end || p == 0
				fits = append(fits, x)
			case c != '*' && c != '?':
				next = append(next, c)
			case p == 0:
				free = true
			}
		}
		if end && !strings.HasSuffix(now.text, "/") && first(ends, fits, false) {
			out.texts = append(out.texts, now.text)
			if !use(now.text) {
				return out
			}
		}
		slices.Sort(next)
		next = slices.Compact(next)
		if free { // and one that no pattern has here
			const others = "xyzabcdefghijklmnopqrstuvwXYZABCDEFGHIJKLMNOPQRSTUVW0123456789-_.@=,+"
			if i := strings.IndexFunc(others, func(r rune) bool { return !slices.Contains(next, byte(r)) }); i >= 0 {
				next = slices.Insert(next, 0, others[i])
			}
		}
		cost := len(next)*len(now.places) + len(now.text)/16
		if steps += cost; steps > awsNameSteps || !b.spend(1+cost/2) {
			out.all, out.more = true, true
			return out
		}
		for _, c := range next {
			var places []uint64
			for _, x := range now.places {
				switch p, i, want := at(x); {
				case i == len(all[p]) || p == 0 && (want == '?' || want == '*') && (c == ':' || c == '/' && flat[i]):
				case want == '*':
					places = enter(places, p, i)
				case want == '?' || want == c:
					places = enter(places, p, i+1)
				}
			}
			if len(places) > 0 {
				push(now.text+string([]byte{c}), places)
			}
		}
	}
	out.all = true
	return out
}

// answer takes evidence of the simulator first, then an allow of the identity itself, then
// everything that can take it away. No limit ever gives a right.
func (v *awsView) answer(s *awsSubject, q awsAsk) awsVerdict {
	var maybe *awsReason
	if list := s.decided[q.action]; len(list) > 0 {
		out, open, final := v.simulated(list, s, &q)
		if final {
			return v.withValues(out, s, q)
		}
		if out.verified { // the simulator has looked at the boundary and the organization
			v.denials(&out, s, &q, q.resource)
			return v.withValues(out, s, q)
		}
		maybe = open
	}
	if q.given {
		return v.limits(awsVerdict{answer: yes}, s, &q, q.resource)
	}
	out := v.allowed(s.rules, s, &q, q.resource)
	if out.answer != no {
		out = v.limits(out, s, &q, q.resource)
	}
	if out.answer == no && out.blocked == nil && maybe != nil {
		return v.limits(awsVerdict{answer: unknown, by: []awsReason{*maybe}}, s, &q, q.resource)
	}
	return out
}

// withValues compares an answer of the simulator with the policies. Its output does not say which
// values it was given for the conditions, and it does not tell when a policy of the organization
// wanted one. So it does not settle what depends on a value that only the request has.
func (v *awsView) withValues(out awsVerdict, s *awsSubject, q awsAsk) awsVerdict {
	if out.mixed {
		return out // the question comes again for each resource
	}
	plain := *s
	plain.decided = nil
	own := v.answer(&plain, q)
	switch own.answer {
	case no:
		if q.loose = true; out.answer != no && v.answer(&plain, q).answer != no {
			return own
		}
	case unknown:
		if open := slices.DeleteFunc(slices.Clone(own.by), func(r awsReason) bool { return r.cond == nil || awsSimulated(r.cond.Key) }); len(open) > 0 {
			return awsVerdict{answer: unknown, by: slices.Concat(out.by, open), part: out.part}
		}
	}
	return out
}

// awsSimulated tells whether the simulator fills in a condition key itself.
func awsSimulated(key string) bool {
	switch key = strings.ToLower(key); key {
	case "aws:userid", "aws:username":
		return true
	}
	return strings.HasPrefix(key, "aws:principal") && !strings.HasPrefix(key, "aws:principaltag/")
}

// limits applies everything that can take a right away.
func (v *awsView) limits(out awsVerdict, s *awsSubject, q *awsAsk, resource string) awsVerdict {
	if v.denials(&out, s, q, resource) {
		return out
	}
	if s.limit != nil && !q.user {
		if s.limit.missing {
			out = out.and(awsOpen(s.limit.name + ": the exports do not have its document"))
		} else if !v.within(&out, s.limit.rules, s, q, resource, s.limit.name) {
			return out
		}
	}
	for _, level := range s.levels {
		if level.complete && !v.within(&out, level.rules, s, q, resource, "the service control policies of "+level.name) {
			return out
		}
	}
	return out
}

// denials applies the denies of every layer. It reports true when one takes the right away.
func (v *awsView) denials(out *awsVerdict, s *awsSubject, q *awsAsk, resource string) bool {
	if v.denied(out, s.rules, s, q, resource) || s.limit != nil && v.denied(out, s.limit.rules, s, q, resource) {
		return true
	}
	return slices.ContainsFunc(s.levels, func(level awsLevel) bool { return v.denied(out, level.rules, s, q, resource) })
}

// simulated looks for an answer of the policy simulator. A decision about "*" was made
// without a resource: it says that a policy allows or denies all, but not that nothing is
// allowed, and a deny for one resource does not show in it. A deny with NotResource shows in it
// and need not be about this one.
func (v *awsView) simulated(list []awsDecision, s *awsSubject, q *awsAsk) (out awsVerdict, maybe *awsReason, final bool) {
	out = awsVerdict{answer: yes}
	single := false
	for _, d := range list {
		same, about := d.Resource == q.resource, &awsReason{text: "policy simulation: " + d.Decision + " for " + awsActions[q.action] + " on " + d.Resource}
		allowed := d.Decision == "allowed"
		if !v.b.spend(1) {
			break
		}
		if !same && d.Resource != "*" {
			single = true
			same = q.some && allowed && v.b.like(q.resource, d.Resource)
			if !same {
				continue
			}
		}
		switch {
		case len(d.Missing) > 0:
			if allowed {
				about.text += ", which depends on " + strings.Join(d.Missing[:min(3, len(d.Missing))], ", ")
				about.open = true
				maybe = about
			}
		case allowed && same:
			return awsVerdict{answer: yes, verified: true, by: []awsReason{*about}, part: d.Resource != q.resource}, nil, true
		case allowed:
			out.verified, out.by = true, []awsReason{*about}
		case d.Decision == "explicitDeny" && !same && v.denies(s, q.action):
		case d.Decision == "explicitDeny" || same && !q.given:
			return awsVerdict{blocked: about}, nil, true
		}
	}
	if single && !q.some && strings.Contains(q.resource, "*") && q.resource != "*" {
		return awsVerdict{answer: unknown, mixed: true}, nil, true
	}
	return out, maybe, false
}

// denies tells whether a deny of an action is about all but some resources.
func (v *awsView) denies(s *awsSubject, action int) bool {
	if !v.b.spend(len(s.rules) / awsScanned) {
		return false
	}
	but := func(r *awsRule) bool { return r.Deny && r.about.has(action) && len(r.NotResources) > 0 }
	return slices.ContainsFunc(s.rules, but) || s.limit != nil && slices.ContainsFunc(s.limit.rules, but) ||
		slices.ContainsFunc(s.levels, func(l awsLevel) bool { return slices.ContainsFunc(l.rules, but) })
}

// awsScanned is how many statements about other actions are passed over in one step.
const awsScanned = 8

// allowed gives the best allow of a list of statements.
func (v *awsView) allowed(rules []*awsRule, s *awsSubject, q *awsAsk, resource string) (out awsVerdict) {
	if !v.b.spend(len(rules) / awsScanned) {
		return out
	}
	for _, r := range rules {
		if r.Deny || !r.about.has(q.action) {
			continue
		}
		if out = out.or(v.allows(r, s, q, resource)); out.answer == yes && !out.part {
			break
		}
	}
	return out
}

// allows gives what one statement allows.
func (v *awsView) allows(r *awsRule, s *awsSubject, q *awsAsk, resource string) awsVerdict {
	some, every, at := v.covers(r, r.Resources, s, q, resource)
	if some == no {
		return awsVerdict{}
	}
	c, open := v.conditions(r, s, q)
	if c == no {
		return awsVerdict{}
	}
	if every != some && !q.some {
		return awsVerdict{answer: unknown, mixed: true}
	}
	whole := every
	if q.some {
		whole = some
	}
	out := awsVerdict{answer: all(whole, c), by: append([]awsReason{{rule: r, action: q.action, resource: at}}, open...), part: every == no}
	if whole == unknown {
		out.by = append(out.by, awsReason{rule: r, action: q.action, resource: at, open: true})
	}
	return out
}

// denied applies the denies of a list of statements. It reports true when one takes the right
// away for certain.
func (v *awsView) denied(out *awsVerdict, rules []*awsRule, s *awsSubject, q *awsAsk, resource string) bool {
	if !v.b.spend(len(rules) / awsScanned) {
		*out = awsVerdict{}
		return true
	}
	for _, r := range rules {
		if !r.Deny || !r.about.has(q.action) {
			continue
		}
		some, every, at := v.covers(r, r.Resources, s, q, resource)
		if some == no {
			continue
		}
		c, open := v.conditions(r, s, q)
		switch {
		case c == no:
			continue
		case every == no && q.some: // another name is still free
			out.part = true
			continue
		case every != some && !q.some:
			out.answer, out.mixed = min(out.answer, unknown), true
			continue
		case all(every, c) == yes:
			*out = awsVerdict{blocked: &awsReason{rule: r, action: q.action, resource: at}}
			return true
		}
		if every == unknown {
			open = append(open, awsReason{rule: r, action: q.action, resource: at, open: true})
		}
		out.answer = min(out.answer, unknown)
		out.by = slices.Concat(out.by, open)
	}
	return false
}

// within applies a limit that has to allow the action as well. It reports false when it does
// not. Its allow is no ground of an edge, only what it leaves open is.
func (v *awsView) within(out *awsVerdict, rules []*awsRule, s *awsSubject, q *awsAsk, resource, name string) bool {
	limit := v.allowed(rules, s, q, resource)
	if limit.answer == no {
		*out = awsVerdict{blocked: &awsReason{text: name + " does not allow " + awsActions[q.action]}}
		return false
	}
	out.answer = min(out.answer, limit.answer)
	out.mixed, out.part = out.mixed || limit.mixed, out.part || limit.part
	for _, reason := range limit.by {
		if reason.open {
			out.by = append(slices.Clip(out.by), reason)
		}
	}
	return true
}

// covers tells whether a statement with these resources is about at least one of those that a
// pattern stands for, and whether it is about every one. For a single ARN both are the same.
func (v *awsView) covers(r *awsRule, patterns []string, s *awsSubject, q *awsAsk, resource string) (some, every answer, at string) {
	one := func(pattern string) (some, every answer) {
		state := yes
		if r.variables {
			pattern, state = v.expand(pattern, s, q)
		}
		if state == no || !v.meets(pattern, resource, q.some) {
			return no, no
		}
		if v.contains(pattern, resource) {
			return state, state
		}
		return state, no
	}
	if len(r.NotResources) > 0 {
		some, every = yes, yes
		for _, pattern := range r.NotResources {
			a, e := one(pattern)
			every, some = min(every, a.not()), min(some, e.not())
		}
		return some, every, "all but " + r.NotResources[0]
	}
	for _, pattern := range patterns { // a statement without a resource is about none
		a, e := one(pattern)
		if e > every || every == no && a > some {
			at = pattern
		}
		if some, every = max(some, a), max(every, e); every == yes {
			break
		}
	}
	return some, every, at
}

// contains tells whether every text of the pattern q is one of the pattern p.
func (v *awsView) contains(p, q string) bool {
	if p == "*" || p == q {
		return true
	}
	if strings.Contains(p, "?") && strings.Contains(q, "*") {
		return false // "?" stands for one character and not for any text
	}
	return v.b.like(p, q)
}

// meets tells whether a text exists that fits both patterns. The resource "*" is no pattern
// here: it stands for an action without a resource, for which only "*" counts. The names in a
// resource can be chosen freely when chosen is set, but they have no colon: a new role never
// fits a pattern for users.
func (v *awsView) meets(p, resource string, chosen bool) bool {
	if p == "*" {
		return true
	}
	if resource == "*" || !strings.Contains(resource, "*") {
		return v.b.like(p, resource)
	}
	if !strings.ContainsAny(p, "*?") {
		return v.b.like(resource, p)
	}
	a, _, _ := strings.Cut(strings.ReplaceAll(p, "?", "*"), "*")
	b, _, _ := strings.Cut(resource, "*")
	if !strings.HasPrefix(a, b) && !strings.HasPrefix(b, a) {
		return false
	}
	return v.b.spend(1+len(p)*len(resource)/16) && patternsMeet(p, resource, chosen)
}

// patternsMeet compares two patterns from their ends: row[j] says whether the rest of p and
// the rest of q from j on have a text in common. With noColon a "*" in q stands for no text
// with a colon in it.
func patternsMeet(p, q string, noColon bool) bool {
	row := make([]bool, len(q)+1)
	row[len(q)] = true
	for j := len(q) - 1; j >= 0 && q[j] == '*'; j-- {
		row[j] = true
	}
	for i := len(p) - 1; i >= 0; i-- {
		next := slices.Clone(row)
		row[len(q)] = p[i] == '*' && next[len(q)]
		for j := len(q) - 1; j >= 0; j-- {
			switch {
			case p[i] == '*':
				row[j] = next[j] || row[j+1]
			case q[j] == '*':
				row[j] = row[j+1] || next[j] && !(noColon && p[i] == ':')
			default:
				row[j] = (p[i] == '?' || q[j] == '?' || p[i] == q[j]) && next[j+1]
			}
		}
	}
	return row[0]
}

// expand puts in the values of policy variables. The answer is no when one has no value,
// because the element fits nothing then, and unknown when the exports do not say it.
func (v *awsView) expand(pattern string, s *awsSubject, q *awsAsk) (string, answer) {
	if !strings.Contains(pattern, "${") {
		return pattern, yes
	}
	var out strings.Builder
	state := yes
	for {
		before, rest, ok := strings.Cut(pattern, "${")
		out.WriteString(before)
		if !ok {
			return out.String(), state
		}
		name, after, ok := strings.Cut(rest, "}")
		if !ok {
			return "", no
		}
		pattern = after
		key, standard, hasStandard := strings.Cut(name, ",")
		switch key = strings.ToLower(strings.TrimSpace(key)); key {
		case "*", "?":
			out.WriteByte('?') // the character itself, and nothing longer
			continue
		case "$":
			out.WriteByte('$')
			continue
		}
		values, known := v.value(s, q, key)
		switch {
		case key == "aws:username" && s != nil && s.kind == "group":
			return "", no // each member has only the own name, which is no way to another user
		case !known:
			state = unknown
			out.WriteByte('*')
		case len(values) == 1:
			out.WriteString(values[0])
		case hasStandard:
			out.WriteString(strings.Trim(strings.TrimSpace(standard), "'"))
		default:
			return "", no
		}
	}
}

// value gives what is known of a condition key. Known without a value means that the request
// does not have the key.
func (v *awsView) value(s *awsSubject, q *awsAsk, key string) (values []string, known bool) {
	boundary := key == "iam:permissionsboundary" && strings.HasPrefix(awsActions[q.action], "iam:Put") && strings.HasSuffix(awsActions[q.action], "PermissionsBoundary")
	if values, known = q.context[key]; known && !boundary { // the key has the new one then, which the caller chooses
		return values, true
	}
	switch key {
	case "aws:securetransport":
		return []string{"true"}, true
	case "aws:viaawsservice", "aws:principalisawsservice":
		return []string{"false"}, true
	case "aws:resourceaccount":
		p, _ := awsParts(q.resource)
		return []string{p[4]}, isAccount(p[4])
	}
	if s == nil {
		return nil, false
	}
	action := awsActions[q.action]
	switch key {
	case "aws:principalaccount":
		return []string{s.account}, true
	case "aws:principalorgid":
		org := v.units[s.account].Org
		return []string{org}, org != ""
	case "iam:policyarn": // the caller chooses, and only the widest policy counts
		if strings.HasPrefix(action, "iam:Attach") {
			return []string{"arn:" + s.partition + awsAdminPolicy}, true
		}
		return nil, !strings.HasPrefix(action, "iam:Detach")
	case "iam:permissionsboundary":
		switch {
		case boundary:
			return []string{"arn:" + s.partition + awsAdminPolicy}, true
		case strings.HasSuffix(action, "PermissionsBoundary") && s.limit != nil:
			return []string{s.limit.arn}, true
		case action == "iam:UpdateAssumeRolePolicy": // the one of the role that changes
			if x := v.subjects[q.resource]; x != nil && x.limit != nil {
				return []string{x.limit.arn}, true
			}
			return nil, !strings.Contains(q.resource, "*")
		}
		return nil, true // none, unless the question says so
	}
	switch s.kind {
	case "user":
		switch key {
		case "aws:username":
			return []string{s.name}, true
		case "aws:userid":
			return []string{s.id}, s.id != ""
		case "aws:principaltype":
			return []string{"User"}, true
		case "aws:principalarn":
			return []string{s.arn}, true
		}
	case "role":
		switch key {
		case "aws:username":
			return nil, true
		case "aws:principaltype":
			return []string{"AssumedRole"}, true
		case "aws:principalarn":
			return []string{s.arn}, true
		}
	}
	return nil, false
}

// awsTested is the cost of a condition. One that stays open is a reason, which is copied a few
// times on its way to an edge.
const awsTested = 4

// conditions evaluates all conditions of a statement, and gives those that stay open.
func (v *awsView) conditions(r *awsRule, s *awsSubject, q *awsAsk) (out answer, open []awsReason) {
	if out = yes; q.loose && len(r.tests) > 0 {
		return answerOf(!r.Deny), nil
	}
	if !v.b.spend(awsTested * len(r.tests)) {
		return unknown, nil
	}
	for i := range r.tests {
		t := &r.tests[i]
		switch v.test(r, t, s, q) {
		case no:
			return no, nil
		case unknown:
			out = unknown
			open = append(open, awsReason{rule: r, action: q.action, cond: t.awsCondition, open: true})
		}
	}
	return out, open
}

func (v *awsView) test(r *awsRule, t *awsTest, s *awsSubject, q *awsAsk) answer {
	values, known := v.value(s, q, t.key)
	if !known || t.Hidden {
		return unknown
	}
	if t.base == "null" {
		absent := len(values) == 0
		return answerOf(slices.ContainsFunc(t.Values, func(want string) bool { return strings.EqualFold(want, "true") == absent }))
	}
	if len(values) == 0 {
		switch {
		case t.ifExists:
			return yes
		case t.set == awsForAll && t.not:
			return unknown // the documentation contradicts itself here
		case t.set == awsForAll:
			return yes
		}
		return answerOf(t.not && t.set != awsForAny)
	}
	out := no
	if t.set == awsForAll {
		out = yes
	}
	for _, value := range values {
		one := no
		for _, want := range t.Values {
			if !v.b.spend(1) {
				return unknown
			}
			state := yes
			if r.variables {
				want, state = v.expand(want, s, q)
			}
			if t.key == "iam:passedtoservice" {
				want = awsService(want) // the values that the ways ask for have no region and no country
			}
			one = max(one, min(state, v.compare(t.base, want, value, state)))
		}
		if t.not {
			one = one.not()
		}
		if t.set == awsForAll {
			out = min(out, one)
		} else {
			out = max(out, one)
		}
	}
	return out
}

// compare compares one value of a request with one of a policy. An operator that does not fit
// the value never matches, and an operator that is not known leaves it open.
func (v *awsView) compare(base, want, value string, state answer) answer {
	switch base {
	case "stringequals", "binaryequals":
		if state == unknown {
			return unknown // a part of it has no known value
		}
		return answerOf(want == value)
	case "stringequalsignorecase", "bool":
		if state == unknown {
			return unknown
		}
		return answerOf(strings.EqualFold(want, value))
	case "stringlike":
		return answerOf(v.b.like(want, value))
	case "arnequals", "arnlike":
		return answerOf(v.arnLike(want, value))
	case "ipaddress":
		return answerOf(inNetwork(want, value))
	}
	parse := func(s string) (float64, bool) {
		f, err := strconv.ParseFloat(s, 64)
		return f, err == nil
	}
	relation, ok := strings.CutPrefix(base, "numeric")
	if !ok {
		if relation, ok = strings.CutPrefix(base, "date"); !ok {
			return unknown
		}
		parse = awsDate
	}
	x, ok := parse(value)
	y, ok2 := parse(want)
	if !ok || !ok2 {
		return no
	}
	switch relation {
	case "equals":
		return answerOf(x == y)
	case "lessthan":
		return answerOf(x < y)
	case "lessthanequals":
		return answerOf(x <= y)
	case "greaterthan":
		return answerOf(x > y)
	case "greaterthanequals":
		return answerOf(x >= y)
	}
	return unknown
}

// arnLike compares field by field, so that a wildcard does not run over a colon.
func (v *awsView) arnLike(pattern, arn string) bool {
	p, a := strings.SplitN(pattern, ":", 6), strings.SplitN(arn, ":", 6)
	if len(p) != 6 || len(a) != 6 {
		return v.b.like(pattern, arn)
	}
	for i := range p {
		if !v.b.like(p[i], a[i]) {
			return false
		}
	}
	return true
}

func inNetwork(network, address string) bool {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	if p, err := netip.ParsePrefix(network); err == nil {
		return p.Contains(a)
	}
	n, err := netip.ParseAddr(network)
	return err == nil && n == a
}

// awsDate reads a date in ISO 8601 or in seconds since 1970.
func awsDate(s string) (float64, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04Z07:00", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return float64(t.Unix()), true
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

// everything tells whether statements allow every action on every resource, without a
// condition and without any deny that could apply.
func (v *awsView) everything(rules []*awsRule, s *awsSubject) awsVerdict {
	q := awsAsk{action: awsEverything, resource: "*"}
	out := v.allowed(rules, s, &q, "*")
	if out.answer != yes || !v.free(rules, s, &q) {
		return awsVerdict{}
	}
	return out
}

// free tells whether no deny of a list can apply to the identity.
func (v *awsView) free(rules []*awsRule, s *awsSubject, q *awsAsk) bool {
	return !slices.ContainsFunc(rules, func(r *awsRule) bool {
		if !r.Deny {
			return false
		}
		c, _ := v.conditions(r, s, q)
		return c != no
	})
}

// unlimited tells whether an identity has every right that the organization leaves to the account.
func (v *awsView) unlimited(s *awsSubject) awsVerdict {
	if s.limit != nil && !s.limit.open(v, s) {
		return awsVerdict{}
	}
	return v.everything(s.rules, s)
}

// administrator tells whether an identity has every right on everything, after all limits.
func (v *awsView) administrator(s *awsSubject) awsVerdict {
	out := v.unlimited(s)
	if out.answer == no {
		return out
	}
	for _, level := range s.levels {
		if !v.free(level.rules, s, &awsAsk{}) || level.complete && v.everything(level.rules, s).answer == no {
			return awsVerdict{}
		}
	}
	return out
}

// String writes a reason for the output.
func (r *awsReason) String() string {
	if r.rule == nil {
		return r.text
	}
	name := strconv.Quote(r.rule.Sid)
	if r.rule.Sid == "" {
		name = strconv.Itoa(r.rule.number)
	}
	effect := ": Allow "
	if r.rule.Deny {
		effect = ": Deny "
	}
	out := r.rule.source + ", statement " + name + effect + awsActions[r.action] + r.text
	if r.resource != "" {
		out += " on " + r.resource
	}
	switch {
	case r.cond != nil:
		out += " if " + r.cond.text()
	case r.open:
		out += ", where a policy variable has no known value"
	}
	return out
}

func (c *awsCondition) text() string {
	out := c.Operator + " " + c.Key
	if c.Hidden {
		return out
	}
	const shown = 3
	if out += " = " + strings.Join(c.Values[:min(shown, len(c.Values))], ", "); len(c.Values) > shown {
		out += " and " + strconv.Itoa(len(c.Values)-shown) + " more"
	}
	return out
}

// grounds gives the numbers of reasons in the order in which an edge has room for them: what
// decides, what is open, then the rest.
func (v *awsView) grounds(reasons ...awsReason) []int32 {
	out := make([]int32, 0, len(reasons))
	add := func(r awsReason) {
		n, ok := v.texts[r]
		if !ok {
			n = v.b.addGround(ground{text: r.String(), open: r.open})
			v.texts[r] = n
		}
		if !v.b.spend(1+len(out)/16) || !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	for i, r := range reasons {
		if i == 0 || r.open {
			add(r)
		}
	}
	for _, r := range reasons {
		add(r)
	}
	return out
}
