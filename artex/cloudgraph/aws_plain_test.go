package cloudgraph

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// plain is the documented logic of IAM, written down again without any shortcut: one request, of
// which everything is known, and the statements one after the other. It judges the evaluator,
// which has to answer the same without knowing all of the request.
type plain struct {
	action, resource string
	keys             map[string][]string // in lower case; a key that is not there is absent
}

func plainGlob(p, s string) bool {
	switch {
	case p == "":
		return s == ""
	case p[0] == '*':
		return plainGlob(p[1:], s) || s != "" && plainGlob(p, s[1:])
	}
	return s != "" && (p[0] == '?' || p[0] == s[0]) && plainGlob(p[1:], s[1:])
}

// fill puts the values of variables into a text. It gives false when one has none.
func (q *plain) fill(s string, variables bool) (string, bool) {
	for variables {
		before, rest, ok := strings.Cut(s, "${")
		if !ok {
			break
		}
		name, after, _ := strings.Cut(rest, "}")
		key, standard, has := strings.Cut(name, ", ")
		values := q.keys[strings.ToLower(key)]
		if len(values) != 1 && !has {
			return "", false
		}
		if len(values) == 1 {
			standard = values[0]
		}
		s = before + strings.Trim(standard, "'") + after
	}
	return s, true
}

func (q *plain) condition(c awsCondition, variables bool) bool {
	operator, values := strings.ToLower(c.Operator), q.keys[strings.ToLower(c.Key)]
	if operator == "null" {
		return (c.Values[0] == "true") == (len(values) == 0)
	}
	operator, every := strings.CutPrefix(operator, "forallvalues:")
	operator, any := strings.CutPrefix(operator, "foranyvalue:")
	operator, exists := strings.CutSuffix(operator, "ifexists")
	positive := strings.Replace(operator, "not", "", 1)
	negated := positive != operator
	if len(values) == 0 {
		return exists || every || negated && !any
	}
	one := func(value string) bool {
		found := slices.ContainsFunc(c.Values, func(want string) bool {
			want, ok := q.fill(want, variables)
			switch {
			case !ok:
				return false
			case positive == "stringequals":
				return want == value
			case positive == "bool", positive == "stringequalsignorecase":
				return strings.EqualFold(want, value)
			case positive == "stringlike":
				return plainGlob(want, value)
			case positive == "ipaddress":
				return netip.MustParsePrefix(want).Contains(netip.MustParseAddr(value))
			case positive == "arnlike":
				a, b := strings.SplitN(want, ":", 6), strings.SplitN(value, ":", 6)
				for i := range a {
					if len(b) != 6 || !plainGlob(a[i], b[i]) {
						return false
					}
				}
				return true
			}
			panic(operator)
		})
		return found != negated
	}
	if every {
		return !slices.ContainsFunc(values, func(value string) bool { return !one(value) })
	}
	return slices.ContainsFunc(values, one)
}

// applies tells whether a statement is about the request. Who asks is not looked at.
func (q *plain) applies(s awsStatement, variables bool) bool {
	action := func(p string) bool { return plainGlob(strings.ToLower(p), strings.ToLower(q.action)) }
	resource := func(p string) bool {
		p, ok := q.fill(p, variables)
		if n := strings.Count(p, ":"); strings.HasPrefix(p, "arn:") && n < 5 {
			p += strings.Repeat(":*", 5-n)
		}
		return ok && plainGlob(p, q.resource)
	}
	if len(s.Actions) > 0 && !slices.ContainsFunc(s.Actions, action) || slices.ContainsFunc(s.NotActions, action) {
		return false
	}
	if len(s.Resources) > 0 && !slices.ContainsFunc(s.Resources, resource) || slices.ContainsFunc(s.NotResources, resource) {
		return false
	}
	return !slices.ContainsFunc(s.Conditions, func(c awsCondition) bool { return !q.condition(c, variables) })
}

// decide gives what a set of policies says: an allow and an explicit deny.
func (q *plain) decide(docs ...*awsDocument) (allow, deny bool) {
	for _, doc := range docs {
		for _, s := range doc.Statements {
			if q.applies(s, doc.Variables) {
				allow, deny = allow || !s.Deny, deny || s.Deny
			}
		}
	}
	return allow, deny
}

// plainIdentity is an identity with everything that is about it.
type plainIdentity struct {
	arn, account string
	policies     []*awsDocument // of the identity and its groups
	boundary     *awsDocument
	levels       []*awsDocument // of the organization; none for the management account
}

// may gives the decision of the account of the caller. With given a trust policy names the
// identity, and no policy of its own has to allow it.
func (p *plainIdentity) may(q *plain, given bool) bool {
	allow, deny := q.decide(p.policies...)
	if p.boundary != nil {
		allows, denies := q.decide(p.boundary)
		allow, deny = allow && allows, deny || denies
		if given && strings.Contains(p.arn, ":role/") {
			given = allows
		}
	}
	for _, level := range p.levels {
		allows, denies := q.decide(level)
		allow, given, deny = allow && allows, given && allows, deny || denies
	}
	return (allow || given) && !deny
}

// assumes gives the decision about sts:AssumeRole with both sides. The guard is a resource
// control policy over the role.
func (p *plainIdentity) assumes(q *plain, account string, trust, guard *awsDocument) bool {
	named, delegated := false, false
	for _, s := range trust.Statements {
		if !q.applies(s, trust.Variables) {
			continue
		}
		for _, who := range s.Principals {
			whole := who.Value == "arn:aws:iam::"+p.account+":root" || who.Value == p.account
			if (whole || who.Value == p.arn || who.Value == "*") && s.Deny {
				return false
			}
			named, delegated = named || who.Value == p.arn || who.Value == "*", delegated || whole
		}
	}
	if _, denies := q.decide(guard); denies {
		return false
	}
	return named && account == p.account && p.may(q, true) || (named || delegated) && p.may(q, false)
}

// awsDice makes small policies that are likely to say something about each other.
type awsDice struct{ *rand.Rand }

func (d awsDice) one(list ...string) string { return list[d.IntN(len(list))] }

func (d awsDice) some(list ...string) (out []string) {
	for range 1 + d.IntN(2) {
		out = append(out, d.one(list...))
	}
	return out
}

var awsPlainARNs = []string{
	"arn:aws:iam::111122223333:user/staff/dana", "arn:aws:iam::111122223333:role/ci",
	"arn:aws:iam::111122223333:role/app/deploy", "arn:aws:iam::444455556666:role/ci",
}

func (d awsDice) condition() awsCondition {
	set := func(operator, key string, values ...string) awsCondition {
		return awsCondition{Operator: operator, Key: key, Values: values}
	}
	text := func() string {
		out := d.one("StringEquals", "StringNotEquals", "StringLike", "StringNotLike", "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase") + d.one("", "", "IfExists")
		if d.IntN(5) == 0 {
			out = "ForAnyValue:" + out
		} else if d.IntN(6) == 0 && !strings.Contains(out, "Not") { // the documentation says two things about the others
			out = "ForAllValues:" + out
		}
		return out
	}
	switch d.IntN(9) {
	case 0:
		return set(d.one("Bool", "BoolIfExists"), "aws:MultiFactorAuthPresent", d.one("true", "false"))
	case 1:
		return set(d.one("IpAddress", "NotIpAddress"), "aws:SourceIp", d.one("10.0.0.0/8", "192.0.2.0/24", "0.0.0.0/0"))
	case 2:
		return set(d.one("ArnLike", "ArnNotLike", "ArnLikeIfExists"), "aws:PrincipalArn", d.some(append([]string{"arn:aws:iam::*:role/*", "arn:aws:iam::111122223333:*"}, awsPlainARNs...)...)...)
	case 3:
		return set("Null", d.one("aws:MultiFactorAuthPresent", "aws:username", "aws:PrincipalTag/team", "iam:PassedToService"), d.one("true", "false"))
	case 4:
		return set(text(), "aws:UserName", d.some("dana", "da*", "DANA", "ci")...)
	case 5:
		return set(text(), "aws:PrincipalAccount", d.some(awsHome, awsOther, "1*")...)
	case 6:
		return set("Bool", "aws:SecureTransport", d.one("true", "false"))
	case 7:
		return set(text(), "aws:PrincipalTag/team", d.some("ci", "deploy", "*", "${aws:username}")...)
	}
	return set(text(), "iam:PassedToService", d.some("ec2.amazonaws.com", "lambda.amazonaws.com", "*.amazonaws.com")...)
}

func (d awsDice) statement(deny bool) awsStatement {
	s := awsStatement{Deny: deny}
	if actions := d.some("*", "*:*", "iam:*", "IAM:passrole", "iam:P??sRole", "iam:*Role*", "iam:PutRolePolicy", "sts:AssumeRole", "sts:*", "s3:*", "*Role"); d.IntN(5) == 0 {
		s.NotActions = actions
	} else {
		s.Actions = actions
	}
	if resources := d.some("*", "arn:aws:iam", "arn:aws:iam::*:role/*", "arn:aws:iam::*:role/c?", "arn:aws:iam::*:role/app/*", "arn:aws:iam::444455556666:*",
		awsPlainARNs[1], awsPlainARNs[2], "arn:aws:iam::111122223333:role/CI", "arn:aws:iam::*:role/${aws:PrincipalTag/team, 'ci'}"); d.IntN(5) == 0 {
		s.NotResources = resources
	} else {
		if d.IntN(6) == 0 {
			resources = append(resources, d.one("arn:aws:iam::*:role/${aws:PrincipalTag/team}", "arn:aws:iam::*:*/${aws:username}"))
		}
		s.Resources = resources
	}
	for d.IntN(3) == 0 {
		s.Conditions = append(s.Conditions, d.condition())
	}
	return s
}

// document makes a policy. A wide one allows everything first, as a limit mostly does.
func (d awsDice) document(wide bool) *awsDocument {
	doc := &awsDocument{Name: "p", Variables: d.IntN(6) > 0}
	if wide {
		doc.Statements = append(doc.Statements, awsStatements("Allow * on *")...)
	}
	for range d.IntN(4) {
		doc.Statements = append(doc.Statements, d.statement(d.IntN(3) == 0))
	}
	return doc
}

func (d awsDice) trust() *awsDocument {
	doc := d.document(false)
	for i := range doc.Statements {
		s := &doc.Statements[i]
		s.Resources, s.NotResources, s.NotActions, s.Actions = nil, nil, nil, d.some("sts:AssumeRole", "sts:*", "*", "sts:TagSession")
		for _, value := range d.some(append([]string{"*", awsHome, "arn:aws:iam::111122223333:root", "arn:aws:iam::444455556666:root"}, awsPlainARNs...)...) {
			s.Principals = append(s.Principals, awsPrincipal{"AWS", value})
		}
	}
	return doc
}

// The evaluator does not know the second factor, the address and the tags of a request. What it
// says for certain has to hold for each value of them, and what it leaves open may differ.
func TestAWSAgainstPlainLogic(t *testing.T) {
	const rounds = 400
	keep := func(doc *awsDocument) *awsDocument { // the evaluator completes ARNs in place
		return policyClone(doc)
	}
	var answers [2][3]int
	failed := 0
	fail := func(round int, format string, args ...any) {
		if failed++; failed <= 5 {
			t.Errorf("round %d: %s", round, fmt.Sprintf(format, args...))
		}
	}
	for round := range rounds {
		d := awsDice{rand.New(rand.NewPCG(1, uint64(round)))}
		c := NewCollector(Limits{})
		managed, grouped, limit := d.document(false), d.document(false), d.document(d.IntN(3) > 0)
		levels := []*awsDocument{d.document(true), d.document(d.IntN(4) > 0), d.document(true)}
		management := d.IntN(5) == 0
		guard := &awsDocument{Variables: true}
		if d.IntN(3) == 0 {
			s := d.statement(true)
			s.Principals = []awsPrincipal{{"AWS", "*"}}
			guard.Statements = append(guard.Statements, s)
		}
		awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{awsARN("policy/managed"): {Current: keep(managed)}, awsARN("policy/limit"): {Current: keep(limit)}})
		awsKeep(t, c, kindAWSUnit, map[string]awsUnit{
			awsHome: {Kind: "account", Parent: "ou-1", Guards: []string{"p-2", "p-rcp"}, Listed: true, Management: management},
			"ou-1":  {Kind: "ou", Parent: "r-1", Guards: []string{"p-1"}, Listed: true}, "r-1": {Kind: "root", Guards: []string{"p-0"}, Listed: true},
		})
		awsKeep(t, c, kindAWSGuard, map[string]awsGuard{
			"p-0": {Name: "0", Document: keep(levels[0])}, "p-1": {Name: "1", Document: keep(levels[1])}, "p-2": {Name: "2", Document: keep(levels[2])},
			"p-rcp": {Name: "rcp", Resource: true, Document: keep(guard)},
		})
		awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{awsARN("group/team"): {Inline: []awsDocument{*keep(grouped)}}})
		if management {
			levels = nil
		}
		people := map[string]*plainIdentity{}
		trusts := map[string]*awsDocument{}
		for _, arn := range awsPlainARNs {
			p := &plainIdentity{arn: arn, account: strings.Split(arn, ":")[4]}
			own := d.document(false)
			p.policies = []*awsDocument{own}
			id := awsIdentity{Inline: []awsDocument{*keep(own)}}
			if p.account == awsHome {
				p.levels = levels
				if d.IntN(2) == 0 {
					p.policies, id.Attached = append(p.policies, managed), []string{awsARN("policy/managed")}
				}
				if d.IntN(3) == 0 {
					p.boundary, id.Boundary = limit, awsARN("policy/limit")
				}
			}
			if strings.Contains(arn, ":user/") {
				p.policies, id.Groups = append(p.policies, grouped), []string{"team"}
			} else {
				trusts[arn] = d.trust()
				id.Trust = keep(trusts[arn])
			}
			people[arn] = p
			awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{arn: id})
		}
		v := awsViewOf(c)
		edges := map[[3]string]answer{}
		g := v.b.finish()
		for _, e := range g.edges {
			edges[[3]string{g.nodes[e.from].id, e.kind.name, g.nodes[e.to].id}] = max(unknown, answerOf(e.status != statusConditional))
		}
		worlds := func(p *plainIdentity, action, resource, service string, each func(q *plain) bool) (some, every bool) {
			every = true
			for _, factor := range []string{"", "true", "false"} {
				for _, address := range []string{"10.1.2.3", "192.0.2.1"} {
					for _, team := range []string{"", "ci", "app/deploy", "deploy"} {
						keys := map[string][]string{"aws:sourceip": {address}, "aws:principalarn": {p.arn}, "aws:principalaccount": {p.account}, "aws:securetransport": {"true"}}
						for key, value := range map[string]string{"aws:multifactorauthpresent": factor, "aws:principaltag/team": team, "iam:passedtoservice": service} {
							if value != "" {
								keys[key] = []string{value}
							}
						}
						if strings.Contains(p.arn, ":user/") {
							keys["aws:username"] = []string{lastPart(p.arn)}
						}
						one := each(&plain{action: action, resource: resource, keys: keys})
						some, every = some || one, every && one
					}
				}
			}
			return some, every
		}
		for _, who := range awsPlainARNs {
			p, s := people[who], v.subjects[who]
			for _, action := range []string{"iam:PassRole", "iam:PutRolePolicy", "sts:AssumeRole"} {
				service := ""
				if action == "iam:PassRole" {
					service = d.one("ec2.amazonaws.com", "lambda.amazonaws.com")
				}
				context := map[string][]string{"iam:passedtoservice": nil}
				if service != "" {
					context["iam:passedtoservice"] = []string{service}
				}
				all := v.ask(s, awsAsk{action: awsAction(action), resource: "arn:aws:iam::111122223333:role/*", context: context})
				for _, resource := range awsPlainARNs[1:] {
					some, every := worlds(p, action, resource, service, func(q *plain) bool { return p.may(q, false) })
					got := v.ask(s, awsAsk{action: awsAction(action), resource: resource, context: context})
					answers[0][got.answer]++
					if got.answer == yes && !every || got.answer == no && some || got.mixed {
						fail(round, "%s %s on %s: got %+v, but some %v, every %v", who, action, resource, got, some, every)
					}
					if strings.Contains(resource, awsHome) && (all.answer == yes && !every || all.answer == no && some) {
						fail(round, "%s %s on every role: got %+v, but for %s some %v, every %v", who, action, all, resource, some, every)
					}
				}
			}
			for _, role := range awsPlainARNs[1:] {
				if x := v.subjects[role]; !s.literal && role != who && x.account == s.account {
					want := v.ask(s, awsAsk{action: awsAction("iam:UpdateAssumeRolePolicy"), resource: role}).answer
					if got := edges[[3]string{who, "iam:UpdateAssumeRolePolicy", role}]; got != want {
						fail(round, "%s changes the trust of %s: the edge is %d, the answer is %d", who, role, got, want)
					}
				}
				if role == who {
					continue
				}
				x, over := v.subjects[role], &awsDocument{}
				if x.account == awsHome && !management {
					over = guard
				}
				some, every := worlds(p, "sts:AssumeRole", role, "", func(q *plain) bool { return p.assumes(q, x.account, trusts[role], over) })
				got := v.assume(s, x)
				answers[1][got.answer]++
				if edge := edges[[3]string{who, "sts:AssumeRole", role}]; !s.literal && edge != got.answer && edges[[3]string{"aws:public", "sts:AssumeRole", role}] == no {
					fail(round, "%s assumes %s: the edge is %d, the answer is %d", who, role, edge, got.answer)
				}
				if got.answer == yes && !every || got.answer == no && some {
					fail(round, "%s assumes %s: got %+v, but some %v, every %v", who, role, got, some, every)
				}
			}
		}
	}
	for i, what := range []string{"asks", "assumes"} {
		for a, n := range answers[i] {
			if n < rounds/10 {
				t.Errorf("%s: only %d answers are %d, so the policies are too much alike", what, n, a)
			}
		}
	}
	t.Logf("no, unknown, yes: %v, %d failures", answers, failed)
}

func policyClone(doc *awsDocument) *awsDocument {
	out := *doc
	out.Statements = slices.Clone(doc.Statements)
	for i := range out.Statements {
		s := &out.Statements[i]
		s.Resources, s.NotResources = slices.Clone(s.Resources), slices.Clone(s.NotResources)
	}
	return &out
}
