package cloudgraph

import (
	"context"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

const (
	awsHome  = "111122223333"
	awsOther = "444455556666"
)

// The action of no rule, to see that an action that is not asked for stays apart.
var awsGetObject = awsAction("s3:GetObject")

func awsARN(what string) string { return "arn:aws:iam::" + awsHome + ":" + what }

// awsStatements reads statements in the notation "Allow ACTIONS on RESOURCES if CONDITIONS"
// or "Allow ACTIONS to PRINCIPALS if CONDITIONS". Lists have commas, conditions a semicolon
// between them, "!" stands for the forms with Not and "|" for a comma inside of a value.
func awsStatements(lines ...string) []awsStatement {
	var out []awsStatement
	for _, line := range lines {
		var s awsStatement
		line, conditions, _ := strings.Cut(line, " if ")
		line, principals, _ := strings.Cut(line, " to ")
		line, resources, _ := strings.Cut(line, " on ")
		effect, actions, _ := strings.Cut(line, " ")
		s.Deny = effect == "Deny"
		list := func(text string, plain, not *[]string) {
			rest, but := strings.CutPrefix(text, "!")
			if but {
				plain = not
			}
			for one := range strings.SplitSeq(rest, ",") {
				if one != "" {
					*plain = append(*plain, strings.ReplaceAll(one, "|", ","))
				}
			}
		}
		list(actions, &s.Actions, &s.NotActions)
		list(resources, &s.Resources, &s.NotResources)
		var named, notNamed []string
		list(principals, &named, &notNamed)
		for _, p := range named {
			kind, value, _ := strings.Cut(p, ":")
			s.Principals = append(s.Principals, awsPrincipal{kind, value})
		}
		for _, p := range notNamed {
			kind, value, _ := strings.Cut(p, ":")
			s.NotPrincipals = append(s.NotPrincipals, awsPrincipal{kind, value})
		}
		for _, c := range strings.Split(conditions, "; ") {
			if c == "" {
				continue
			}
			left, values, _ := strings.Cut(c, " = ")
			operator, key, _ := strings.Cut(left, " ")
			one := awsCondition{Operator: operator, Key: key, Hidden: key == "sts:ExternalId"}
			if !one.Hidden {
				one.Values = strings.Split(values, ",")
			}
			s.Conditions = append(s.Conditions, one)
		}
		out = append(out, s)
	}
	return out
}

func awsDoc(lines ...string) *awsDocument {
	return &awsDocument{Variables: true, Statements: awsStatements(lines...)}
}

// awsInline gives an identity that has these statements in a policy of its own.
func awsInline(lines ...string) awsIdentity {
	doc := *awsDoc(lines...)
	doc.Name = "own"
	return awsIdentity{Inline: []awsDocument{doc}}
}

func awsRoleOf(trust *awsDocument, lines ...string) awsIdentity {
	role := awsInline(lines...)
	role.Trust = trust
	return role
}

// awsKeep stores records under their keys.
func awsKeep[T any](t testing.TB, c *Collector, kind string, records map[string]T) {
	t.Helper()
	for key, record := range inOrder(records) {
		if !c.put(kind, key, record) {
			t.Fatalf("%s %s was not kept", kind, key)
		}
	}
}

func awsViewOf(c *Collector) *awsView {
	b := newBuilder(context.Background(), c)
	b.aws()
	return b.awsView
}

func TestAWSAsk(t *testing.T) {
	const (
		dana, ci     = "user/staff/dana", "role/service/ci"
		target       = "arn:aws:iam::111122223333:role/app/deploy"
		pass         = "iam:PassRole"
		all          = "Allow * on *"
		guard        = "p-guard"
		unknownScope = "Allow iam:PassRole on arn:aws:iam::111122223333:role/${aws:PrincipalTag/team}/*"
	)
	type guards = map[string][]string // statements by level: root, unit, account
	for _, tt := range []struct {
		name     string
		who      string
		own      []string
		boundary []string
		scp      guards
		context  map[string][]string
		action   string
		resource string
		old      bool // Version 2008-10-17
		want     answer
	}{
		// 3.1 grammar
		{name: "nothing allows it", own: nil, want: no},
		{name: "exact", own: []string{"Allow iam:PassRole on " + target}, want: yes},
		{name: "action in another case", own: []string{"Allow IAM:passrole on " + target}, want: yes},
		{name: "another action", own: []string{"Allow iam:GetRole on *"}, want: no},
		{name: "action with a star inside", own: []string{"Allow iam:P*Role on *"}, want: yes},
		{name: "question mark is one character", own: []string{"Allow iam:PassRol? on *"}, want: yes},
		{name: "question mark is not nothing", own: []string{"Allow iam:PassRole? on *"}, want: no},
		{name: "everything", own: []string{all}, want: yes},
		{name: "NotAction allows the rest", own: []string{"Allow !s3:* on *"}, want: yes},
		{name: "NotAction leaves out its own", own: []string{"Allow !iam:* on *"}, want: no},
		{name: "resource in another case", own: []string{"Allow iam:PassRole on arn:aws:iam::111122223333:role/APP/deploy"}, want: no},
		{name: "resource star goes over a slash", own: []string{"Allow iam:PassRole on arn:aws:iam::111122223333:role/*"}, want: yes},
		{name: "resource of another account", own: []string{"Allow iam:PassRole on arn:aws:iam::444455556666:role/*"}, want: no},
		{name: "short ARN is completed", own: []string{"Allow iam:PassRole on arn:aws:iam"}, want: yes},
		{name: "a name without its path", own: []string{"Allow iam:PassRole on arn:aws:iam::111122223333:role/deploy"}, want: no},
		{name: "NotResource allows the rest", own: []string{"Allow iam:PassRole on !arn:aws:iam::111122223333:role/admin"}, want: yes},
		{name: "NotResource leaves out its own", own: []string{"Allow iam:PassRole on !arn:aws:iam::111122223333:role/app/*"}, want: no},
		{name: "no resource at all", own: []string{"Allow iam:PassRole"}, want: no},
		{name: "an action without a resource needs the star", action: "glue:CreateDevEndpoint", resource: "*", own: []string{"Allow glue:* on arn:aws:glue:*:*:devEndpoint/*"}, want: no},
		{name: "and has it here", action: "glue:CreateDevEndpoint", resource: "*", own: []string{"Allow glue:* on *"}, want: yes},
		{name: "deny of the same", own: []string{all, "Deny iam:PassRole on *"}, want: no},
		{name: "deny of another resource", own: []string{all, "Deny iam:PassRole on arn:aws:iam::111122223333:role/admin"}, want: yes},
		{name: "deny of all but one", own: []string{all, "Deny iam:PassRole on !" + target}, want: yes},
		{name: "deny with NotAction", own: []string{all, "Deny !s3:* on *"}, want: no},

		// 3.2 variables
		{name: "own name", action: "iam:CreateAccessKey", resource: awsARN(dana), own: []string{"Allow iam:CreateAccessKey on arn:aws:iam::*:user/staff/${aws:username}"}, want: yes},
		{name: "the name of another user", action: "iam:CreateAccessKey", resource: awsARN("user/staff/erin"), own: []string{"Allow iam:CreateAccessKey on arn:aws:iam::*:user/staff/${aws:username}"}, want: no},
		{name: "a role has no user name", who: ci, action: "iam:CreateAccessKey", resource: awsARN("user/ci"), own: []string{"Allow iam:CreateAccessKey on arn:aws:iam::*:user/${aws:username}"}, want: no},
		{name: "a default for a missing value", who: ci, action: "iam:CreateAccessKey", resource: awsARN("user/none"), own: []string{"Allow iam:CreateAccessKey on arn:aws:iam::*:user/${aws:username| 'none'}"}, want: yes},
		{name: "a value that is not known", own: []string{strings.Replace(unknownScope, "team}/*", "team}/deploy", 1)}, want: unknown},
		{name: "a value that is not known and cannot fit", own: []string{strings.Replace(unknownScope, "role/", "role/x", 1)}, want: no},
		{name: "a variable is text in the old version", old: true, action: "iam:CreateAccessKey", resource: awsARN(dana), own: []string{"Allow iam:CreateAccessKey on arn:aws:iam::*:user/staff/${aws:username}"}, want: no},
		{name: "a deny with a missing value fits nothing", who: ci, own: []string{all, "Deny iam:PassRole on arn:aws:iam::111122223333:role/${aws:username}/*"}, want: yes},
		{name: "a variable in a condition", own: []string{"Allow iam:PassRole on * if StringEquals aws:PrincipalArn = arn:aws:iam::111122223333:user/staff/${aws:username}"}, want: yes},
		{name: "literal star", own: []string{"Allow iam:PassRole on arn:aws:iam::111122223333:role/${*}"}, want: no},

		// 3.3 conditions, the key is present
		{name: "StringEquals", context: map[string][]string{"iam:passedtoservice": {"ec2.amazonaws.com"}}, own: []string{"Allow iam:PassRole on * if StringEquals iam:PassedToService = lambda.amazonaws.com,ec2.amazonaws.com"}, want: yes},
		{name: "StringEquals of another value", context: map[string][]string{"iam:passedtoservice": {"ec2.amazonaws.com"}}, own: []string{"Allow iam:PassRole on * if StringEquals iam:PassedToService = lambda.amazonaws.com"}, want: no},
		{name: "StringEquals knows no star", context: map[string][]string{"iam:passedtoservice": {"ec2.amazonaws.com"}}, own: []string{"Allow iam:PassRole on * if StringEquals iam:PassedToService = ec2.*"}, want: no},
		{name: "StringLike", context: map[string][]string{"iam:passedtoservice": {"ec2.amazonaws.com"}}, own: []string{"Allow iam:PassRole on * if StringLike iam:PassedToService = ec2.*"}, want: yes},
		{name: "StringNotLike", context: map[string][]string{"iam:passedtoservice": {"ec2.amazonaws.com"}}, own: []string{"Allow iam:PassRole on * if StringNotLike iam:PassedToService = ec2.*"}, want: no},
		{name: "StringNotEquals of all values", context: map[string][]string{"iam:passedtoservice": {"ec2.amazonaws.com"}}, own: []string{"Allow iam:PassRole on * if StringNotEquals iam:PassedToService = a,ec2.amazonaws.com"}, want: no},
		{name: "StringEqualsIgnoreCase", context: map[string][]string{"k": {"Value"}}, own: []string{"Allow iam:PassRole on * if StringEqualsIgnoreCase K = vALUE"}, want: yes},
		{name: "StringNotEqualsIgnoreCase", context: map[string][]string{"k": {"Value"}}, own: []string{"Allow iam:PassRole on * if StringNotEqualsIgnoreCase k = vALUE"}, want: no},
		{name: "strings know upper case", context: map[string][]string{"k": {"Value"}}, own: []string{"Allow iam:PassRole on * if StringEquals k = value"}, want: no},
		{name: "NumericLessThan", context: map[string][]string{"k": {"900"}}, own: []string{"Allow iam:PassRole on * if NumericLessThan k = 3600"}, want: yes},
		{name: "NumericGreaterThanEquals", context: map[string][]string{"k": {"900"}}, own: []string{"Allow iam:PassRole on * if NumericGreaterThanEquals k = 901"}, want: no},
		{name: "NumericNotEquals", context: map[string][]string{"k": {"900"}}, own: []string{"Allow iam:PassRole on * if NumericNotEquals k = 900.0"}, want: no},
		{name: "a number that is none", context: map[string][]string{"k": {"soon"}}, own: []string{"Allow iam:PassRole on * if NumericEquals k = 1"}, want: no},
		{name: "NumericLessThanEquals and NumericGreaterThan", context: map[string][]string{"k": {"5"}}, own: []string{"Allow iam:PassRole on * if NumericLessThanEquals k = 5; NumericGreaterThan k = 4"}, want: yes},
		{name: "DateGreaterThan", context: map[string][]string{"k": {"2026-05-01T00:00:00Z"}}, own: []string{"Allow iam:PassRole on * if DateGreaterThan k = 2026-04-01"}, want: yes},
		{name: "DateLessThan with seconds", context: map[string][]string{"k": {"2026-05-01T00:00:00Z"}}, own: []string{"Allow iam:PassRole on * if DateLessThan k = 1000"}, want: no},
		{name: "Bool", context: map[string][]string{"k": {"true"}}, own: []string{"Allow iam:PassRole on * if Bool k = True"}, want: yes},
		{name: "BinaryEquals", context: map[string][]string{"k": {"QQ=="}}, own: []string{"Allow iam:PassRole on * if BinaryEquals k = QQ=="}, want: yes},
		{name: "IpAddress", context: map[string][]string{"k": {"10.1.2.3"}}, own: []string{"Allow iam:PassRole on * if IpAddress k = 192.0.2.1,10.0.0.0/8"}, want: yes},
		{name: "NotIpAddress", context: map[string][]string{"k": {"10.1.2.3"}}, own: []string{"Allow iam:PassRole on * if NotIpAddress k = 10.1.2.3"}, want: no},
		{name: "ArnEquals takes a star", own: []string{"Allow iam:PassRole on * if ArnEquals aws:PrincipalArn = arn:aws:iam::*:user/staff/*"}, want: yes},
		{name: "a star in an ARN stays in its field", context: map[string][]string{"k": {"arn:aws:lambda:eu-west-1:111122223333:function:x"}}, own: []string{"Allow iam:PassRole on * if ArnLike k = arn:aws:lambda:*:*:x"}, want: no},
		{name: "an ARN that is too short", own: []string{"Allow iam:PassRole on * if ArnLike aws:PrincipalArn = arn:aws:iam::*"}, want: yes},
		{name: "ArnNotLike", own: []string{all, "Deny iam:* on * if ArnNotLike aws:PrincipalArn = arn:aws:iam::*:user/staff/*"}, want: yes},
		{name: "two operators have to hold", context: map[string][]string{"a": {"1"}, "b": {"2"}}, own: []string{"Allow iam:PassRole on * if StringEquals a = 1; StringEquals b = 1"}, want: no},
		{name: "ForAllValues", context: map[string][]string{"k": {"a", "b"}}, own: []string{"Allow iam:PassRole on * if ForAllValues:StringEquals k = a"}, want: no},
		{name: "ForAnyValue", context: map[string][]string{"k": {"a", "b"}}, own: []string{"Allow iam:PassRole on * if ForAnyValue:StringEquals k = b"}, want: yes},
		{name: "an operator from the future", context: map[string][]string{"k": {"a"}}, own: []string{"Allow iam:PassRole on * if StringSounds k = a"}, want: unknown},

		// the key is absent
		{name: "absent", context: map[string][]string{"k": nil}, own: []string{"Allow iam:PassRole on * if StringEquals k = a"}, want: no},
		{name: "absent and negated", context: map[string][]string{"k": nil}, own: []string{"Allow iam:PassRole on * if StringNotEquals k = a"}, want: yes},
		{name: "absent with IfExists", context: map[string][]string{"k": nil}, own: []string{"Allow iam:PassRole on * if NumericLessThanIfExists k = 1"}, want: yes},
		{name: "absent with ForAllValues", context: map[string][]string{"k": nil}, own: []string{"Allow iam:PassRole on * if ForAllValues:StringLike k = a"}, want: yes},
		{name: "absent with ForAllValues and negated", context: map[string][]string{"k": nil}, own: []string{"Allow iam:PassRole on * if ForAllValues:StringNotLike k = a"}, want: unknown},
		{name: "absent with ForAnyValue", context: map[string][]string{"k": nil}, own: []string{"Allow iam:PassRole on * if ForAnyValue:StringNotEquals k = a"}, want: no},
		{name: "Null of an absent key", context: map[string][]string{"k": nil}, own: []string{"Allow iam:PassRole on * if Null k = true"}, want: yes},
		{name: "Null of a present key", context: map[string][]string{"k": {"a"}}, own: []string{"Allow iam:PassRole on * if Null k = true"}, want: no},
		{name: "Null false of a present key", context: map[string][]string{"k": {"a"}}, own: []string{"Allow iam:PassRole on * if Null k = false"}, want: yes},

		// the exports do not say it
		{name: "unknown", own: []string{"Allow iam:PassRole on * if Bool aws:MultiFactorAuthPresent = true"}, want: unknown},
		{name: "unknown with Null", own: []string{"Allow iam:PassRole on * if Null aws:TokenIssueTime = false"}, want: unknown},
		{name: "unknown and negated", own: []string{"Allow iam:PassRole on * if NotIpAddress aws:SourceIp = 10.0.0.0/8"}, want: unknown},
		{name: "a known no beats the unknown", own: []string{"Allow iam:PassRole on * if Bool aws:MultiFactorAuthPresent = true; Bool aws:SecureTransport = false"}, want: no},
		{name: "another statement is certain", own: []string{"Allow iam:PassRole on * if Bool aws:MultiFactorAuthPresent = true", "Allow iam:PassRole on *"}, want: yes},
		{name: "a deny that may apply", own: []string{all, "Deny * on * if BoolIfExists aws:MultiFactorAuthPresent = false"}, want: unknown},
		{name: "a deny for others", own: []string{all, "Deny * on * if StringNotEquals aws:username = dana"}, want: yes},
		{name: "always over TLS", own: []string{all, "Deny * on * if Bool aws:SecureTransport = false"}, want: yes},
		{name: "the own account", own: []string{all, "Deny * on * if StringNotEquals aws:PrincipalAccount = 111122223333"}, want: yes},
		{name: "the account of the resource", own: []string{all, "Deny * on * if StringNotEquals aws:ResourceAccount = 111122223333"}, want: yes},
		{name: "a deny for the account of the resource", own: []string{all, "Deny * on * if StringEquals aws:ResourceAccount = 111122223333"}, want: no},
		{name: "the account of a resource that names none", action: "iam:PassRole", resource: "*", own: []string{all, "Deny * on * if StringNotEquals aws:ResourceAccount = 111122223333"}, want: unknown},
		{name: "a user is no role", own: []string{all, "Deny * on * if StringEquals aws:PrincipalType = AssumedRole"}, want: yes},
		{name: "the ID of a user", own: []string{"Allow iam:PassRole on * if StringEquals aws:userid = AIDAEXAMPLEDANA00001"}, want: yes},

		// 3.4 layers
		{name: "boundary allows it", own: []string{all}, boundary: []string{"Allow iam:* on *"}, want: yes},
		{name: "boundary does not", own: []string{all}, boundary: []string{"Allow s3:* on *"}, want: no},
		{name: "boundary denies it", own: []string{all}, boundary: []string{all, "Deny iam:PassRole on *"}, want: no},
		{name: "boundary gives nothing", own: nil, boundary: []string{all}, want: no},
		{name: "boundary under a condition", own: []string{all}, boundary: []string{"Allow * on * if IpAddress aws:SourceIp = 10.0.0.0/8"}, want: unknown},
		{name: "every level allows it", own: []string{all}, scp: guards{"r-root": {all}, "ou-1": {all}, awsHome: {all}}, want: yes},
		{name: "the root denies it", own: []string{all}, scp: guards{"r-root": {all, "Deny iam:PassRole on *"}, "ou-1": {all}, awsHome: {all}}, want: no},
		{name: "the unit does not allow it", own: []string{all}, scp: guards{"r-root": {all}, "ou-1": {"Allow s3:* on *"}, awsHome: {all}}, want: no},
		{name: "the account denies it to all but one", own: []string{all}, scp: guards{awsHome: {all, "Deny iam:* on * if ArnNotLike aws:PrincipalArn = arn:aws:iam::*:role/ops"}}, want: no},
		{name: "an exception for this one", own: []string{all}, scp: guards{awsHome: {all, "Deny iam:* on * if ArnNotLike aws:PrincipalArn = arn:aws:iam::*:user/staff/dana"}}, want: yes},
		{name: "organization policies give nothing", own: nil, scp: guards{awsHome: {all}}, want: no},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := NewCollector(Limits{})
			who := tt.who
			if who == "" {
				who = dana
			}
			id := awsInline(tt.own...)
			id.ID, id.Inline[0].Variables = "AIDAEXAMPLEDANA00001", !tt.old
			if tt.boundary != nil {
				id.Boundary = awsARN("policy/limit")
				awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{id.Boundary: {Current: awsDoc(tt.boundary...)}})
			}
			awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{awsARN(who): id})
			if tt.scp != nil {
				awsKeep(t, c, kindAWSUnit, map[string]awsUnit{
					awsHome:  {Kind: "account", Parent: "ou-1", Guards: []string{guard + awsHome}, Listed: true},
					"ou-1":   {Kind: "ou", Parent: "r-root", Guards: []string{guard + "ou-1"}, Listed: tt.scp["ou-1"] != nil},
					"r-root": {Kind: "root", Guards: []string{guard + "r-root"}, Listed: tt.scp["r-root"] != nil},
				})
				for level, lines := range inOrder(tt.scp) {
					awsKeep(t, c, kindAWSGuard, map[string]awsGuard{guard + level: {Name: level, Document: awsDoc(lines...)}})
				}
			}
			action, resource := tt.action, tt.resource
			if action == "" {
				action, resource = pass, target
			}
			v := awsViewOf(c)
			got := v.ask(v.subjects[awsARN(who)], awsAsk{action: awsAction(action), resource: resource, context: tt.context})
			if got.answer != tt.want || got.mixed || got.verified {
				t.Errorf("got %d (%+v), want %d", got.answer, got, tt.want)
			}
			if hasOpen := strings.Contains(strings.Join(awsOpenTexts(v, got), " "), " "); hasOpen != (tt.want == unknown) {
				t.Errorf("the open points are %q", awsOpenTexts(v, got))
			}
		})
	}
}

func awsOpenTexts(v *awsView, one awsVerdict) (out []string) {
	for _, n := range v.grounds(one.by...) {
		if v.b.grounds[n].open {
			out = append(out, v.b.grounds[n].text)
		}
	}
	return out
}

// A level whose list is not complete can only deny, and the management account is free.
func TestAWSOrganizationGaps(t *testing.T) {
	ask := func(unit awsUnit, guard awsGuard) (awsVerdict, map[string]bool) {
		c := NewCollector(Limits{})
		awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{awsARN("user/dana"): awsInline("Allow * on *")})
		awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: unit})
		awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": guard})
		v := awsViewOf(c)
		return v.ask(v.subjects[awsARN("user/dana")], awsAsk{action: awsDoPass, resource: awsARN("role/x")}), v.b.notes
	}
	only := awsGuard{Name: "only-s3", Document: awsDoc("Allow s3:* on *")}
	deny := awsGuard{Name: "deny", Document: awsDoc("Deny iam:* on *")}
	account := awsUnit{Kind: "account", Parent: "r-root", Guards: []string{"p-1"}}
	if got, notes := ask(account, only); got.answer != yes || !notes[noteAWSLevels] {
		t.Errorf("a list that is not complete: %+v, notes %v", got, notes)
	}
	if got, _ := ask(account, deny); got.answer != no || got.blocked == nil {
		t.Errorf("a deny counts on any level: %+v", got)
	}
	account.Listed = true
	if got, _ := ask(account, only); got.answer != no || !strings.Contains(got.blocked.text, "do not allow iam:PassRole") && !strings.Contains(got.blocked.text, "does not allow iam:PassRole") {
		t.Errorf("a complete list: %+v", got)
	}
	if got, notes := ask(account, awsGuard{Name: "summary"}); got.answer != yes || !notes[noteAWSLevels] {
		t.Errorf("a policy without its document: %+v, notes %v", got, notes)
	}
	deny.Document.Unreadable = true
	if got, notes := ask(account, deny); got.answer != no || !notes[noteAWSUnreadable] {
		t.Errorf("what is left of a damaged policy counts: %+v, notes %v", got, notes)
	}
	only.Document.Unreadable = true
	if got, _ := ask(account, only); got.answer != yes {
		t.Errorf("a damaged policy may allow more: %+v", got)
	}
	account.Guards = []string{"p-FullAWSAccess", "p-RCPFullAWSAccess"}
	if got, _ := ask(account, only); got.answer != yes {
		t.Errorf("the policy that allows everything: %+v", got)
	}
	account.Guards, account.Management = []string{"p-1"}, true
	if got, _ := ask(account, deny); got.answer != yes {
		t.Errorf("the management account: %+v", got)
	}
}

// Questions about many resources at once.
func TestAWSPatterns(t *testing.T) {
	const every = "arn:aws:iam::111122223333:role/*"
	for _, tt := range []struct {
		name string
		own  []string
		some bool
		want answer
		mix  bool
	}{
		{"all of them", []string{"Allow iam:PassRole on *"}, false, yes, false},
		{"only a part", []string{"Allow iam:PassRole on arn:aws:iam::*:role/app-*"}, false, unknown, true},
		{"none", []string{"Allow iam:PassRole on arn:aws:iam::444455556666:role/*"}, false, no, false},
		{"a new role is no user", []string{"Allow iam:PassRole on arn:aws:iam::*:user/*"}, true, no, false},
		{"all but one", []string{"Allow iam:PassRole on *", "Deny iam:PassRole on arn:aws:iam::*:role/admin"}, false, unknown, true},
		{"a question mark is not all", []string{"Allow iam:PassRole on arn:aws:iam::111122223333:role/?"}, false, unknown, true},
		{"a new name of a part", []string{"Allow iam:PassRole on arn:aws:iam::*:role/app-*"}, true, yes, false},
		{"another name is free", []string{"Allow iam:PassRole on *", "Deny iam:PassRole on arn:aws:iam::*:role/admin"}, true, yes, false},
		{"no name is free", []string{"Allow iam:PassRole on arn:aws:iam::*:role/app-*", "Deny iam:PassRole on arn:aws:iam::*:role/a*"}, true, no, false},
	} {
		c := NewCollector(Limits{})
		awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{awsARN("user/dana"): awsInline(tt.own...)})
		v := awsViewOf(c)
		if got := v.ask(v.subjects[awsARN("user/dana")], awsAsk{action: awsDoPass, resource: every, some: tt.some}); got.answer != tt.want || got.mixed != tt.mix {
			t.Errorf("%s: got %+v", tt.name, got)
		}
	}
	for _, tt := range []struct {
		p, q string
		want bool
	}{
		{"a*c", "ab*", true}, {"a*c", "b*", false}, {"*x*", "a*b", true}, {"a?c", "a*c", true}, {"a?c", "ab*d", false},
		{"arn:*:x:1", "arn:aws:*", true}, {"", "*", true}, {"*", "", true}, {"a", "", false}, {"a**", "a", true}, {"*a", "*b", false}, {"a?", "ab", true},
	} {
		if patternsMeet(tt.p, tt.q, false) != tt.want || patternsMeet(tt.q, tt.p, false) != tt.want {
			t.Errorf("%q and %q: want %v", tt.p, tt.q, tt.want)
		}
	}
}

// Answers of the simulator come before the calculation, as far as they go.
func TestAWSSimulation(t *testing.T) {
	const role = "arn:aws:iam::111122223333:role/x"
	for _, tt := range []struct {
		name      string
		own       []string
		decisions []awsDecision
		want      answer
		verified  bool
	}{
		{"allowed without any policy", nil, []awsDecision{{Resource: role, Decision: "allowed"}}, yes, true},
		{"denied against the policies", []string{"Allow * on *"}, []awsDecision{{Resource: role, Decision: "implicitDeny"}}, no, false},
		{"allowed for all", nil, []awsDecision{{Resource: "*", Decision: "allowed"}}, yes, true},
		{"allowed for all and a deny that this does not show", []string{"Deny iam:* on " + role}, []awsDecision{{Resource: "*", Decision: "allowed"}}, no, false},
		{"not allowed for all says nothing about one", []string{"Allow iam:* on " + role}, []awsDecision{{Resource: "*", Decision: "implicitDeny"}}, yes, false},
		{"denied for all", []string{"Allow * on *"}, []awsDecision{{Resource: "*", Decision: "explicitDeny"}}, no, false},
		{"another resource", []string{"Allow * on *"}, []awsDecision{{Resource: role + "y", Decision: "explicitDeny"}}, yes, false},
		{"a missing value", nil, []awsDecision{{Resource: role, Decision: "allowed", Missing: []string{"aws:SourceIp"}}}, unknown, false},
		{"a missing value and a policy that is certain", []string{"Allow * on *"}, []awsDecision{{Resource: role, Decision: "explicitDeny", Missing: []string{"aws:SourceIp"}}}, yes, false},
	} {
		c := NewCollector(Limits{})
		awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{awsARN("user/dana"): awsInline(tt.own...)})
		for _, d := range tt.decisions {
			d.Principal, d.Action = awsARN("user/dana"), "IAM:PassRole"
			c.put(kindAWSDecision, join(d.Principal, d.Action, d.Resource), d)
		}
		v := awsViewOf(c)
		if got := v.ask(v.subjects[awsARN("user/dana")], awsAsk{action: awsDoPass, resource: role}); got.answer != tt.want || got.verified != tt.verified {
			t.Errorf("%s: got %+v", tt.name, got)
		}
	}
}

// awsChosen tells whether a text fits a pattern in which "*" is a name that somebody chooses. What
// ends with a slash has no name.
func awsChosen(whole, s string, behind bool) bool {
	if whole == "" {
		return s == ""
	}
	if strings.HasSuffix(s, "/") {
		return false
	}
	if whole[0] != '*' {
		return s != "" && s[0] == whole[0] && awsChosen(whole[1:], s[1:], whole[0] == ':')
	}
	for i := 0; i < len(s) && s[i] != ':' && !(behind && s[i] == '/'); i++ {
		if awsChosen(whole[1:], s[i+1:], false) {
			return true
		}
	}
	return false
}

// awsTexts gives every text of up to n of these characters.
func awsTexts(characters string, n int) []string {
	out := []string{""}
	for from := 0; n > 0; n-- {
		to := len(out)
		for _, s := range out[from:to] {
			for i := range characters {
				out = append(out, s+characters[i:i+1])
			}
		}
		from = to
	}
	return out
}

// For each set of patterns that some text fits there is one name, and none is shorter.
func TestAWSNamesAgainstAllTexts(t *testing.T) {
	const longest = 5
	texts := awsTexts("abc:/", longest)
	wholes := []string{"*", "a*", "*b", "a:*", "*:*", "a/*", "*/b", "b:*/*", "a*b", "ab"}
	most, longer := 0, 0
	for round := range 250 {
		d := awsDice{rand.New(rand.NewPCG(2, uint64(round)))}
		whole, patterns := d.one(wholes...), make([]string, 1+d.IntN(7))
		for i := range patterns {
			for range 1 + d.IntN(4) {
				patterns[i] += d.one("a", "a", "b", "b", ":", "/", "?", "*", "*", "*")
			}
		}
		fits := func(s string) string {
			var out strings.Builder
			for _, p := range patterns {
				fmt.Fprint(&out, plainGlob(p, s), " ")
			}
			return out.String()
		}
		want := map[string]int{} // the length of a shortest text
		for _, s := range texts {
			if _, ok := want[fits(s)]; !ok && awsChosen(whole, s, false) {
				want[fits(s)] = len(s)
			}
		}
		b := newBuilder(t.Context(), NewCollector(Limits{}))
		names := b.names(whole, patterns, nil, func(string) bool { return true })
		got := map[string]int{}
		for _, s := range names.texts {
			if _, twice := got[fits(s)]; twice || !awsChosen(whole, s, false) {
				t.Errorf("%q and %q: the name %q, twice %v", whole, patterns, s, twice)
			}
			if got[fits(s)] = len(s); len(s) > longest {
				longer++
				delete(got, fits(s))
			}
		}
		if !maps.Equal(got, want) || names.more {
			t.Errorf("%q and %q: got %v (%q), want %v", whole, patterns, got, names.texts, want)
		}
		most = max(most, len(want))
	}
	if most < 8 {
		t.Errorf("at most %d sets, so the patterns are too much alike", most)
	}
	t.Logf("at most %d sets, %d names are longer than what was tried", most, longer)
}

// A question about a new name, and one about several permissions for the same new name, get a
// yes exactly when one of all names passes the statements of every layer.
func TestAWSNewNameAgainstAllNames(t *testing.T) {
	texts := slices.DeleteFunc(awsTexts("abx/", 4)[1:], func(name string) bool { return strings.HasSuffix(name, "/") })
	create, attach := awsAction("iam:CreateRole"), awsAction("iam:AttachRolePolicy")
	steps := awsSteps("iam:CreateRole role", "iam:AttachRolePolicy role")
	var answers [3][3]int
	for round := range 300 {
		d := awsDice{rand.New(rand.NewPCG(3, uint64(round)))}
		document := func(wide bool) *awsDocument {
			doc := &awsDocument{Variables: true}
			for i := range 1 + d.IntN(4) {
				st := awsStatement{Deny: i > 0 && d.IntN(5) < 3, Actions: []string{d.one("iam:CreateRole", "iam:AttachRolePolicy", "iam:*Role*", "iam:*")}}
				var names []string
				for _, name := range d.some("*", "a*", "*b", "?", "??", "a", "ab", "b?", "*a*", "a*b", "*/*", "x*") {
					names = append(names, "arn:aws:iam::*:role/"+name)
				}
				if d.IntN(3) == 0 {
					st.NotResources = names
				} else {
					st.Resources = names
				}
				if wide && i == 0 {
					st = awsStatements("Allow * on *")[0]
				}
				doc.Statements = append(doc.Statements, st)
			}
			return doc
		}
		who := awsARN("user/dana")
		p := &plainIdentity{arn: who, account: awsHome, policies: []*awsDocument{document(false)}, levels: []*awsDocument{document(true), document(d.IntN(2) == 0)}}
		c := NewCollector(Limits{})
		id := awsIdentity{Inline: []awsDocument{*policyClone(p.policies[0])}}
		if d.IntN(2) == 0 {
			p.boundary, id.Boundary = document(d.IntN(2) == 0), awsARN("policy/limit")
			awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{id.Boundary: {Current: policyClone(p.boundary)}})
		}
		awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{who: id})
		awsKeep(t, c, kindAWSUnit, map[string]awsUnit{
			awsHome: {Kind: "account", Parent: "r-1", Guards: []string{"p-1"}, Listed: true}, "r-1": {Kind: "root", Guards: []string{"p-0"}, Listed: true},
		})
		awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-0": {Name: "0", Document: policyClone(p.levels[0])}, "p-1": {Name: "1", Document: policyClone(p.levels[1])}})
		may := func(actions ...string) answer {
			return answerOf(slices.ContainsFunc(texts, func(name string) bool {
				return !slices.ContainsFunc(actions, func(action string) bool {
					return !p.may(&plain{action: action, resource: awsARN("role/" + name), keys: map[string][]string{}}, false)
				})
			}))
		}
		v := awsViewOf(c)
		s := v.subjects[who]
		q := awsAsk{action: create, resource: s.typeARN("role"), some: true}
		got := [3]answer{v.ask(s, q).answer, 0, v.hold(s, steps, "", nil).answer}
		q.action = attach
		got[1] = v.ask(s, q).answer
		want := [3]answer{may("iam:CreateRole"), may("iam:AttachRolePolicy"), may("iam:CreateRole", "iam:AttachRolePolicy")}
		if got != want {
			t.Errorf("round %d: got %v, want %v", round, got, want)
		}
		for i := range got {
			answers[i][got[i]]++
		}
	}
	for i, n := range answers {
		if n[no] < 40 || n[yes] < 40 {
			t.Errorf("question %d: %v, so the policies are too much alike", i, n)
		}
	}
}

// A search that does not end leaves the question open, and says so.
func TestAWSTooManyNames(t *testing.T) {
	lines := []string{"Allow iam:PassRole on arn:aws:iam::*:role/*z"}
	for i := range 20 {
		lines = append(lines, fmt.Sprintf("Deny iam:PassRole on arn:aws:iam::*:role/*%c%c*", 'a'+i, 'b'+i))
	}
	c := NewCollector(Limits{})
	awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{awsARN("user/dana"): awsInline(append(slices.Clip(lines), "Deny iam:PassRole on arn:aws:iam::*:role/?*z", "Deny iam:PassRole on arn:aws:iam::*:role/z")...)})
	v := awsViewOf(c)
	got := v.ask(v.subjects[awsARN("user/dana")], awsAsk{action: awsDoPass, resource: awsARN("role/*"), some: true})
	if open := awsOpenTexts(v, got); got.answer != unknown || len(open) != 1 || !strings.Contains(open[0], "too many patterns") {
		t.Errorf("got %+v, open %q", got, open)
	}
	if v.b.work < v.b.lim.Work/2 {
		t.Errorf("one question took %d steps", v.b.lim.Work-v.b.work)
	}
}

// When the simulator misses a value for a pattern, the policies decide about single names again.
func TestAWSSimulatedPattern(t *testing.T) {
	c := NewCollector(Limits{})
	const part = "arn:aws:iam::111122223333:role/a*"
	awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{awsARN("user/dana"): awsInline("Allow iam:PassRole on *", "Deny iam:PassRole on "+part, "Deny iam:PassRole on !"+part)})
	c.put(kindAWSDecision, "x", awsDecision{Principal: awsARN("user/dana"), Action: "iam:PassRole", Resource: awsARN("role/*"), Decision: "allowed", Missing: []string{"aws:SourceIp"}})
	v := awsViewOf(c)
	if got := v.ask(v.subjects[awsARN("user/dana")], awsAsk{action: awsDoPass, resource: awsARN("role/*"), some: true}); got.answer != no || got.blocked == nil {
		t.Errorf("got %+v", got)
	}
}

func TestAWSReasonText(t *testing.T) {
	statement := awsStatements("Deny iam:PassRole on * if StringLike aws:PrincipalArn = a,b,c,d")[0]
	r := &awsRule{awsStatement: &statement, source: "policy limits (v3)", number: 2}
	for want, reason := range map[string]awsReason{
		"policy limits (v3), statement 2: Deny iam:PassRole on *":                                                {rule: r, action: awsDoPass, resource: "*"},
		"policy limits (v3), statement 2: Deny iam:PassRole if StringLike aws:PrincipalArn = a, b, c and 1 more": {rule: r, action: awsDoPass, cond: &statement.Conditions[0]},
		"policy limits (v3), statement 2: Deny iam:PassRole on x, where a policy variable has no known value":    {rule: r, action: awsDoPass, resource: "x", open: true},
		"fixed": {text: "fixed"},
	} {
		if got := reason.String(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	statement.Sid = "Deploy"
	if got := (&awsReason{rule: r, action: awsDoPass, resource: "*"}).String(); got != `policy limits (v3), statement "Deploy": Deny iam:PassRole on *` {
		t.Error(got)
	}
	hidden := awsCondition{Operator: "StringEquals", Key: "sts:ExternalId", Values: []string{marker}, Hidden: true}
	if got := hidden.text(); got != "StringEquals sts:ExternalId" {
		t.Error(got)
	}
}

func FuzzAWSPatterns(f *testing.F) {
	f.Add("a*c", "ab*", "abc")
	f.Add("arn:aws:*:x?", "arn:*", "arn:aws:s3:xy")
	f.Fuzz(func(t *testing.T, p, q, s string) {
		if len(p)*len(q) > 1<<12 || len(s) > 1<<10 {
			return
		}
		inP, _ := like(p, s)
		inQ, _ := like(q, s)
		// A character of a text that is itself a wildcard means nothing here.
		if strings.ContainsAny(s, "*?") {
			return
		}
		if inP && inQ && !patternsMeet(p, q, false) {
			t.Errorf("%q fits %q and %q, which do not meet", s, p, q)
		}
		if patternsMeet(p, q, false) != patternsMeet(q, p, false) {
			t.Errorf("%q and %q: the order counts", p, q)
		}
		v := &awsView{b: &builder{ctx: context.Background(), work: math.MaxInt}}
		if v.contains(p, q) && inQ && !inP {
			t.Errorf("%q fits %q but not the wider %q", s, q, p)
		}
	})
}
