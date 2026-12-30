package cloudgraph

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	awsStatic      = "static_snapshot"
	awsConfirmed   = "verified_by_policy_sim"
	awsConditional = "conditional"

	awsTrustHome = "Allow sts:AssumeRole to AWS:arn:aws:iam::111122223333:root"
)

var awsControl = awsAdminID(awsHome)

// awsWorld collects identities by the last part of their ARN, such as user/dana.
type awsWorld map[string]awsIdentity

func (w awsWorld) in(t testing.TB, account string, c *Collector) {
	t.Helper()
	for what, id := range inOrder(w) {
		awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{"arn:aws:iam::" + account + ":" + what: id})
	}
}

func awsGraphOf(t testing.TB, w awsWorld, more ...func(c *Collector)) *Graph {
	t.Helper()
	c := NewCollector(Limits{})
	w.in(t, awsHome, c)
	for _, add := range more {
		add(c)
	}
	return graphOf(t, c)
}

// awsAdmin is a role that has every right and trusts a service.
func awsAdmin(trust ...string) awsIdentity {
	role := awsRoleOf(awsDoc(trust...))
	role.Attached = []string{"arn:aws:iam::aws:policy/AdministratorAccess"}
	return role
}

func awsGrounds(g *Graph, from, name, to string) string {
	for _, line := range edgeList(g) {
		if strings.HasPrefix(line, from+" ["+name+"] "+to+" ") {
			return line[strings.Index(line, "): ")+3:]
		}
	}
	return ""
}

func awsWant(t *testing.T, g *Graph, from, name, to, want string) {
	t.Helper()
	if got := related(g, from, name, to); got != want {
		t.Errorf("%s [%s] %s: got %q, want %q", from, name, to, got, want)
	}
}

func awsExposed(g *Graph, e *exposure) []string {
	for _, x := range g.exposed {
		if x.exposure == e {
			return x.names
		}
	}
	return nil
}

func TestAWSAdministrators(t *testing.T) {
	everything := "Allow * on *"
	g := awsGraphOf(t, awsWorld{
		"user/managed":    {Attached: []string{"arn:aws:iam::aws:policy/AdministratorAccess"}},
		"user/inline":     awsInline(everything),
		"user/member":     {Groups: []string{"admins"}},
		"group/admins":    awsInline(everything),
		"user/mfa":        awsInline(everything + " if Bool aws:MultiFactorAuthPresent = true"),
		"user/job":        {Attached: []string{"arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"}},
		"user/power":      awsInline("Allow !iam:*,organizations:* on *"),
		"user/most":       awsInline(everything, "Deny s3:DeleteBucket on *"),
		"user/capped":     {Attached: []string{"arn:aws:iam::aws:policy/AdministratorAccess"}, Boundary: awsARN("policy/cap")},
		"user/wide":       {Attached: []string{"arn:aws:iam::aws:policy/AdministratorAccess"}, Boundary: "arn:aws:iam::aws:policy/AdministratorAccess"},
		"user/unknowncap": {Attached: []string{"arn:aws:iam::aws:policy/AdministratorAccess"}, Boundary: awsARN("policy/lost")},
	}, func(c *Collector) {
		awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{awsARN("policy/cap"): {Current: awsDoc("Allow s3:*,iam:Put* on *")}})
	})
	for name, want := range map[string]string{
		"managed": awsStatic, "inline": awsStatic, "member": awsStatic, "wide": awsStatic,
		"mfa": "", "job": "", "power": "", "most": "", "capped": "", "unknowncap": "",
	} {
		awsWant(t, g, awsARN("user/"+name), awsLiteral.name, awsControl, want)
		if n := g.nodes[g.index[awsARN("user/"+name)]]; n.target != (want != "") || n.start != startPerson {
			t.Errorf("%s: %+v", name, n)
		}
	}
	// Who has nearly everything gives himself the rest.
	awsWant(t, g, awsARN("user/most"), "iam:PutUserPolicy", awsControl, awsStatic)
	awsWant(t, g, awsARN("user/mfa"), "iam:PutUserPolicy", awsControl, awsConditional)
	awsWant(t, g, awsARN("user/unknowncap"), "iam:PutUserPolicy", awsControl, awsConditional)
	awsWant(t, g, awsARN("user/capped"), "iam:PutUserPolicy", awsControl, "")
	if by := blockedBy(g, awsARN("user/capped"), "iam:PutUserPolicy", awsControl); !strings.Contains(by, "policy/cap stays") {
		t.Errorf("the boundary is not named: %q", by)
	}
	if n := g.nodes[g.index[awsARN("group/admins")]]; n.start != startNone {
		t.Error("nobody starts as a group")
	}
	if !slices.Contains(g.notes, noteAWSDocument) || !slices.Contains(g.notes, noteAWSGuards) {
		t.Errorf("the notes are %q", g.notes)
	}
	awsWant(t, g, awsControl, awsHolds.name, awsARN("user/job"), awsStatic)

	// A deny of the organization counts, also when not all of its policies are known.
	g = awsGraphOf(t, awsWorld{"user/inline": awsInline(everything)}, func(c *Collector) {
		awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Guards: []string{"p-1"}}})
		awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": {Name: "no logs off", Document: awsDoc("Deny cloudtrail:StopLogging on *")}})
	})
	awsWant(t, g, awsARN("user/inline"), awsLiteral.name, awsControl, "")
	awsWant(t, g, awsARN("user/inline"), "iam:PutUserPolicy", awsControl, awsStatic)
}

// Each of these makes an identity an administrator on its own.
func TestAWSSelf(t *testing.T) {
	const own = "arn:aws:iam::111122223333:policy/own"
	wide := awsPolicy{Current: awsDoc("Allow s3:GetObject on *"), Older: []awsDocument{*awsDoc("Allow s3:* on *"), *awsDoc("Allow * on *")}}
	wide.Older[1].Name = "v1"
	denies := *awsDoc("Deny iam:Put*,iam:Attach*,iam:Create* on *")
	denies.Name = "denies"
	policies := func(c *Collector) {
		awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{
			own: wide, awsARN("policy/cap"): {Current: awsDoc("Allow iam:*,s3:* on *", "Deny iam:PutUserPolicy on *")},
			awsARN("policy/no"): {Current: awsDoc("Deny lambda:* on *")},
		})
	}
	for _, tt := range []struct {
		name string
		kind string
		id   awsIdentity
		edge string
		want string
	}{
		{"put on itself", "user", awsInline("Allow iam:PutUserPolicy on arn:aws:iam::*:user/${aws:username}"), "iam:PutUserPolicy", awsStatic},
		{"put on another", "user", awsInline("Allow iam:PutUserPolicy on arn:aws:iam::*:user/y"), "iam:PutUserPolicy", ""},
		{"attach any policy", "user", awsInline("Allow iam:AttachUserPolicy on *"), "iam:AttachUserPolicy", awsStatic},
		{"attach only one policy", "user", awsInline("Allow iam:AttachUserPolicy on * if ArnEquals iam:PolicyARN = arn:aws:iam::aws:policy/ReadOnlyAccess"), "iam:AttachUserPolicy", ""},
		{"attach only administrators", "user", awsInline("Allow iam:AttachUserPolicy on * if ArnLike iam:PolicyARN = arn:aws:iam::aws:policy/Admin*"), "iam:AttachUserPolicy", awsStatic},
		{"put only under a boundary", "user", awsInline("Allow iam:PutUserPolicy on * if StringEquals iam:PermissionsBoundary = arn:aws:iam::111122223333:policy/cap"), "iam:PutUserPolicy", ""},
		{"role on itself", "role", awsRoleOf(nil, "Allow iam:PutRolePolicy on "+awsARN("role/x")), "iam:PutRolePolicy", awsStatic},
		{"role attaches to itself", "role", awsRoleOf(nil, "Allow iam:AttachRolePolicy on *"), "iam:AttachRolePolicy", awsStatic},
		{"the own group", "user", awsIdentity{Groups: []string{"team"}}, "iam:PutGroupPolicy", awsStatic},
		{"the own policy", "role", awsIdentity{Attached: []string{own}, Inline: []awsDocument{*awsDoc("Allow iam:CreatePolicyVersion on " + own)}}, "iam:CreatePolicyVersion", awsStatic},
		{"a policy of AWS", "user", awsIdentity{Attached: []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"}, Inline: []awsDocument{*awsDoc("Allow iam:CreatePolicyVersion on *")}}, "iam:CreatePolicyVersion", ""},
		{"a policy of nobody", "user", awsInline("Allow iam:CreatePolicyVersion on *"), "iam:CreatePolicyVersion", ""},
		{"an older version", "role", awsIdentity{Attached: []string{own}, Inline: []awsDocument{*awsDoc("Allow iam:SetDefaultPolicyVersion on " + own)}}, "iam:SetDefaultPolicyVersion", awsStatic},
		{"lift the boundary", "user", awsIdentity{Inline: []awsDocument{*awsDoc("Allow * on *")}, Boundary: awsARN("policy/cap")}, "iam:DeleteUserPermissionsBoundary", awsStatic},
		{"lift the boundary of a role", "role", awsIdentity{Inline: []awsDocument{*awsDoc("Allow * on *")}, Boundary: awsARN("policy/cap")}, "iam:DeleteRolePermissionsBoundary", awsStatic},
		{"rewrite the boundary", "user", awsIdentity{Inline: []awsDocument{*awsDoc("Allow * on *")}, Boundary: awsARN("policy/cap")}, "iam:CreatePolicyVersion on the boundary", awsStatic},
		{"lift a boundary over nothing", "user", awsIdentity{Inline: []awsDocument{*awsDoc("Allow iam:DeleteUserPermissionsBoundary on *")}, Boundary: awsARN("policy/cap")}, "iam:DeleteUserPermissionsBoundary", ""},
		{"remove the own deny", "user", awsIdentity{Inline: []awsDocument{*awsDoc("Allow * on *"), denies}}, "iam:DeleteUserPolicy", awsStatic},
		{"remove the own deny with all rights", "user", awsInline("Allow * on *", "Deny iam:Put*,iam:Attach*,iam:Create*,iam:AddUserToGroup on *"), "iam:DeleteUserPolicy", ""},
		{"detach the own deny", "role", awsIdentity{Attached: []string{awsARN("policy/no")}, Inline: []awsDocument{*awsDoc("Allow * on *")}}, "iam:DetachRolePolicy", ""}, // it needs no such step
	} {
		g := awsGraphOf(t, awsWorld{tt.kind + "/x": tt.id, "group/team": awsInline("Allow iam:PutGroupPolicy on " + awsARN("group/team"))}, policies)
		if got := related(g, awsARN(tt.kind+"/x"), tt.edge, awsControl); got != tt.want {
			t.Errorf("%s: got %q, want %q\n%s", tt.name, got, tt.want, strings.Join(edgeList(g), "\n"))
		}
	}
	// A deny that is attached.
	g := awsGraphOf(t, awsWorld{"role/x": {Attached: []string{awsARN("policy/guard")}, Inline: []awsDocument{*awsDoc("Allow * on *")}}}, func(c *Collector) {
		awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{awsARN("policy/guard"): {Current: awsDoc("Deny iam:Put*,iam:Attach*,iam:Create* on *")}})
	})
	awsWant(t, g, awsARN("role/x"), "iam:DetachRolePolicy", awsControl, awsStatic)
}

const awsTestFunction = "Allow lambda:CreateFunction,lambda:InvokeFunction on *"

// The ways that change another identity and use it need both permissions.
func TestAWSRaise(t *testing.T) {
	const held, job, late, capped = "arn:aws:iam::111122223333:policy/held", "arn:aws:iam::111122223333:policy/job", "arn:aws:iam::111122223333:policy/late", "arn:aws:iam::111122223333:policy/capped"
	for _, tt := range []struct {
		name  string
		lines []string
		edge  string
		want  string
	}{
		{"another user", []string{"Allow iam:PutUserPolicy,iam:CreateAccessKey on arn:aws:iam::*:user/o*"}, awsRaiseUser.name, awsStatic},
		{"different users", []string{"Allow iam:PutUserPolicy on arn:aws:iam::*:user/one", "Allow iam:CreateAccessKey on arn:aws:iam::*:user/two"}, awsRaiseUser.name, ""},
		{"a user with a boundary", []string{"Allow iam:PutUserPolicy,iam:CreateAccessKey on arn:aws:iam::*:user/capped"}, awsRaiseUser.name, ""},
		{"rights and trust of a role", []string{"Allow iam:AttachRolePolicy,iam:UpdateAssumeRolePolicy on arn:aws:iam::*:role/plain"}, awsRaiseTrust.name, awsStatic},
		{"rights of a role that he can assume", []string{"Allow iam:PutRolePolicy,sts:AssumeRole on arn:aws:iam::*:role/open"}, awsRaiseRole.name, awsStatic},
		{"rights of a role that does not trust him", []string{"Allow iam:PutRolePolicy,sts:AssumeRole on arn:aws:iam::*:role/plain"}, awsRaiseRole.name, ""},
		{"rights of a role alone", []string{"Allow iam:PutRolePolicy on arn:aws:iam::*:role/open"}, awsRaiseRole.name, ""},
		{"rights of a role that he passes", []string{"Allow iam:PutRolePolicy,iam:PassRole on arn:aws:iam::*:role/runs", awsTestFunction}, awsRaisePassed.name, awsStatic},
		{"other rights of a role that he passes", []string{"Allow iam:AttachRolePolicy on arn:aws:iam::*:role/runs", "Allow iam:PassRole on * if StringEquals iam:PassedToService = lambda.amazonaws.com", awsTestFunction},
			awsRaisePassed.name, awsStatic},
		{"rights of a role that he passes to another service", []string{"Allow iam:PutRolePolicy on *", "Allow iam:PassRole on * if StringEquals iam:PassedToService = glue.amazonaws.com", awsTestFunction}, awsRaisePassed.name, ""},
		{"rights of one role and another one that he passes", []string{"Allow iam:PutRolePolicy on arn:aws:iam::*:role/plain", "Allow iam:PassRole on arn:aws:iam::*:role/runs", awsTestFunction}, awsRaisePassed.name, ""},
		{"rights of a role that he passes to a service that he cannot use", []string{"Allow iam:PutRolePolicy,iam:PassRole on arn:aws:iam::*:role/runs", "Allow lambda:CreateFunction on *"}, awsRaisePassed.name, ""},
		{"rights of a role that no service takes", []string{"Allow iam:PutRolePolicy,iam:PassRole on arn:aws:iam::*:role/open", awsTestFunction}, awsRaisePassed.name, ""},
		{"rights of a role with a boundary that he passes", []string{"Allow iam:PutRolePolicy,iam:PassRole on arn:aws:iam::*:role/held", awsTestFunction}, awsRaisePassed.name, ""},
		{"rights of a role of the identity center that he passes", []string{"Allow iam:PutRolePolicy,iam:PassRole on arn:aws:iam::*:role/aws-reserved/*", awsTestFunction}, awsRaisePassed.name, ""},
		{"rights of a role that he passes with a condition", []string{"Allow iam:PutRolePolicy on * if StringEquals corp:x = y", "Allow iam:PassRole on *", awsTestFunction}, awsRaisePassed.name, awsConditional},
		{"rights of a role that a service takes with a condition", []string{"Allow iam:PutRolePolicy,iam:PassRole on arn:aws:iam::*:role/maybe", awsTestFunction}, awsRaisePassed.name, awsConditional},
		{"the surer one of two", []string{"Allow iam:PutRolePolicy,iam:PassRole on arn:aws:iam::*:role/maybe,arn:aws:iam::*:role/runs", awsTestFunction}, awsRaisePassed.name, awsStatic},
		{"the surer one of two services", []string{"Allow iam:PutRolePolicy,iam:PassRole on arn:aws:iam::*:role/maybe,arn:aws:iam::*:role/glue", awsTestFunction, "Allow glue:CreateDevEndpoint on *"}, awsRaisePassed.name, awsStatic},
		{"a role for an instance", []string{"Allow iam:PutRolePolicy,iam:PassRole on arn:aws:iam::*:role/plain", "Allow ec2:RunInstances on *"}, awsRaisePassed.name, awsConditional}, // it may have no profile
		{"a role for an instance and its profile", []string{"Allow iam:PutRolePolicy,iam:PassRole on arn:aws:iam::*:role/plain", "Allow ec2:RunInstances,iam:CreateInstanceProfile,iam:AddRoleToInstanceProfile on *"},
			awsRaisePassed.name, awsStatic},
		{"a group", []string{"Allow iam:PutGroupPolicy,iam:AddUserToGroup on *"}, awsRaiseGroup.name, awsStatic},
		{"the policy of a role that he can assume", []string{"Allow iam:CreatePolicyVersion on " + held, "Allow sts:AssumeRole on *"}, awsRaisePolicy.name, awsStatic},
		{"the policy of a role that he cannot use", []string{"Allow iam:CreatePolicyVersion on " + held}, awsRaisePolicy.name, ""},
		{"the policy of a role that he passes", []string{"Allow iam:CreatePolicyVersion on " + job, "Allow iam:PassRole on arn:aws:iam::*:role/runs", awsTestFunction}, awsRaisePolicy.name, awsStatic},
		{"the policy of one role and another one that he passes", []string{"Allow iam:CreatePolicyVersion on " + job, "Allow iam:PassRole on arn:aws:iam::*:role/maybe", awsTestFunction}, awsRaisePolicy.name, ""},
		{"the policy of a role that he passes to another service", []string{"Allow iam:CreatePolicyVersion on " + job, "Allow iam:PassRole on * if StringEquals iam:PassedToService = glue.amazonaws.com", awsTestFunction, "Allow glue:CreateDevEndpoint on *"},
			awsRaisePolicy.name, ""},
		{"the policy of a role that he passes to a service that he cannot use", []string{"Allow iam:CreatePolicyVersion on " + job, "Allow iam:PassRole on *", "Allow lambda:CreateFunction on *"}, awsRaisePolicy.name, ""},
		{"the policy of a role that a service takes with a condition", []string{"Allow iam:CreatePolicyVersion on " + late, "Allow iam:PassRole on *", awsTestFunction}, awsRaisePolicy.name, awsConditional},
		{"the policy of a role with a boundary that he passes", []string{"Allow iam:CreatePolicyVersion on " + capped, "Allow iam:PassRole on *", awsTestFunction}, awsRaisePolicy.name, ""},
		{"a new role", []string{"Allow iam:CreateRole,iam:AttachRolePolicy on arn:aws:iam::*:role/tmp-*"}, awsNew[0].name, awsStatic},
		{"a new role without rights", []string{"Allow iam:CreateRole on *"}, awsNew[0].name, ""},
		{"a new role with a name that fits both patterns", []string{"Allow iam:CreateRole on arn:aws:iam::*:role/ci-a?", "Allow iam:PutRolePolicy on arn:aws:iam::*:role/ci-?b"}, awsNew[0].name, awsStatic},
		{"no name fits both patterns", []string{"Allow iam:CreateRole on arn:aws:iam::*:role/ci-a?", "Allow iam:PutRolePolicy on arn:aws:iam::*:role/ci-b?"}, awsNew[0].name, ""},
		{"a new role under a boundary", []string{"Allow iam:CreateRole on * if StringEquals iam:PermissionsBoundary = x", "Allow iam:AttachRolePolicy on *"}, awsNew[0].name, ""},
		{"a new user", []string{"Allow iam:CreateUser,iam:PutUserPolicy,iam:CreateLoginProfile on arn:aws:iam::*:user/tmp-*"}, awsNew[1].name, awsStatic},
		{"a new user without a credential", []string{"Allow iam:CreateUser,iam:PutUserPolicy on arn:aws:iam::*:user/tmp-*"}, awsNew[1].name, ""},
	} {
		open, lambda := awsRoleOf(awsDoc(awsTrustHome)), awsDoc("Allow sts:AssumeRole to Service:lambda.amazonaws.com")
		runs, maybe := awsRoleOf(lambda), awsRoleOf(awsDoc("Allow sts:AssumeRole to Service:lambda.amazonaws.com if StringEquals corp:x = y"))
		open.Attached, runs.Attached, maybe.Attached = []string{held}, []string{job}, []string{late}
		g := awsGraphOf(t, awsWorld{
			"user/dana": awsInline(tt.lines...), "user/one": awsInline(), "user/two": awsInline(),
			"user/capped": {Boundary: awsARN("policy/cap")},
			"role/plain":  awsRoleOf(awsDoc("Allow sts:AssumeRole to Service:ec2.amazonaws.com")), "role/open": open, "group/team": awsInline(),
			"role/runs": runs, "role/glue": awsRoleOf(awsDoc("Allow sts:AssumeRole to Service:glue.amazonaws.com")), "role/maybe": maybe,
			"role/held": {Trust: lambda, Boundary: awsARN("policy/cap"), Attached: []string{capped}}, "role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_x_1": awsRoleOf(lambda),
		}) // the exports do not have the content of the policies, which does not matter for who can replace it
		if got := related(g, awsARN("user/dana"), tt.edge, awsControl); got != tt.want {
			t.Errorf("%s: got %q, want %q\n%s", tt.name, got, tt.want, strings.Join(edgeList(g), "\n"))
		}
	}
	// A role that raises itself needs no service for that.
	g := awsGraphOf(t, awsWorld{"role/runs": awsRoleOf(awsDoc("Allow sts:AssumeRole to Service:lambda.amazonaws.com"), "Allow iam:PutRolePolicy,iam:PassRole on "+awsARN("role/runs"), awsTestFunction)})
	awsWant(t, g, awsARN("role/runs"), awsRaisePassed.name, awsControl, "")
	awsWant(t, g, awsARN("role/runs"), "iam:PutRolePolicy", awsControl, awsStatic)
}

func TestAWSOtherIdentities(t *testing.T) {
	g := awsGraphOf(t, awsWorld{
		"user/dana":   awsInline("Allow iam:CreateAccessKey,iam:UpdateLoginProfile on arn:aws:iam::*:user/boss", "Allow iam:AddUserToGroup on "+awsARN("group/ops"), "Allow iam:UpdateAssumeRolePolicy on "+awsARN("role/app/deploy")),
		"user/self":   awsInline("Allow iam:CreateAccessKey on arn:aws:iam::*:user/${aws:username}"),
		"user/boss":   awsInline("Allow * on *"),
		"user/wrong":  awsInline("Allow iam:AddUserToGroup on arn:aws:iam::*:user/*"),
		"user/ops":    {Groups: []string{"ops"}},
		"user/less":   {Groups: []string{"ops"}, Inline: []awsDocument{*awsDoc("Deny iam:* on *")}},
		"group/lead":  awsInline("Allow iam:AddUserToGroup on " + awsARN("group/ops")),
		"user/capped": {Boundary: "arn:aws:iam::aws:policy/AdministratorAccess", Inline: []awsDocument{*awsDoc("Allow iam:AddUserToGroup on *")}},
		"user/no":     awsInline("Allow iam:CreateAccessKey on *", "Deny iam:CreateAccessKey on "+awsARN("user/boss")),
		"group/ops":   awsInline("Allow iam:CreateLoginProfile on " + awsARN("user/boss")),
		"group/own":   awsInline("Allow iam:CreateAccessKey on arn:aws:iam::*:user/${aws:username}"),
		"role/app/deploy": awsRoleOf(nil, "Allow iam:AddUserToGroup on "+awsARN("group/ops"),
			"Allow iam:* on "+awsARN("role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport")),
		"role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport": awsAdmin("Allow sts:AssumeRole to Service:support.amazonaws.com"),
	})
	dana, boss, ops, deploy := awsARN("user/dana"), awsARN("user/boss"), awsARN("group/ops"), awsARN("role/app/deploy")
	awsWant(t, g, dana, "iam:CreateAccessKey", boss, awsStatic)
	awsWant(t, g, dana, "iam:UpdateLoginProfile", boss, awsStatic)
	awsWant(t, g, dana, "iam:CreateLoginProfile", boss, "")
	awsWant(t, g, dana, "iam:CreateAccessKey", awsARN("user/self"), "")
	awsWant(t, g, awsARN("group/own"), "iam:CreateAccessKey", boss, "") // each member has only the own name
	awsWant(t, g, dana, "iam:AddUserToGroup", ops, awsStatic)
	awsWant(t, g, dana, "iam:UpdateAssumeRolePolicy", deploy, awsStatic)
	awsWant(t, g, awsARN("user/wrong"), "iam:AddUserToGroup", ops, "")
	awsWant(t, g, deploy, "iam:AddUserToGroup", ops, awsConditional)
	awsWant(t, g, awsARN("user/ops"), awsBelongs.name, ops, awsStatic)
	awsWant(t, g, awsARN("user/ops"), "iam:CreateLoginProfile", boss, awsStatic)
	awsWant(t, g, ops, "iam:CreateLoginProfile", boss, awsStatic)
	awsWant(t, g, awsARN("group/lead"), "iam:AddUserToGroup", ops, awsStatic)
	awsWant(t, g, awsARN("user/capped"), "iam:AddUserToGroup", ops, awsConditional)
	// The deny of this user takes away what the group gives, so he is no full member.
	awsWant(t, g, awsARN("user/less"), awsBelongs.name, ops, "")
	awsWant(t, g, awsARN("user/less"), "iam:CreateLoginProfile", boss, "")
	awsWant(t, g, awsARN("user/no"), "iam:CreateAccessKey", boss, "")
	awsWant(t, g, awsARN("user/no"), "iam:CreateAccessKey", awsARN("user/ops"), awsStatic)
	if by := blockedBy(g, awsARN("user/no"), "iam:CreateAccessKey", boss); !strings.Contains(by, `inline policy own of user no, statement 2: Deny iam:CreateAccessKey`) {
		t.Errorf("blocked by %q", by)
	}
	if by := blockedBy(g, awsARN("user/no"), "iam:CreateAccessKey", ops); by != "" {
		t.Errorf("an unimportant target is explained: %q", by)
	}
	for _, line := range edgeList(g) {
		if strings.Contains(line, "] "+awsARN("role/aws-service-role")) || strings.HasPrefix(line, awsARN("role/aws-service-role")) {
			t.Errorf("a service-linked role is no target: %s", line)
		}
	}
	if len(g.edges) > 0 && reaches(g, awsARN("user/self"), awsControl) {
		t.Error("the own access key is no gain")
	}
	if got := awsGrounds(g, dana, "iam:CreateAccessKey", boss); got != "inline policy own of user dana, statement 1: Allow iam:CreateAccessKey on arn:aws:iam::*:user/boss" {
		t.Errorf("the ground is %q", got)
	}
}

func TestAWSAssumeRole(t *testing.T) {
	dana, app := awsARN("user/staff/dana"), awsARN("role/app")
	assume := "Allow sts:AssumeRole on *"
	for _, tt := range []struct {
		name  string
		trust []string
		own   []string
		from  string
		edit  func(w awsWorld)
		want  string
	}{
		{name: "the account is trusted and the policy allows it", trust: []string{awsTrustHome}, own: []string{assume}, want: awsStatic},
		{name: "the account by its number", trust: []string{"Allow sts:AssumeRole to AWS:111122223333"}, own: []string{assume}, want: awsStatic},
		{name: "the account is trusted alone", trust: []string{awsTrustHome}, want: ""},
		{name: "another account is trusted", trust: []string{"Allow sts:AssumeRole to AWS:444455556666"}, own: []string{assume}, want: ""},
		{name: "the user is named", trust: []string{"Allow sts:AssumeRole to AWS:" + dana}, want: awsStatic},
		{name: "the user is named and denied", trust: []string{"Allow sts:AssumeRole to AWS:" + dana}, own: []string{"Deny sts:* on *"}, want: ""},
		{name: "another user is named", trust: []string{"Allow sts:AssumeRole to AWS:" + awsARN("user/dana")}, own: []string{assume}, want: ""},
		{name: "all of sts", trust: []string{"Allow sts:* to AWS:" + dana}, want: awsStatic},
		{name: "only the tags", trust: []string{"Allow sts:TagSession to AWS:" + dana}, own: []string{assume}, want: ""},
		{name: "a service is trusted", trust: []string{"Allow sts:AssumeRole to Service:ec2.amazonaws.com"}, own: []string{assume}, want: ""},
		{name: "with a second factor", trust: []string{awsTrustHome + " if Bool aws:MultiFactorAuthPresent = true"}, own: []string{assume}, want: awsConditional},
		{name: "the condition names him", trust: []string{awsTrustHome + " if ArnLike aws:PrincipalArn = arn:aws:iam::*:user/staff/*"}, own: []string{assume}, want: awsStatic},
		{name: "the condition names others", trust: []string{awsTrustHome + " if ArnLike aws:PrincipalArn = arn:aws:iam::*:user/boss"}, own: []string{assume}, want: ""},
		{name: "the trust denies him", trust: []string{awsTrustHome, "Deny sts:AssumeRole to AWS:" + dana}, own: []string{assume}, want: ""},
		{name: "the trust denies others", trust: []string{awsTrustHome, "Deny sts:AssumeRole to AWS:" + awsARN("user/boss")}, own: []string{assume}, want: awsStatic},
		{name: "the trust denies all others", trust: []string{awsTrustHome, "Deny sts:AssumeRole to !AWS:" + dana}, own: []string{assume}, want: awsStatic},
		{name: "the trust may deny it", trust: []string{awsTrustHome, "Deny sts:AssumeRole to AWS:* if NotIpAddress aws:SourceIp = 10.0.0.0/8"}, own: []string{assume}, want: awsConditional},
		{name: "a boundary does not limit a user who is named", trust: []string{"Allow sts:AssumeRole to AWS:" + dana}, want: awsStatic,
			edit: func(w awsWorld) {
				id := w["user/staff/dana"]
				id.Boundary = awsARN("policy/cap")
				w["user/staff/dana"] = id
			}},
		{name: "a boundary limits a role that is named", trust: []string{"Allow sts:AssumeRole to AWS:" + awsARN("role/ci")}, from: "role/ci", want: "",
			edit: func(w awsWorld) { w["role/ci"] = awsIdentity{Boundary: awsARN("policy/cap")} }},
		{name: "a role that is named", trust: []string{"Allow sts:AssumeRole to AWS:" + awsARN("role/ci")}, from: "role/ci", want: awsStatic,
			edit: func(w awsWorld) { w["role/ci"] = awsRoleOf(nil) }},
		{name: "a session of a role", trust: []string{"Allow sts:AssumeRole to AWS:arn:aws:sts::111122223333:assumed-role/ci/build"}, from: "role/x/ci", want: awsConditional,
			edit: func(w awsWorld) { w["role/x/ci"] = awsRoleOf(nil) }},
	} {
		w := awsWorld{"user/staff/dana": awsInline(tt.own...), "role/app": awsRoleOf(awsDoc(tt.trust...))}
		if tt.edit != nil {
			tt.edit(w)
		}
		g := awsGraphOf(t, w, func(c *Collector) {
			awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{awsARN("policy/cap"): {Current: awsDoc("Allow s3:* on *")}})
		})
		from := dana
		if tt.from != "" {
			from = awsARN(tt.from)
		}
		if got := related(g, from, "sts:AssumeRole", app); got != tt.want {
			t.Errorf("%s: got %q, want %q\n%s", tt.name, got, tt.want, strings.Join(edgeList(g), "\n"))
		}
	}
}

func TestAWSOtherAccounts(t *testing.T) {
	const far = "arn:aws:iam::444455556666:"
	trustOther := awsDoc("Allow sts:AssumeRole to AWS:arn:aws:iam::444455556666:root")
	home := awsWorld{
		"role/shared":  awsRoleOf(trustOther),
		"role/named":   awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:" + far + "role/ci")),
		"role/partner": awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:999988887777 if StringEquals sts:ExternalId")),
		"role/third":   awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:999988887777")),
		"role/stale":   awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:AIDAEXAMPLEGONE00001")),
		"role/lost":    awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:" + awsARN("user/unlisted"))),
	}
	other := awsWorld{
		"role/ci":    awsRoleOf(nil),
		"role/may":   awsRoleOf(nil, "Allow sts:AssumeRole on *"),
		"user/admin": awsInline("Allow * on *"),
	}
	build := func(more ...func(c *Collector)) *Graph {
		return awsGraphOf(t, home, append(more, func(c *Collector) { other.in(t, awsOther, c) })...)
	}
	g := build()
	awsWant(t, g, far+"role/may", "sts:AssumeRole", awsARN("role/shared"), awsStatic)
	awsWant(t, g, far+"role/ci", "sts:AssumeRole", awsARN("role/shared"), "")
	// Being named is not enough from another account.
	awsWant(t, g, far+"role/ci", "sts:AssumeRole", awsARN("role/named"), "")
	awsWant(t, g, far+"role/may", "sts:AssumeRole", awsARN("role/named"), "")
	awsWant(t, g, awsAdminID(awsOther), "sts:AssumeRole", awsARN("role/shared"), awsStatic)
	if !reaches(g, far+"user/admin", awsARN("role/shared")) || reaches(g, far+"role/ci", awsARN("role/shared")) {
		t.Error("the way of the administrator into the other account")
	}
	const partner = "arn:aws:iam::999988887777:root"
	awsWant(t, g, partner, "sts:AssumeRole", awsARN("role/partner"), awsConditional)
	awsWant(t, g, partner, "sts:AssumeRole", awsARN("role/third"), awsStatic)
	awsWant(t, g, awsARN("user/unlisted"), "sts:AssumeRole", awsARN("role/lost"), awsStatic)
	if g.nodes[g.index[partner]].start != startOutside {
		t.Error("an unknown account is outside")
	}
	if got := awsExposed(g, &exposedAWSThird); len(got) != 1 || !strings.Contains(got[0], "role third") {
		t.Errorf("third parties: %q", got)
	}
	if got := awsExposed(g, &exposedAWSStale); len(got) != 1 || !strings.Contains(got[0], "role stale") {
		t.Errorf("deleted identities: %q", got)
	}
	// A policy of the organization for resources keeps the other account out, and one for the
	// own organization does not.
	limited := func(line, unit string) *Graph {
		return build(func(c *Collector) {
			awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Parent: "r-1", Guards: []string{"p-rcp"}}, "r-1": {Kind: "root"}, unit: {Kind: "account", Parent: "r-1", Org: "o-corpexample"}})
			awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-rcp": {Name: "perimeter", Resource: true, Document: awsDoc(line)}})
		})
	}
	g = limited("Deny sts:* on * to AWS:*", "999900001111")
	awsWant(t, g, far+"role/may", "sts:AssumeRole", awsARN("role/shared"), "")
	org := "Deny sts:AssumeRole on * to AWS:* if StringNotEqualsIfExists aws:PrincipalOrgID = o-corpexample; BoolIfExists aws:PrincipalIsAWSService = false"
	awsWant(t, limited(org, "999900001111"), far+"role/may", "sts:AssumeRole", awsARN("role/shared"), awsConditional)
	awsWant(t, limited(org, awsOther), far+"role/may", "sts:AssumeRole", awsARN("role/shared"), awsStatic)
	if got := awsExposed(limited(org, "999988887777"), &exposedAWSThird); got != nil {
		t.Errorf("an account of the own organization is no third party: %q", got)
	}
	awsWant(t, limited(strings.Replace(org, "o-corpexample", "o-another", 1), awsOther), far+"role/may", "sts:AssumeRole", awsARN("role/shared"), "")
}

func TestAWSOpenTrust(t *testing.T) {
	g := awsGraphOf(t, awsWorld{
		"user/dana":   awsInline(),
		"role/all":    awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:*")),
		"role/but":    awsRoleOf(awsDoc("Allow sts:AssumeRole to !AWS:arn:aws:iam::999988887777:root")),
		"role/ip":     awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:* if IpAddress aws:SourceIp = 192.0.2.0/24")),
		"role/org":    awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:* if StringEquals aws:PrincipalOrgID = o-corpexample")),
		"role/staff":  awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:* if ArnLike aws:PrincipalArn = arn:aws:iam::111122223333:user/*")),
		"role/closed": awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:* if Bool aws:SecureTransport = false")),
	})
	for role, want := range map[string][3]string{ // from everybody, from outside under a condition, from the user
		"all": {awsStatic}, "but": {awsStatic}, "ip": {awsConditional}, "closed": {},
		"org": {"", awsConditional, awsConditional}, "staff": {"", awsConditional, awsStatic},
	} {
		got := [3]string{}
		for i, from := range []string{"aws:public", "aws:outside", awsARN("user/dana")} {
			got[i] = related(g, from, "sts:AssumeRole", awsARN("role/"+role))
		}
		if got != want {
			t.Errorf("role %s: got %q, want %q", role, got, want)
		}
	}
	if got := awsExposed(g, &exposedAWSTrust); len(got) != 3 {
		t.Errorf("open roles: %q", got)
	}
	if g.nodes[g.index["aws:public"]].start != startPublic {
		t.Error("anyone can start there")
	}
}

func TestAWSFederation(t *testing.T) {
	const (
		github = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
		eks    = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"
		saml   = "arn:aws:iam::111122223333:saml-provider/corp"
		aud    = "StringEquals token.actions.githubusercontent.com:aud = sts.amazonaws.com"
	)
	token := func(provider string, conditions ...string) awsIdentity {
		line := "Allow sts:AssumeRoleWithWebIdentity to Federated:" + provider
		if len(conditions) > 0 {
			line += " if " + strings.Join(conditions, "; ")
		}
		return awsRoleOf(awsDoc(line))
	}
	pod := token("arn:aws:iam::111122223333:oidc-provider/"+eks, "StringEquals "+eks+":sub = system:serviceaccount:shop:api", "StringEquals "+eks+":aud = sts.amazonaws.com")
	space := token("arn:aws:iam::111122223333:oidc-provider/"+eks, "StringLike "+eks+":sub = system:serviceaccount:shop:*")
	broken := token("arn:aws:iam::111122223333:oidc-provider/"+eks, "StringEquals "+eks+":sub = system:serviceaccount:shop:*")
	any := token("arn:aws:iam::111122223333:oidc-provider/" + eks)
	c := NewCollector(Limits{})
	awsWorld{
		"role/repo":  token(github, aud, "StringLike token.actions.githubusercontent.com:sub = repo:corp-example/app:ref:refs/heads/main"),
		"role/repos": token(github, aud, "StringLike token.actions.githubusercontent.com:sub = repo:corp-example/*:*"),
		"role/orgs":  token(github, aud, "StringLike token.actions.githubusercontent.com:sub = repo:*"),
		"role/loose": token(github, aud),
		"role/weak":  token(github, aud, "StringLikeIfExists token.actions.githubusercontent.com:sub = repo:corp-example/app:*"),
		"role/dead":  token(github, aud, "StringEquals token.actions.githubusercontent.com:sub = repo:corp-example/app:*"),
		"role/owner": token(github, aud, "StringEquals token.actions.githubusercontent.com:repository_owner = corp-example"),
		"role/idp":   token("arn:aws:iam::111122223333:oidc-provider/login.corp.example"),
		"role/wrong": awsRoleOf(awsDoc("Allow sts:AssumeRole to Federated:" + github)),
		"role/pool":  token("cognito-identity.amazonaws.com", "StringEquals cognito-identity.amazonaws.com:aud = eu-west-1:pool"),
		"role/saml":  awsRoleOf(awsDoc("Allow sts:AssumeRoleWithSAML to Federated:" + saml + " if StringEquals SAML:aud = https://signin.aws.amazon.com/saml")),
		"role/pod":   pod, "role/space": space, "role/broken": broken, "role/any": any,
		"role/pods":  awsRoleOf(awsDoc("Allow sts:AssumeRole,sts:TagSession to Service:pods.eks.amazonaws.com if StringEquals aws:RequestTag/kubernetes-namespace = shop")),
		"role/half":  awsRoleOf(awsDoc("Allow sts:AssumeRole to Service:pods.eks.amazonaws.com")),
		"user/idp":   awsInline("Allow iam:UpdateSAMLProvider on " + saml),
		"user/other": awsInline("Allow iam:UpdateSAMLProvider on " + saml + "-old"),
	}.in(t, awsHome, c)
	awsKeep(t, c, kindAWSCluster, map[string]awsCluster{"arn:aws:eks:eu-west-1:111122223333:cluster/c1": {Name: "c1", Issuer: "https://" + eks}})
	awsKeep(t, c, kindAWSIssuer, map[string]awsIssuer{"arn:aws:iam::111122223333:oidc-provider/" + eks: {URL: eks, Audiences: []string{"sts.amazonaws.com"}}})
	g := graphOf(t, c)

	const issuer = "aws:token:token.actions.githubusercontent.com:"
	const web = "sts:AssumeRoleWithWebIdentity"
	awsWant(t, g, issuer+"repo:corp-example/app:ref:refs/heads/main", web, awsARN("role/repo"), awsStatic)
	awsWant(t, g, issuer+"repo:corp-example/*:*", web, awsARN("role/repos"), awsStatic)
	awsWant(t, g, "aws:public", web, awsARN("role/orgs"), awsStatic)
	awsWant(t, g, "aws:public", web, awsARN("role/loose"), awsStatic)
	awsWant(t, g, issuer+"repo:corp-example/app:*", web, awsARN("role/weak"), awsStatic)
	awsWant(t, g, issuer+"repo:corp-example/app:*", web, awsARN("role/dead"), "")
	awsWant(t, g, strings.TrimSuffix(issuer, ":"), web, awsARN("role/owner"), awsConditional)
	awsWant(t, g, "aws:public", web, awsARN("role/repo"), "")
	awsWant(t, g, "aws:token:login.corp.example", web, awsARN("role/idp"), awsStatic)
	awsWant(t, g, "aws:token:cognito-identity.amazonaws.com:eu-west-1:pool", web, awsARN("role/pool"), awsStatic)
	awsWant(t, g, "aws:saml:"+saml, "sts:AssumeRoleWithSAML", awsARN("role/saml"), awsStatic)
	awsWant(t, g, awsARN("user/idp"), "iam:UpdateSAMLProvider", awsARN("role/saml"), awsStatic)
	awsWant(t, g, awsARN("user/other"), "iam:UpdateSAMLProvider", awsARN("role/saml"), "")
	if n := g.nodes[g.index[issuer+"repo:corp-example/*:*"]]; n.start != startOutside {
		t.Errorf("a repository is outside: %+v", n)
	}
	if got := awsExposed(g, &exposedAWSToken); len(got) != 4 {
		t.Errorf("loose federation: %q", got)
	}
	for _, line := range edgeList(g) {
		if strings.Contains(line, "] "+awsARN("role/wrong")+" ") && !strings.Contains(line, awsHolds.name) && !strings.Contains(line, awsOneOf.name) {
			t.Errorf("the action does not fit: %s", line)
		}
		if strings.Contains(line, "aws:token:"+eks) {
			t.Errorf("a known cluster is no outside issuer: %s", line)
		}
	}

	v := awsViewOf(c)
	for _, tt := range []struct {
		role, subject, audience string
		want                    answer
	}{
		{"pod", "system:serviceaccount:shop:api", "sts.amazonaws.com", yes},
		{"pod", "system:serviceaccount:shop:web", "sts.amazonaws.com", no},
		{"pod", "system:serviceaccount:shop:api", "other", no},
		{"space", "system:serviceaccount:shop:web", "sts.amazonaws.com", yes},
		{"space", "system:serviceaccount:shop:web", "not-registered", no},
		{"space", "system:serviceaccount:web:shop", "sts.amazonaws.com", no},
		{"broken", "system:serviceaccount:shop:api", "sts.amazonaws.com", no},
		{"any", "system:serviceaccount:kube-system:default", "sts.amazonaws.com", yes},
		{"repo", "system:serviceaccount:shop:api", "sts.amazonaws.com", no},
		{"nobody", "system:serviceaccount:shop:api", "sts.amazonaws.com", no},
	} {
		if got, grounds := v.acceptsToken(awsARN("role/"+tt.role), eks, tt.subject, tt.audience); got != tt.want || (got == yes) != (len(grounds) > 0) {
			t.Errorf("%+v: got %d, grounds %v", tt, got, grounds)
		}
	}
	if got := v.tokens[eks]; len(got) != 4 {
		t.Errorf("%d roles accept tokens of the cluster", len(got))
	}
	for role, want := range map[string]answer{"pods": yes, "half": no, "pod": no, "nobody": no} {
		if got, _ := v.acceptsPod(awsPodRole{Cluster: "c1", Namespace: "shop", Account: "api", Role: awsARN("role/" + role)}, eks); got != want {
			t.Errorf("Pod Identity with role %s: got %d", role, got)
		}
	}
	if got, _ := v.acceptsPod(awsPodRole{Cluster: "c1", Namespace: "web", Account: "api", Role: awsARN("role/pods")}, eks); got != no {
		t.Error("the tag names another namespace")
	}
}

// awsGrant writes one allow for each step, for its first or its last alternative.
func awsGrant(steps []awsStep, last bool) (out []string) {
	for _, step := range steps {
		act := step[0]
		if last {
			act = step[len(step)-1]
		}
		out = append(out, "Allow "+awsActions[act.action]+" on *")
	}
	return out
}

// Every way that passes a role needs each of its steps, the pass itself, the right service in
// the condition and a role that trusts this service.
func TestAWSPassRole(t *testing.T) {
	admin, other := awsARN("role/service/admin"), awsARN("role/other")
	for _, w := range awsPassWays {
		run := func(service string, lines ...string) *Graph {
			return awsGraphOf(t, awsWorld{
				"user/dana": awsInline(lines...), "role/service/admin": awsAdmin("Allow sts:AssumeRole,sts:TagSession to Service:" + service), "role/other": awsAdmin(awsTrustHome),
			}, func(c *Collector) {
				awsKeep(t, c, kindAWSProfile, map[string]awsProfile{awsARN("instance-profile/p"): {Role: admin}})
			})
		}
		want := awsStatic
		if w.open != "" {
			want = awsConditional
		}
		pass := "Allow iam:PassRole on * if StringEquals iam:PassedToService = " + w.service
		for _, last := range []bool{false, true} {
			lines := append(awsGrant(w.steps, last), pass)
			g := run(w.service, lines...)
			awsWant(t, g, awsARN("user/dana"), w.name, admin, want)
			awsWant(t, g, awsARN("user/dana"), w.name, other, "")
			seen := map[string]bool{}
			for i, line := range lines {
				if !seen[line] && strings.Count(strings.Join(lines, "\n"), line) == 1 {
					awsWant(t, run(w.service, slices.Delete(slices.Clone(lines), i, i+1)...), awsARN("user/dana"), w.name, admin, "")
				}
				seen[line] = true
			}
		}
		awsWant(t, run("other.amazonaws.com", append(awsGrant(w.steps, false), pass)...), awsARN("user/dana"), w.name, admin, "")
		awsWant(t, run(w.service, append(awsGrant(w.steps, false), "Allow iam:PassRole on * if StringEquals iam:PassedToService = other.amazonaws.com")...), awsARN("user/dana"), w.name, admin, "")
	}
}

func TestAWSPassRoleLimits(t *testing.T) {
	const lambda = "Allow sts:AssumeRole to Service:lambda.amazonaws.com"
	run := func(trust string, lines ...string) *Graph {
		return awsGraphOf(t, awsWorld{"user/dana": awsInline(lines...), "role/admin": awsAdmin(trust)})
	}
	dana, admin, create := awsARN("user/dana"), awsARN("role/admin"), "iam:PassRole + lambda:CreateFunction"
	function := "Allow lambda:CreateFunction,lambda:InvokeFunction on *"
	g := run(lambda, function, "Allow iam:PassRole on *")
	awsWant(t, g, dana, create, admin, awsStatic)
	if got := awsExposed(g, &exposedAWSPass); len(got) != 1 {
		t.Errorf("pass to all: %q", got)
	}
	if got := awsGrounds(g, dana, create, admin); !strings.HasPrefix(got, "inline policy own of user dana, statement 2: Allow iam:PassRole on *; trust") && !strings.HasPrefix(got, "inline policy own of user dana, statement 2: Allow iam:PassRole on *; inline") {
		t.Errorf("the grounds are %q", got)
	}
	g = run(lambda, function, "Allow iam:PassRole on *", "Deny iam:PassRole on "+admin)
	awsWant(t, g, dana, create, admin, "")
	if by := blockedBy(g, dana, create, admin); !strings.Contains(by, "statement 3: Deny iam:PassRole") {
		t.Errorf("blocked by %q", by)
	}
	awsWant(t, run(lambda, function, "Allow iam:PassRole on *", "Deny lambda:CreateFunction on *"), dana, create, admin, "")
	awsWant(t, run(lambda, "Allow lambda:CreateFunction,lambda:CreateEventSourceMapping on arn:aws:lambda:*:*:function:*", "Allow iam:PassRole on *"), dana, create, admin, "")
	awsWant(t, run("Allow sts:AssumeRole to Service:lambda.eu-west-1.amazonaws.com", function, "Allow iam:PassRole on *"), dana, create, admin, awsStatic)
	awsWant(t, run(lambda+" if StringEquals aws:SourceAccount = 111122223333", function, "Allow iam:PassRole on *"), dana, create, admin, awsStatic)
	awsWant(t, run(lambda+" if StringEquals aws:SourceAccount = 999988887777", function, "Allow iam:PassRole on *"), dana, create, admin, "")
	awsWant(t, run(lambda+" if ArnLike aws:SourceArn = arn:aws:lambda:*:111122223333:function:one", function, "Allow iam:PassRole on *"), dana, create, admin, awsConditional)
	// An instance needs an instance profile for the role.
	ec2 := "Allow sts:AssumeRole to Service:ec2.amazonaws.com"
	awsWant(t, run(ec2, "Allow ec2:RunInstances,iam:PassRole on *"), dana, "iam:PassRole + ec2:RunInstances", admin, awsConditional)
	awsWant(t, run(ec2, "Allow ec2:RunInstances,iam:PassRole,iam:CreateInstanceProfile,iam:AddRoleToInstanceProfile on *"), dana, "iam:PassRole + ec2:RunInstances", admin, awsStatic)
	// The service for pods tags its sessions, so the trust has to allow that too.
	association := "Allow eks:CreatePodIdentityAssociation,iam:PassRole on *"
	awsWant(t, run("Allow sts:AssumeRole,sts:TagSession to Service:pods.eks.amazonaws.com", association), dana, "iam:PassRole + eks:CreatePodIdentityAssociation", admin, awsConditional)
	awsWant(t, run("Allow sts:AssumeRole to Service:pods.eks.amazonaws.com", association), dana, "iam:PassRole + eks:CreatePodIdentityAssociation", admin, "")
	awsWant(t, run(ec2, "Allow iam:* on *", "Allow ec2:RunInstances on arn:aws:ec2:*:*:instance/*"), dana, "iam:PassRole + ec2:RunInstances", admin, "")
}

var awsThings = map[string]string{
	"lambda:function": "arn:aws:lambda:eu-west-1:111122223333:function:report", "ec2:instance": "arn:aws:ec2:eu-west-1:111122223333:instance/i-0example0000001",
	"ecs:task-definition": "arn:aws:ecs:eu-west-1:111122223333:task-definition/api:3", "glue:devEndpoint": "arn:aws:glue:eu-west-1:111122223333:devEndpoint/dev",
	"cloudformation:stack": "arn:aws:cloudformation:eu-west-1:111122223333:stack/base/1", "codebuild:project": "arn:aws:codebuild:eu-west-1:111122223333:project/build",
	"states:stateMachine": "arn:aws:states:eu-west-1:111122223333:stateMachine:flow", "apprunner:service": "arn:aws:apprunner:eu-west-1:111122223333:service/web/1",
	"batch:job-definition": "arn:aws:batch:eu-west-1:111122223333:job-definition/night:1", "sagemaker:notebook-instance": "arn:aws:sagemaker:eu-west-1:111122223333:notebook-instance/lab",
	"sagemaker:user-profile": "arn:aws:sagemaker:eu-west-1:111122223333:user-profile/d-1/dana",
}

// Every way into something that runs needs each of its steps on this resource.
func TestAWSRunningResources(t *testing.T) {
	dana, role := awsARN("user/dana"), awsARN("role/app")
	for _, w := range awsRunWays {
		thing, state, _ := strings.Cut(w.thing, " ")
		arn := awsThings[thing]
		if arn == "" {
			t.Errorf("%s has no sample", w.thing)
			continue
		}
		run := func(state string, lines ...string) *Graph {
			return awsGraphOf(t, awsWorld{"user/dana": awsInline(lines...), "role/app": awsRoleOf(nil)}, func(c *Collector) {
				awsKeep(t, c, kindAWSResource, map[string]awsResource{arn: {Name: "it", Roles: []string{role}, State: state}})
			})
		}
		want := awsStatic
		if w.open != "" {
			want = awsConditional
		}
		var lines []string
		for _, step := range w.steps {
			on := arn
			if act := step[0]; act.on != "" {
				on = "arn:aws:" + strings.Replace(awsTypes[act.on], "ACCOUNT", awsHome, 1)
			}
			lines = append(lines, "Allow "+awsActions[step[0].action]+" on "+on)
		}
		g := run(state, lines...)
		awsWant(t, g, dana, w.name, arn, want)
		awsWant(t, g, arn, awsRuns.name, role, awsStatic)
		if n := g.nodes[g.index[arn]]; (n.start == startWorkload) == awsNoCode[thing] {
			t.Errorf("%s: %+v", arn, n)
		}
		for i := range lines {
			awsWant(t, run(state, slices.Delete(slices.Clone(lines), i, i+1)...), dana, w.name, arn, "")
		}
		if state != "" {
			awsWant(t, run("stopped", lines...), dana, w.name, arn, "")
		}
		awsWant(t, run(state, strings.ReplaceAll(strings.Join(lines, "\n"), arn, arn+"-other")), dana, w.name, arn, "")
		if _, ok := run("deleted", lines...).index[arn]; ok {
			t.Errorf("%s is gone and still there", arn)
		}
	}
	for _, list := range [][]*awsWay{awsPassWays, awsRunWays, awsUserWays, awsGroupWays, awsRoleWays, awsNew, awsOrgWays, {awsRoot, awsSAMLWay}} {
		for _, w := range list {
			for _, step := range w.steps {
				for _, act := range step {
					if _, ok := awsTypes[act.on]; act.on != "" && !ok {
						t.Errorf("%s: no type %q", w.name, act.on)
					}
				}
			}
			if w.weight < 1 || w.weight > 5 || w.allows == "" || w.fix == "" {
				t.Errorf("%s is not complete", w.name)
			}
		}
	}
}

func TestAWSResourceRoles(t *testing.T) {
	const instance = "arn:aws:ec2:eu-west-1:111122223333:instance/i-0"
	profile := awsARN("instance-profile/web-profile")
	g := awsGraphOf(t, awsWorld{
		"role/web": awsAdmin("Allow sts:AssumeRole to Service:ec2.amazonaws.com"), "role/path/etl": awsRoleOf(nil), "role/web-profile": awsRoleOf(nil),
		"user/scoped": awsInline("Allow ssm:SendCommand on arn:aws:ssm:*:*:document/AWS-RunShellScript," + instance + "1"),
		"user/doc":    awsInline("Allow ssm:SendCommand on arn:aws:ssm:*:*:document/AWS-UpdateSSMAgent," + instance + "1"),
	}, func(c *Collector) {
		awsKeep(t, c, kindAWSProfile, map[string]awsProfile{profile: {Role: awsARN("role/web")}})
		awsKeep(t, c, kindAWSResource, map[string]awsResource{
			instance + "1": {Name: "old", Roles: []string{profile}, State: "running", Tokens: "optional", Hops: 1},
			instance + "2": {Name: "hops", Roles: []string{profile}, State: "running", Tokens: "required", Hops: 2},
			instance + "3": {Name: "good", Roles: []string{profile}, State: "running", Tokens: "required", Hops: 1},
			instance + "4": {Name: "off", Roles: []string{profile}, State: "running", Tokens: "optional", NoIMDS: true},
			instance + "5": {Name: "lost", Roles: []string{awsARN("instance-profile/other")}, State: "running"},
			"arn:aws:glue:eu-west-1:111122223333:job/a": {Name: "a", Roles: []string{"path/etl"}},
			"not an arn": {Name: "odd"},
		})
	})
	awsWant(t, g, instance+"1", awsRuns.name, awsARN("role/web"), awsStatic)
	awsWant(t, g, instance+"1", awsRuns.name, awsARN("role/web-profile"), "") // the name of a profile is not the name of a role
	awsWant(t, g, instance+"4", awsRuns.name, awsARN("role/web"), "")
	if blockedBy(g, instance+"4", awsRuns.name, awsARN("role/web")) == "" {
		t.Error("the metadata service is off, and nothing says so")
	}
	awsWant(t, g, "arn:aws:glue:eu-west-1:111122223333:job/a", awsRuns.name, awsARN("role/path/etl"), awsStatic)
	awsWant(t, g, awsARN("user/scoped"), "ssm:SendCommand", instance+"1", awsStatic)
	awsWant(t, g, awsARN("user/scoped"), "ssm:SendCommand", instance+"2", "")
	awsWant(t, g, awsARN("user/doc"), "ssm:SendCommand", instance+"1", "")
	if !reaches(g, awsARN("user/scoped"), awsControl) {
		t.Error("the way over the instance is missing")
	}
	if got := awsExposed(g, &exposedAWSMetadata); !slices.Equal(got, []string{"old", "hops"}) {
		t.Errorf("metadata: %q", got)
	}
	if !slices.Contains(g.notes, noteAWSRoles) {
		t.Errorf("notes: %q", g.notes)
	}
}

func TestAWSManagementAccount(t *testing.T) {
	build := func(management bool) (*Collector, *Graph) {
		c := NewCollector(Limits{})
		awsWorld{
			"user/sso":   awsInline("Allow sso:* on *"),
			"user/root":  awsInline("Allow sts:AssumeRoot on arn:aws:iam::444455556666:root"),
			"user/guard": awsInline("Allow organizations:DetachPolicy on *"),
		}.in(t, awsHome, c)
		awsKeep(t, c, kindAWSUnit, map[string]awsUnit{
			awsHome: {Kind: "account", Parent: "r-1", Management: management}, awsOther: {Kind: "account", Parent: "r-1"}, "999988887777": {Kind: "account", Parent: "r-1"}, "r-1": {Kind: "root"},
		})
		return c, graphOf(t, c)
	}
	_, g := build(true)
	const org = "aws:organization:" + awsHome
	awsWant(t, g, awsARN("user/sso"), "sso:CreateAccountAssignment", org, awsConditional)
	awsWant(t, g, awsARN("user/sso"), "sso:PutInlinePolicyToPermissionSet", org, awsConditional)
	awsWant(t, g, awsControl, "sso:CreateAccountAssignment", org, awsConditional)
	awsWant(t, g, org, awsOrgHolds.name, awsAdminID(awsOther), awsStatic)
	awsWant(t, g, awsARN("user/root"), "sts:AssumeRoot", awsAdminID(awsOther), awsConditional)
	awsWant(t, g, awsARN("user/root"), "sts:AssumeRoot", awsAdminID("999988887777"), "")
	if got := awsExposed(g, &exposedAWSGuards); !slices.Equal(got, []string{"user guard"}) {
		t.Errorf("guards: %q", got)
	}
	if _, g := build(false); reaches(g, awsARN("user/sso"), awsAdminID(awsOther)) || reaches(g, awsARN("user/root"), awsAdminID(awsOther)) || awsExposed(g, &exposedAWSGuards) != nil {
		t.Error("a member account has no rights in the organization")
	}
}

func TestAWSClusterRights(t *testing.T) {
	const one, two = "arn:aws:eks:eu-west-1:111122223333:cluster/one", "arn:aws:eks:eu-west-1:111122223333:cluster/two"
	c := NewCollector(Limits{})
	awsWorld{
		"user/dana": awsInline("Allow eks:CreateAccessEntry on "+one, "Allow eks:AssociateAccessPolicy on arn:aws:eks:*:*:access-entry/one/*"),
		"user/half": awsInline("Allow eks:CreateAccessEntry on *"),
	}.in(t, awsHome, c)
	awsKeep(t, c, kindAWSCluster, map[string]awsCluster{one: {Name: "one", Mode: "API"}, two: {Name: "two", Mode: "CONFIG_MAP"}})
	v := awsViewOf(c)
	var got []string
	for _, r := range v.clusterRights {
		open := slices.ContainsFunc(r.grounds, func(n int32) bool { return v.b.grounds[n].open })
		got = append(got, fmt.Sprint(v.b.nodes[r.from].id, " ", r.cluster, " ", open))
	}
	want := []string{awsARN("user/dana") + " " + one + " false", awsControl + " " + one + " false", awsControl + " " + two + " true"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// What the simulator confirms needs no policy, and what it denies gives no edge.
func TestAWSEvidence(t *testing.T) {
	c := NewCollector(Limits{})
	awsWorld{
		"role/admin": awsAdmin("Allow sts:AssumeRole to Service:lambda.amazonaws.com"),
		"role/app":   awsAdmin(awsTrustHome),
		"user/dana":  awsInline("Allow iam:PassRole,lambda:* on *"),
	}.in(t, awsHome, c)
	decide := func(who, action, resource, decision string) {
		c.put(kindAWSDecision, join(awsARN(who), action, resource), awsDecision{Principal: awsARN(who), Action: action, Resource: resource, Decision: decision})
	}
	for _, action := range []string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"} {
		decide("user/erin", action, "*", "allowed")
	}
	decide("user/frank", "sts:AssumeRole", awsARN("role/app"), "allowed")
	decide("user/dana", "iam:PassRole", awsARN("role/admin"), "implicitDeny")
	c.put(kindAWSDecision, "odd", awsDecision{Principal: "nobody", Action: "iam:PassRole", Decision: "allowed"})
	g := graphOf(t, c)
	const create = "iam:PassRole + lambda:CreateFunction"
	awsWant(t, g, awsARN("user/erin"), create, awsARN("role/admin"), awsConfirmed)
	awsWant(t, g, awsARN("user/frank"), "sts:AssumeRole", awsARN("role/app"), awsConfirmed)
	awsWant(t, g, awsARN("user/dana"), create, awsARN("role/admin"), "")
	if by := blockedBy(g, awsARN("user/dana"), create, awsARN("role/admin")); !strings.Contains(by, "policy simulation: implicitDeny") {
		t.Errorf("blocked by %q", by)
	}
}

func TestAWSCaller(t *testing.T) {
	c := NewCollector(Limits{})
	awsWorld{"role/x/ops": awsRoleOf(nil)}.in(t, awsHome, c)
	for _, arn := range []string{"arn:aws:sts::111122223333:assumed-role/ops/dana", awsARN("root"), awsARN("user/unlisted")} {
		c.put(kindCaller, join(string(AWS), arn), struct{}{})
	}
	c.put(kindCaller, join(string(GCP), "dana@corp.example"), struct{}{})
	g := graphOf(t, c)
	for _, id := range []string{awsARN("role/x/ops"), awsARN("root"), awsARN("user/unlisted")} {
		if i, ok := g.index[id]; !ok || !g.nodes[i].caller {
			t.Errorf("%s made the exports", id)
		}
	}
	awsWant(t, g, awsARN("root"), awsLiteral.name, awsControl, awsStatic)
	if _, ok := g.index["dana@corp.example"]; ok {
		t.Error("the caller of another provider")
	}
}

// Many targets that a statement gives alike get one edge, and a deny for some of them counts.
func TestAWSClasses(t *testing.T) {
	w := awsWorld{
		"user/a": awsInline("Allow iam:UpdateAssumeRolePolicy on *"),
		"user/b": awsInline("Allow iam:UpdateAssumeRolePolicy on *"),
		"user/c": awsInline("Allow iam:UpdateAssumeRolePolicy on *", "Deny iam:* on "+awsARN("role/r07")),
	}
	for i := range 40 {
		name := fmt.Sprintf("r%02d", i)
		w["role/"+name] = awsRoleOf(nil)
	}
	w["role/r07"] = awsAdmin()
	g := awsGraphOf(t, w)
	direct := 0
	for _, e := range g.edges {
		if e.kind == &awsRoleWays[0].kind {
			direct++
		}
	}
	if direct != 3 {
		t.Errorf("%d edges for three statements", direct)
	}
	for user, want := range map[string]bool{"a": true, "b": true, "c": false} {
		if got := reaches(g, awsARN("user/"+user), awsARN("role/r07")); got != want {
			t.Errorf("user %s reaches the role: %v", user, got)
		}
		if !reaches(g, awsARN("user/"+user), awsARN("role/r08")) {
			t.Errorf("user %s does not reach the others", user)
		}
	}
	if by := blockedBy(g, awsARN("user/c"), "iam:UpdateAssumeRolePolicy", awsARN("role/r07")); by == "" {
		t.Error("the deny is not explained")
	}
}

// Other partitions work the same and never mix.
func TestAWSPartitions(t *testing.T) {
	c := NewCollector(Limits{})
	awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{
		"arn:aws-cn:iam::111122223333:user/dana":  awsInline("Allow iam:PassRole,lambda:*,sts:AssumeRole on *"),
		"arn:aws-cn:iam::111122223333:role/admin": {Attached: []string{"arn:aws-cn:iam::aws:policy/AdministratorAccess"}, Trust: awsDoc("Allow sts:AssumeRole to Service:lambda.amazonaws.com.cn")},
		"arn:aws:iam::444455556666:role/far":      awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:111122223333")),
		"arn:aws:iam::444455556666:role/all":      awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:* if StringLike aws:PrincipalArn = *:user/dana")),
	})
	g := graphOf(t, c)
	awsWant(t, g, "arn:aws-cn:iam::111122223333:user/dana", "iam:PassRole + lambda:CreateFunction", "arn:aws-cn:iam::111122223333:role/admin", awsStatic)
	awsWant(t, g, "arn:aws-cn:iam::111122223333:user/dana", "sts:AssumeRole", "arn:aws:iam::444455556666:role/far", "")
	awsWant(t, g, "arn:aws-cn:iam::111122223333:user/dana", "sts:AssumeRole", "arn:aws:iam::444455556666:role/all", "")
}

// A limit of the caller that keeps a strong role out of reach is explained.
func TestAWSBlockedAssume(t *testing.T) {
	g := awsGraphOf(t, awsWorld{
		"role/ci":    {Boundary: awsARN("policy/cap")},
		"role/admin": awsAdmin("Allow sts:AssumeRole to AWS:" + awsARN("role/ci")),
		"role/plain": awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:" + awsARN("role/ci"))),
	}, func(c *Collector) {
		awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{awsARN("policy/cap"): {Current: awsDoc("Allow s3:* on *")}})
	})
	if by := blockedBy(g, awsARN("role/ci"), "sts:AssumeRole", awsARN("role/admin")); !strings.Contains(by, "policy/cap does not allow sts:AssumeRole") {
		t.Errorf("blocked by %q", by)
	}
	if by := blockedBy(g, awsARN("role/ci"), "sts:AssumeRole", awsARN("role/plain")); by != "" {
		t.Errorf("a role without rights is explained: %q", by)
	}
}

// Records that make no sense, circles, and damaged documents.
func TestAWSOddRecords(t *testing.T) {
	broken := awsDoc()
	broken.Unreadable = true
	g := awsGraphOf(t, awsWorld{
		"role/a":  awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:" + awsARN("role/b"))),
		"role/b":  awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:" + awsARN("role/a") + ",AWS:" + awsARN("role/b") + ",AWS:arn:odd,Moon:x,CanonicalUser:y")),
		"user/":   {},
		"moon/x":  {},
		"user/u":  {Groups: []string{"missing"}, Inline: []awsDocument{*broken, {}}, Attached: []string{"", "odd"}, Boundary: "odd"},
		"role/no": {},
	}, func(c *Collector) {
		awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{"odd": awsInline("Allow * on *")})
		awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Parent: "ou-1"}, "ou-1": {Parent: awsHome}}) // a circle
		awsKeep(t, c, kindAWSResource, map[string]awsResource{"arn:aws:s3:::bucket/x": {Roles: []string{"", "x"}}})
		awsKeep(t, c, kindAWSCluster, map[string]awsCluster{"odd": {}})
		awsKeep(t, c, kindAWSProfile, map[string]awsProfile{"x": {}})
	})
	if !reaches(g, awsARN("role/a"), awsARN("role/b")) || !reaches(g, awsARN("role/b"), awsARN("role/a")) {
		t.Error("two roles that trust each other")
	}
	if _, ok := g.index["odd"]; ok {
		t.Error("an identity without an ARN")
	}
	if !slices.Contains(g.notes, noteAWSUnreadable) {
		t.Errorf("the notes are %q", g.notes)
	}
	if empty := graphOf(t, NewCollector(Limits{})); len(empty.nodes) != 0 || len(empty.notes) != 0 {
		t.Error("something out of nothing")
	}
}

// The steps of a way are about one new thing, so one name has to be allowed for all of them.
func TestAWSNewNames(t *testing.T) {
	const pass = "Allow iam:PassRole on *"
	function := func(name string) string { return "arn:aws:lambda:*:*:function:" + name }
	for _, tt := range []struct {
		name  string
		lines []string
		edge  string
		to    string
		want  string
	}{
		{"one name", []string{pass, "Allow lambda:CreateFunction on " + function("a-*"), "Allow lambda:InvokeFunction on " + function("a-b*")}, awsPassWays[0].name, awsARN("role/admin"), awsStatic},
		{"two names", []string{pass, "Allow lambda:CreateFunction on " + function("a-*"), "Allow lambda:InvokeFunction on " + function("b-*")}, awsPassWays[0].name, awsARN("role/admin"), ""},
		{"two names, and another way to start it", []string{pass, "Allow lambda:CreateFunction on " + function("a-*"), "Allow lambda:InvokeFunction on " + function("b-*"), "Allow lambda:CreateEventSourceMapping on *"}, awsPassWays[0].name, awsARN("role/admin"), awsStatic},
		{"the second of two names", []string{pass, "Allow lambda:CreateFunction on " + function("a-*") + "," + function("b-*"), "Allow lambda:InvokeFunction on " + function("b-*")}, awsPassWays[0].name, awsARN("role/admin"), awsStatic},
		{"the name that is left is denied", []string{pass, "Allow lambda:CreateFunction on " + function("a-*"), "Allow lambda:InvokeFunction on *", "Deny lambda:InvokeFunction on " + function("a-*")}, awsPassWays[0].name, awsARN("role/admin"), ""},
		{"a part of the names is denied", []string{pass, "Allow lambda:* on *", "Deny lambda:* on " + function("prod-*")}, awsPassWays[0].name, awsARN("role/admin"), awsStatic},
		{"roles with two names", []string{"Allow iam:CreateRole on arn:aws:iam::*:role/a-*", "Allow iam:AttachRolePolicy on arn:aws:iam::*:role/b-*"}, awsNew[0].name, awsControl, ""},
		{"roles with one name", []string{"Allow iam:CreateRole on arn:aws:iam::*:role/*-ci", "Allow iam:AttachRolePolicy on arn:aws:iam::*:role/b-*"}, awsNew[0].name, awsControl, awsStatic},
	} {
		g := awsGraphOf(t, awsWorld{"user/dana": awsInline(tt.lines...), "role/admin": awsAdmin("Allow sts:AssumeRole to Service:lambda.amazonaws.com")})
		if got := related(g, awsARN("user/dana"), tt.edge, tt.to); got != tt.want {
			t.Errorf("%s: got %q, want %q\n%s", tt.name, got, tt.want, strings.Join(edgeList(g), "\n"))
		}
	}
	// The name of a role or a user that exists is none for a new one, under each path.
	for _, tt := range []struct{ line, there, edge, want string }{
		{"Allow iam:CreateRole,iam:AttachRolePolicy on arn:aws:iam::*:role/ci", "role/ci", awsNew[0].name, ""},
		{"Allow iam:CreateRole,iam:AttachRolePolicy on arn:aws:iam::*:role/ci", "role/app/ci", awsNew[0].name, ""},
		{"Allow iam:CreateRole,iam:AttachRolePolicy on arn:aws:iam::*:role/ci", "user/ci", awsNew[0].name, awsStatic},
		{"Allow iam:CreateRole,iam:AttachRolePolicy on arn:aws:iam::*:role/ci*", "role/ci", awsNew[0].name, awsStatic},
		{"Allow iam:CreateRole,iam:AttachRolePolicy on arn:aws:iam::*:role/ci,arn:aws:iam::*:role/cd", "role/ci", awsNew[0].name, awsStatic},
		{"Allow iam:CreateRole on arn:aws:iam::*:role/ci*,arn:aws:iam::*:role/cd|Allow iam:AttachRolePolicy on arn:aws:iam::*:role/ci*", "role/ci", awsNew[0].name, awsStatic},
		{"Allow iam:CreateUser,iam:AttachUserPolicy on arn:aws:iam::*:user/ci|Allow iam:CreateAccessKey on *", "user/ci", awsNew[1].name, ""},
		{"Allow iam:CreateUser,iam:AttachUserPolicy on arn:aws:iam::*:user/ci|Allow iam:CreateAccessKey on *", "role/ci", awsNew[1].name, awsStatic},
	} {
		g := awsGraphOf(t, awsWorld{"user/dana": awsInline(strings.Split(tt.line, "|")...), tt.there: {}})
		if got := related(g, awsARN("user/dana"), tt.edge, awsControl); got != tt.want {
			t.Errorf("%s with %s: got %q, want %q", tt.line, tt.there, got, tt.want)
		}
	}
	// An answer of the simulator is about one name as well.
	for on, want := range map[string]string{function("a-*"): awsStatic, function("b-*"): ""} {
		g := awsGraphOf(t, awsWorld{
			"user/dana": awsInline(pass, "Allow lambda:InvokeFunction on "+on), "role/admin": awsAdmin("Allow sts:AssumeRole to Service:lambda.amazonaws.com"),
		}, func(c *Collector) {
			awsKeep(t, c, kindAWSDecision, map[string]awsDecision{"x": {
				Principal: awsARN("user/dana"), Action: "lambda:CreateFunction", Resource: "arn:aws:lambda:eu-west-1:111122223333:function:a-1", Decision: "allowed",
			}})
		})
		awsWant(t, g, awsARN("user/dana"), awsPassWays[0].name, awsARN("role/admin"), want)
	}
}

// One name has to pass the denies, the boundary and the organization together. What each of them
// leaves by itself is not enough.
func TestAWSOneNameForAllLayers(t *testing.T) {
	const both = "iam:CreateRole,iam:PutRolePolicy"
	role := func(name string) string { return "arn:aws:iam::*:role/" + name }
	for _, tt := range []struct {
		name          string
		own, cap, scp []string
		want          string
	}{
		{name: "two denies cover all names", own: []string{"Allow " + both + " on *", "Deny iam:CreateRole on " + role("prod*"), "Deny iam:CreateRole on !" + role("prod*")}, want: ""},
		{name: "two denies leave one name", own: []string{"Allow " + both + " on *", "Deny iam:CreateRole on " + role("prod*"), "Deny iam:CreateRole on !" + role("prod*") + "," + role("dev")}, want: awsStatic},
		{name: "two denies leave each step another name", own: []string{"Allow " + both + " on *", "Deny iam:CreateRole on !" + role("a*"), "Deny iam:PutRolePolicy on " + role("a*")}, want: ""},
		{name: "boundary and organization have no name together", own: []string{"Allow " + both + " on " + role("*")},
			cap: []string{"Allow " + both + " on " + role("dev-*")}, scp: []string{"Allow " + both + " on " + role("prod-*")}, want: ""},
		{name: "boundary and organization have one name together", own: []string{"Allow " + both + " on " + role("*")},
			cap: []string{"Allow " + both + " on " + role("dev-*")}, scp: []string{"Allow " + both + " on " + role("*-prod")}, want: awsStatic},
		{name: "a name of one character", own: []string{"Allow " + both + " on " + role("?")}, cap: []string{"Allow " + both + " on " + role("a")}, want: awsStatic},
		{name: "a name of two characters", own: []string{"Allow " + both + " on " + awsARN("role/a?")}, cap: []string{"Allow " + both + " on " + awsARN("role/ab*")}, want: awsStatic},
		{name: "a part of the name is not known", own: []string{"Allow " + both + " on " + role("${aws:PrincipalTag/team}-x")}, want: awsConditional},
		{name: "the common name is denied", own: []string{"Allow " + both + " on " + role("*"), "Deny iam:PutRolePolicy on " + role("*v-p*")},
			cap: []string{"Allow " + both + " on " + role("dev-*")}, scp: []string{"Allow " + both + " on " + role("dev-prod")}, want: ""},
		{name: "a condition on the only name that is left", own: []string{"Allow " + both + " on *", "Deny iam:CreateRole on !" + role("dev"), "Deny iam:CreateRole on " + role("d*") + " if Bool aws:MultiFactorAuthPresent = false"},
			want: awsConditional},
		{name: "a condition on the shortest names", own: []string{"Allow " + both + " on *", "Deny iam:CreateRole on " + role("?") + " if Bool aws:MultiFactorAuthPresent = false"}, want: awsStatic},
		{name: "a condition that another name avoids", own: []string{"Allow " + both + " on *", "Deny iam:CreateRole on !" + role("dev") + "," + role("x"), "Deny iam:CreateRole on " + role("d*") + " if Bool aws:MultiFactorAuthPresent = false"},
			want: awsStatic},
		{name: "more names than a list of 32", own: append([]string{"Allow iam:PutRolePolicy on " + role("z")}, func() (out []string) {
			for i := range 40 {
				out = append(out, fmt.Sprintf("Allow iam:CreateRole on %s", role(fmt.Sprintf("a%02d", i))))
			}
			return append(out, "Allow iam:CreateRole on "+role("z"))
		}()...), want: awsStatic},
	} {
		dana := awsInline(tt.own...)
		dana.Inline[0].Variables = true
		if tt.cap != nil {
			dana.Boundary = awsARN("policy/cap")
		}
		g := awsGraphOf(t, awsWorld{"user/dana": dana}, func(c *Collector) {
			if tt.cap != nil {
				awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{dana.Boundary: {Current: awsDoc(tt.cap...)}})
			}
			if tt.scp != nil {
				awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Guards: []string{"p-1"}, Listed: true}})
				awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": {Name: "names", Document: awsDoc(tt.scp...)}})
			}
		})
		if got := related(g, awsARN("user/dana"), awsNew[0].name, awsControl); got != tt.want {
			t.Errorf("%s: got %q, want %q\n%s", tt.name, got, tt.want, strings.Join(edgeList(g), "\n"))
		}
		if tt.want == "" && reaches(g, awsARN("user/dana"), awsControl) {
			t.Errorf("%s: there is another way", tt.name)
		}
	}
	// A boundary without its document stays open and a part of the organization that is not listed
	// may allow more, also when nothing that is known of them allows one of the names.
	for boundary, want := range map[string]string{awsARN("policy/lost"): awsConditional, "": awsStatic} {
		dana := awsInline("Allow "+both+" on "+role("dev-*"), "Deny "+both+" on "+role("dev-a*"))
		dana.Boundary = boundary
		g := awsGraphOf(t, awsWorld{"user/dana": dana}, func(c *Collector) {
			if boundary == "" {
				awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Guards: []string{"p-1"}}})
				awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": {Name: "part", Document: awsDoc("Allow * on " + role("prod-*"))}})
			}
		})
		awsWant(t, g, awsARN("user/dana"), awsNew[0].name, awsControl, want)
	}
	// What the simulator allows for everything holds for the name that the other step needs.
	g := awsGraphOf(t, awsWorld{"user/dana": awsInline("Allow iam:CreateRole on "+role("x"), "Allow iam:PutRolePolicy on "+role("app-z"))}, func(c *Collector) {
		c.put(kindAWSDecision, "x", awsDecision{Principal: awsARN("user/dana"), Action: "iam:CreateRole", Resource: "*", Decision: "allowed"})
	})
	awsWant(t, g, awsARN("user/dana"), awsNew[0].name, awsControl, awsStatic)
	// What the simulator denies is about one name, and another one is still free.
	g = awsGraphOf(t, awsWorld{"user/dana": awsInline("Allow "+both+" on *", "Deny "+both+" on "+role("prod*"))}, func(c *Collector) {
		for _, name := range []string{"x", "y", "z"} {
			c.put(kindAWSDecision, name, awsDecision{Principal: awsARN("user/dana"), Action: "iam:CreateRole", Resource: awsARN("role/" + name), Decision: "implicitDeny"})
		}
	})
	awsWant(t, g, awsARN("user/dana"), awsNew[0].name, awsControl, awsStatic)
	// A long list of names is no reason to leave it open.
	long := func(action string, from, to int) string {
		var names []string
		for i := from; i < to; i++ {
			names = append(names, fmt.Sprintf("arn:aws:lambda:*:*:function:report-%03d", i))
		}
		return "Allow " + action + " on " + strings.Join(names, ",")
	}
	for from, want := range map[int]string{199: awsStatic, 200: ""} {
		g := awsGraphOf(t, awsWorld{
			"user/dana":  awsInline("Allow iam:PassRole on *", long("lambda:CreateFunction", 0, 200), long("lambda:InvokeFunction", from, from+200)),
			"role/admin": awsAdmin("Allow sts:AssumeRole to Service:lambda.amazonaws.com"),
		})
		awsWant(t, g, awsARN("user/dana"), awsPassWays[0].name, awsARN("role/admin"), want)
	}
	// What the simulator allows for one name counts for this name, and a pattern that it was asked
	// about stands for itself.
	for resource, want := range map[string]string{"a-1": awsConfirmed, "*": awsConfirmed, "b-1": ""} {
		c := NewCollector(Limits{})
		awsWorld{"user/dana": awsInline(), "role/admin": awsAdmin("Allow sts:AssumeRole to Service:lambda.amazonaws.com")}.in(t, awsHome, c)
		for action, on := range map[string]string{"iam:PassRole": "*", "lambda:CreateFunction": resource, "lambda:InvokeFunction": strings.Replace(resource, "b-", "a-", 1)} {
			if on != "*" || action != "iam:PassRole" {
				on = "arn:aws:lambda:eu-west-1:111122223333:function:" + on
			}
			c.put(kindAWSDecision, action, awsDecision{Principal: awsARN("user/dana"), Action: action, Resource: on, Decision: "allowed"})
		}
		awsWant(t, graphOf(t, c), awsARN("user/dana"), awsPassWays[0].name, awsARN("role/admin"), want)
	}
	// It has to stand for all of itself: here the second step is allowed for a part.
	g = awsGraphOf(t, awsWorld{
		"user/dana": awsInline("Allow iam:PassRole on *", "Allow lambda:InvokeFunction on arn:aws:lambda:*:*:function:b-*"), "role/admin": awsAdmin("Allow sts:AssumeRole to Service:lambda.amazonaws.com"),
	}, func(c *Collector) {
		c.put(kindAWSDecision, "x", awsDecision{Principal: awsARN("user/dana"), Action: "lambda:CreateFunction", Resource: "arn:aws:lambda:eu-west-1:111122223333:function:*", Decision: "allowed"})
	})
	awsWant(t, g, awsARN("user/dana"), awsPassWays[0].name, awsARN("role/admin"), "")
}

// Who can give himself any policy has every right only when what stays afterwards does not take
// it away again.
func TestAWSDeniesThatStay(t *testing.T) {
	inline := func(lines ...string) []awsDocument { return []awsDocument{*awsDoc(lines...)} }
	const attach, put = "iam:AttachUserPolicy", "iam:PutUserPolicy"
	for _, tt := range []struct {
		name string
		id   awsIdentity
		edge string
		want string
		by   string // in the reason, of the edge or of what takes it away
	}{
		{"all else is denied", awsIdentity{Inline: inline("Allow iam:AttachUserPolicy on *", "Deny !iam:AttachUserPolicy on *")}, attach, "", "inline policy  of user x, statement 2: Deny iam:CreateRole"},
		{"the deny is overwritten", awsIdentity{Inline: inline("Allow iam:PutUserPolicy on *", "Deny !iam:PutUserPolicy on *")}, put, awsStatic, "Allow iam:PutUserPolicy"},
		{"the deny is in another kind of policy", awsIdentity{Inline: inline("Allow iam:PutUserPolicy on *"), Attached: []string{awsARN("policy/only")}}, put, "", "policy only, statement 1: Deny iam:CreateRole"},
		{"the deny is in the policy that is replaced", awsIdentity{Attached: []string{awsARN("policy/version")}}, "iam:CreatePolicyVersion", awsStatic, "Allow iam:CreatePolicyVersion"},
		{"the deny is in another policy", awsIdentity{Attached: []string{awsARN("policy/version"), awsARN("policy/only")}}, "iam:CreatePolicyVersion", "", "policy only, statement 1: Deny iam:CreateRole"},
		{"the deny can be replaced later", awsIdentity{Inline: inline("Allow iam:PutUserPolicy on *"), Attached: []string{awsARN("policy/weak")}}, put, awsStatic, "iam:CreatePolicyVersion gets around it"},
		{"the deny takes little away", awsIdentity{Inline: inline("Allow iam:AttachUserPolicy on *", "Deny s3:DeleteBucket on *")}, attach, awsStatic, "iam:CreateRole + iam:AttachRolePolicy gets around it"},
		{"the deny can be detached", awsIdentity{Inline: inline("Allow iam:AttachUserPolicy on *"), Attached: []string{awsARN("policy/loose")}}, attach, awsStatic, "iam:DetachUserPolicy gets around it"},
		{"the deny can be overwritten later", awsIdentity{Inline: inline("Allow iam:AttachUserPolicy on *", "Deny iam:Create*,iam:Update*,iam:D*,iam:SetDefault*,sts:* on *")}, attach, awsStatic, "iam:PutUserPolicy gets around it"},
		{"only the second factor is missing", awsIdentity{Inline: inline("Allow iam:AttachUserPolicy on *"), Attached: []string{awsARN("policy/mfa")}}, attach, awsConditional, "BoolIfExists aws:MultiFactorAuthPresent"},
		{"a condition that cannot be met", awsIdentity{Inline: inline("Allow iam:AttachUserPolicy on *", "Deny * on * if Bool aws:SecureTransport = false")}, attach, awsStatic, "Allow iam:AttachUserPolicy"},
		{"the group gives and the user denies", awsIdentity{Inline: inline("Deny !iam:PutGroupPolicy on *"), Groups: []string{"team"}}, "iam:PutGroupPolicy", "", "inline policy  of user x, statement 1: Deny iam:CreateRole"},
		{"the deny of the group is overwritten", awsIdentity{Groups: []string{"strict"}}, "iam:PutGroupPolicy", awsStatic, "Allow iam:PutGroupPolicy"},
		{"the boundary leaves enough", awsIdentity{Inline: inline("Allow iam:PutUserPolicy on *"), Boundary: awsARN("policy/iam")}, put, awsStatic, "iam:CreateRole + iam:AttachRolePolicy gets around it"},
		{"the boundary leaves too little", awsIdentity{Inline: inline("Allow iam:PutUserPolicy on *"), Boundary: awsARN("policy/put")}, put, "", "policy/put stays and does not allow everything"},
		{"the condition names the boundary", awsIdentity{Inline: inline("Allow iam:PutUserPolicy on * if StringEquals iam:PermissionsBoundary = " + awsARN("policy/iam")), Boundary: awsARN("policy/iam")}, put, awsStatic, "gets around it"},
		{"the condition of the boundary names itself", awsIdentity{Inline: inline("Allow iam:PutUserPolicy on *"), Boundary: awsARN("policy/self")}, put, "", "policy/self stays and does not allow everything"},
		{"the boundary is the policy that is replaced", awsIdentity{Attached: []string{awsARN("policy/version")}, Boundary: awsARN("policy/version")}, "iam:CreatePolicyVersion", awsStatic, "Allow iam:CreatePolicyVersion"},
	} {
		g := awsGraphOf(t, awsWorld{
			"user/x": tt.id, "group/team": awsInline("Allow iam:PutGroupPolicy on *"), "group/strict": awsInline("Allow iam:PutGroupPolicy on *", "Deny !iam:PutGroupPolicy on *"),
		}, func(c *Collector) {
			awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{
				awsARN("policy/only"): {Current: awsDoc("Deny !iam:PutUserPolicy,iam:CreatePolicyVersion on *", "Deny iam:* on "+awsARN("policy/only"))}, awsARN("policy/weak"): {Current: awsDoc("Deny !iam:PutUserPolicy,iam:CreatePolicyVersion on *")}, awsARN("policy/version"): {Current: awsDoc("Allow iam:CreatePolicyVersion on *", "Deny !iam:CreatePolicyVersion on *")},
				awsARN("policy/loose"): {Current: awsDoc("Deny !iam:AttachUserPolicy,iam:DetachUserPolicy on *")}, awsARN("policy/mfa"): {Current: awsDoc("Deny * on * if BoolIfExists aws:MultiFactorAuthPresent = false")},
				awsARN("policy/iam"): {Current: awsDoc("Allow iam:* on *")}, awsARN("policy/put"): {Current: awsDoc("Allow iam:PutUserPolicy,s3:* on *")},
				awsARN("policy/self"): {Current: awsDoc("Allow iam:PutUserPolicy,iam:PutUserPermissionsBoundary on * if StringEquals iam:PermissionsBoundary = " + awsARN("policy/self"))},
			})
		})
		if got := related(g, awsARN("user/x"), tt.edge, awsControl); got != tt.want {
			t.Errorf("%s: got %q, want %q\n%s", tt.name, got, tt.want, strings.Join(edgeList(g), "\n"))
		}
		by := awsGrounds(g, awsARN("user/x"), tt.edge, awsControl)
		if blocked := blockedBy(g, awsARN("user/x"), tt.edge, awsControl); tt.want == "" {
			by = blocked
		} else if blocked != "" {
			t.Errorf("%s: it is there, and %q takes it away", tt.name, blocked)
		}
		if !strings.Contains(by, tt.by) {
			t.Errorf("%s: the reason is %q", tt.name, by)
		}
	}
	// The organization limits everybody, so it is no reason against the way of one identity, and a
	// boundary without its document stays open under it.
	for boundary, want := range map[string]string{"": awsStatic, awsARN("policy/lost"): awsConditional} {
		g := awsGraphOf(t, awsWorld{"user/x": {Inline: inline("Allow iam:PutUserPolicy on *"), Boundary: boundary}}, func(c *Collector) {
			awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Guards: []string{"p-1"}, Listed: true}})
			awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": {Name: "identities", Document: awsDoc("Allow * on *", "Deny iam:Create*,iam:Delete*,iam:PutUserPermissionsBoundary on *")}})
		})
		awsWant(t, g, awsARN("user/x"), put, awsControl, want)
	}
	// What the simulator said before the change does not hold after it.
	g := awsGraphOf(t, awsWorld{"user/x": awsInline("Allow iam:AttachUserPolicy on *", "Deny s3:DeleteBucket,iam:PutUserPolicy,iam:DeleteUserPolicy on *")}, func(c *Collector) {
		for action, on := range map[string]string{"iam:CreateRole": "role/*", "iam:CreateUser": "user/*"} {
			c.put(kindAWSDecision, action, awsDecision{Principal: awsARN("user/x"), Action: action, Resource: awsARN(on), Decision: "implicitDeny"})
		}
	})
	awsWant(t, g, awsARN("user/x"), attach, awsControl, awsStatic)
	// Without new identities the rights are still enough to use an administrator that exists.
	for what, admin := range map[string]awsIdentity{"user/boss": awsInline("Allow * on *"), "role/open": awsAdmin(awsTrustHome), "role/closed": awsAdmin()} {
		for line, want := range map[string]string{
			"Deny iam:* on *": map[string]string{"role/open": awsStatic}[what], "Deny iam:CreateRole,iam:CreateUser,iam:CreatePolicy*,iam:Detach* on *": awsStatic,
			"Deny iam:*,sts:* on *": "", // the target cannot use anybody
		} {
			g := awsGraphOf(t, awsWorld{"user/dana": awsInline("Allow iam:AttachUserPolicy,iam:CreateAccessKey on " + awsARN("user/x")), "user/x": {Attached: []string{awsARN("policy/guard")}}, what: admin},
				func(c *Collector) {
					awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{awsARN("policy/guard"): {Current: awsDoc(line)}})
				})
			if got := related(g, awsARN("user/dana"), awsRaiseUser.name, awsControl); got != want {
				t.Errorf("%s with %s: got %q, want %q", line, what, got, want)
			}
		}
	}
}

// The same for the policies of another identity that the caller uses then.
func TestAWSDeniesOfTheTarget(t *testing.T) {
	held, guard := awsARN("policy/held"), awsARN("policy/guard")
	open, lambda := awsDoc(awsTrustHome), awsDoc("Allow sts:AssumeRole to Service:lambda.amazonaws.com")
	for _, tt := range []struct {
		way    *awsWay
		target string
		trust  *awsDocument
		put    string // the permission that overwrites an inline policy, and the one that only adds
		attach string
		more   []string
	}{
		{awsRaiseUser, "user/x", nil, "iam:PutUserPolicy", "iam:AttachUserPolicy", []string{"Allow iam:CreateAccessKey on *"}},
		{awsRaiseTrust, "role/x", nil, "iam:PutRolePolicy", "iam:AttachRolePolicy", []string{"Allow iam:UpdateAssumeRolePolicy on *"}},
		{awsRaiseRole, "role/x", open, "iam:PutRolePolicy", "iam:AttachRolePolicy", []string{"Allow sts:AssumeRole on *"}},
		{awsRaisePassed, "role/x", lambda, "iam:PutRolePolicy", "iam:AttachRolePolicy", []string{"Allow iam:PassRole on *", awsTestFunction}},
		{awsRaiseGroup, "group/x", nil, "iam:PutGroupPolicy", "iam:AttachGroupPolicy", []string{"Allow iam:AddUserToGroup on *"}},
		{awsRaisePolicy, "user/x", nil, "", "iam:CreatePolicyVersion", []string{"Allow iam:CreateAccessKey on *"}},
		{awsRaisePolicy, "role/x", open, "", "iam:CreatePolicyVersion", []string{"Allow sts:AssumeRole on *"}},
		{awsRaisePolicy, "role/x", nil, "", "iam:CreatePolicyVersion", []string{"Allow iam:UpdateAssumeRolePolicy on *"}},
		{awsRaisePolicy, "role/x", lambda, "", "iam:CreatePolicyVersion", []string{"Allow iam:PassRole on *", awsTestFunction}},
	} {
		run := func(action string, inline []string, attached ...string) (string, string) {
			x := awsInline(inline...)
			x.Trust, x.Attached = tt.trust, append(attached, held)
			g := awsGraphOf(t, awsWorld{"user/dana": awsInline(append([]string{"Allow " + action + " on " + held + "," + awsARN(tt.target)}, tt.more...)...), tt.target: x}, func(c *Collector) {
				awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{held: {Current: awsDoc("Allow s3:* on *", "Deny ec2:* on *")}, guard: {Current: awsDoc("Deny * on *")}})
			})
			return related(g, awsARN("user/dana"), tt.way.name, awsControl), blockedBy(g, awsARN("user/dana"), tt.way.name, awsControl)
		}
		want := func(what, action string, inline []string, want, by string, attached ...string) {
			t.Helper()
			if got, blocked := run(action, inline, attached...); got != want || !strings.Contains(blocked, by) || (blocked == "") != (by == "") {
				t.Errorf("%s of %s, %s with %s: got %q, blocked by %q", tt.way.name, tt.target, what, action, got, blocked)
			}
		}
		want("a deny of everything", tt.attach, []string{"Deny * on *"}, "", "Deny iam:CreateRole on *")
		want("a deny of little", tt.attach, []string{"Deny s3:DeleteBucket on *"}, awsStatic, "")
		want("a second factor", tt.attach, []string{"Deny * on * if BoolIfExists aws:MultiFactorAuthPresent = false"}, awsConditional, "")
		if tt.put == "" {
			want("the deny in the policy that goes", tt.attach, nil, awsStatic, "")
			want("an attached deny that the caller detaches", tt.attach+",iam:DetachUserPolicy,iam:DetachRolePolicy", nil, awsStatic, "", guard)
			continue
		}
		want("an inline deny", tt.put, []string{"Deny * on *"}, awsStatic, "")
		want("the better of two", tt.put+","+tt.attach, []string{"Deny * on *"}, awsStatic, "")
		want("an attached deny", tt.put, nil, "", "policy guard, statement 1: Deny iam:CreateRole on *", guard)
		if kind, _, _ := strings.Cut(tt.target, "/"); kind != "group" {
			want("an attached deny that the caller detaches", tt.put+",iam:Detach"+strings.ToUpper(kind[:1])+kind[1:]+"Policy", nil, awsStatic, "", guard)
		}
	}
	// Who joins a group keeps the own denies.
	for own, want := range map[string]string{"Deny !iam:AttachGroupPolicy,iam:AddUserToGroup on *": "", "Deny s3:DeleteBucket on *": awsStatic} {
		g := awsGraphOf(t, awsWorld{"user/dana": awsInline("Allow iam:AttachGroupPolicy,iam:AddUserToGroup on *", own), "group/x": awsInline()})
		awsWant(t, g, awsARN("user/dana"), awsRaiseGroup.name, awsControl, want)
	}
	// A role needs a user for that, and the denies of the group hold for each member.
	for own, want := range map[string]string{"Deny * on *": "", "Deny s3:DeleteBucket on *": awsConditional} {
		g := awsGraphOf(t, awsWorld{"role/ci": awsRoleOf(nil, "Allow iam:AttachGroupPolicy,iam:AddUserToGroup on *"), "group/x": awsInline(own)})
		awsWant(t, g, awsARN("role/ci"), awsRaiseGroup.name, awsControl, want)
	}
	// Nobody can detach anything from a role of IAM Identity Center.
	const reserved = "role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_x"
	g := awsGraphOf(t, awsWorld{
		"user/dana": awsInline("Allow iam:CreatePolicyVersion on "+held, "Allow sts:AssumeRole,iam:DetachRolePolicy on "+awsARN("role/*")),
		reserved:    {Attached: []string{held, guard}, Trust: open},
	}, func(c *Collector) {
		awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{held: {Current: awsDoc("Allow s3:* on *")}, guard: {Current: awsDoc("Deny * on *")}})
	})
	awsWant(t, g, awsARN("user/dana"), awsRaisePolicy.name, awsControl, "")
	// What the caller itself is told does not depend on who asked first about the same target.
	w := awsWorld{"user/x": awsInline("Deny * on *")}
	for i := range 3 {
		w[fmt.Sprintf("user/caller%d", i)] = awsInline("Allow iam:" + []string{"Attach", "Put", "Attach"}[i] + "UserPolicy,iam:CreateAccessKey on " + awsARN("user/x"))
	}
	g = awsGraphOf(t, w)
	for i, want := range []string{"", awsStatic, ""} {
		awsWant(t, g, awsARN(fmt.Sprintf("user/caller%d", i)), awsRaiseUser.name, awsControl, want)
	}
}

// The documents of AWS that run any command belong to no account, and the caller cannot make one.
func TestAWSCommandDocuments(t *testing.T) {
	const box, documents = "arn:aws:ec2:eu-west-1:111122223333:instance/i-01", "arn:aws:ssm:*::document/"
	three := documents + "AWS-RunShellScript," + documents + "AWS-RunPowerShellScript," + documents + "AWS-RunRemoteScript"
	for _, tt := range []struct {
		lines []string
		want  string
	}{
		{[]string{"Allow ssm:SendCommand on " + box + ",arn:aws:ssm:eu-west-1::document/AWS-RunShellScript"}, awsStatic},
		{[]string{"Allow ssm:SendCommand on " + box + "," + documents + "AWS-*"}, awsStatic},
		{[]string{"Allow ssm:SendCommand on " + box + "," + documents + "AWS-RunRemoteScript"}, awsStatic},
		{[]string{"Allow ssm:SendCommand on *", "Deny ssm:SendCommand on " + documents + "AWS-RunShellScript"}, awsStatic},
		{[]string{"Allow ssm:SendCommand on *", "Deny ssm:SendCommand on " + three}, ""},
		{[]string{"Allow ssm:SendCommand on " + box + "," + documents + "AWS-UpdateSSMAgent"}, ""},
	} {
		g := awsGraphOf(t, awsWorld{"user/dana": awsInline(tt.lines...), "role/web": awsRoleOf(nil)}, func(c *Collector) {
			awsKeep(t, c, kindAWSResource, map[string]awsResource{box: {Name: "web", Roles: []string{awsARN("role/web")}, State: "running"}})
		})
		if got := related(g, awsARN("user/dana"), "ssm:SendCommand", box); got != tt.want {
			t.Errorf("%q: got %q, want %q", tt.lines, got, tt.want)
		}
	}
}

// Names are asked for one by one when a pattern is allowed for a part only, or its end is free.
func TestAWSPartOfNames(t *testing.T) {
	admin := awsAdmin("Allow sts:AssumeRole to Service:ecs-tasks.amazonaws.com")
	const run = "ecs:RegisterTaskDefinition,ecs:RunTask"
	id := awsInline("Allow iam:PassRole on *", "Allow "+run+" on arn:aws:ecs:*:*:task-definition/app-*")
	id.Boundary = awsARN("policy/cap")
	g := awsGraphOf(t, awsWorld{"user/dana": id, "role/admin": admin}, func(c *Collector) {
		awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{id.Boundary: {Current: awsDoc("Allow iam:PassRole on *", "Allow "+run+" on arn:aws:ecs:*:*:task-definition/*:*")}})
	})
	if !reaches(g, awsARN("user/dana"), awsARN("role/admin")) {
		t.Errorf("app-x:1 is allowed by both:\n%s", strings.Join(edgeList(g), "\n"))
	}
	// A name does not end with a slash, so nothing is left here.
	g = awsGraphOf(t, awsWorld{"user/dana": awsInline("Allow iam:CreateRole,iam:PutRolePolicy on "+awsARN("role/app/*"), "Deny iam:CreateRole on "+awsARN("role/app/?*"))})
	awsWant(t, g, awsARN("user/dana"), awsNew[0].name, awsControl, "")
}

// A search for names goes to the names that every layer allows, so many patterns cost little.
func TestAWSNamesOfManyPatterns(t *testing.T) {
	deny := "Deny lambda:* on "
	for i, word := range []string{"prod", "secret", "admin", "audit", "core", "infra", "vault", "billing", "legal", "payroll", "deploy", "backup"} {
		deny += strings.Repeat(",", min(i, 1)) + "arn:aws:lambda:*:*:function:*" + word + "*"
	}
	c := NewCollector(Limits{})
	w := awsWorld{"role/admin": awsAdmin("Allow sts:AssumeRole to Service:lambda.amazonaws.com")}
	for i := range 20 {
		w[fmt.Sprintf("user/u%02d", i)] = awsInline("Allow iam:PassRole on *", fmt.Sprintf("Allow lambda:* on arn:aws:lambda:*:*:function:application-of-the-team-%02d-*", i))
	}
	w.in(t, awsHome, c)
	awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Guards: []string{"p-1"}, Listed: true}})
	awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": {Name: "words", Document: awsDoc("Allow * on *", deny)}})
	v := awsViewOf(c)
	if took := v.b.lim.Work - v.b.work; took > 5_000_000 {
		t.Errorf("20 users took %d steps", took)
	}
	awsWant(t, graphOf(t, c), awsARN("user/u07"), awsPassWays[0].name, awsARN("role/admin"), awsStatic)
}

// What somebody else denies a target leaves other ways to every right, and each of them counts.
func TestAWSWaysAroundDenies(t *testing.T) {
	const box = "arn:aws:ec2:eu-west-1:111122223333:instance/i-01"
	guard, x := awsARN("policy/guard"), awsARN("user/x")
	attach := "Allow iam:AttachUserPolicy,iam:CreateAccessKey on " + x
	lambda := "Allow sts:AssumeRole to Service:lambda.amazonaws.com"
	noIAM := "Deny iam:Create*,iam:Put*,iam:Attach*,iam:Detach*,iam:Update*,iam:Delete*,iam:Set*,sts:* on *"
	noUser := "Deny iam:Create*,iam:*User*,iam:Set* on *"
	for _, tt := range []struct {
		name  string
		own   string
		deny  string // of the attached policy, and an inline one
		keep  string
		role  awsIdentity
		other awsWorld
		on    string // what runs with the role
		box   awsResource
		scp   []string
		want  string
		by    string
	}{
		{name: "a role for a service", own: attach, deny: noIAM, role: awsAdmin(lambda), want: awsStatic, by: "iam:PassRole + lambda:CreateFunction gets around it"},
		{name: "a role that no service takes", own: attach, deny: noIAM, role: awsAdmin(), other: awsWorld{"role/job": awsRoleOf(awsDoc(lambda))}},
		{name: "a role for a service, but no right to pass it", own: attach, deny: noIAM + "|Deny iam:PassRole on *", role: awsAdmin(lambda)},
		{name: "a role for a service on a condition", own: attach, deny: noIAM, role: awsAdmin(lambda + " if StringEquals aws:SourceVpc = vpc-1"), want: awsConditional},
		{name: "an instance with the role", own: attach, deny: "Deny iam:* on *", role: awsAdmin(), on: box, box: awsResource{State: "running"}, want: awsStatic, by: "ssm:SendCommand gets around it"},
		{name: "an instance that gives no credentials", own: attach, deny: "Deny iam:* on *", role: awsAdmin(), on: box, box: awsResource{State: "running", NoIMDS: true}},
		{name: "an instance without a state", own: attach, deny: "Deny iam:*,ec2:* on *", role: awsAdmin(), on: box, want: awsConditional},
		{name: "an instance without a right on it", own: attach, deny: "Deny iam:*,ssm:*,ec2:*,ec2-instance-connect:* on *", role: awsAdmin(), on: box, box: awsResource{State: "running"}},
		{name: "an instance with another role", own: attach, deny: "Deny iam:* on *", role: awsRoleOf(nil), on: box, box: awsResource{State: "running"}},
		{name: "a task that may be closed", own: attach, deny: "Deny iam:* on *", role: awsAdmin(), on: "arn:aws:ecs:eu-west-1:111122223333:task-definition/app:1", want: awsConditional},
		{name: "another role", own: attach, deny: noUser, role: awsRoleOf(nil), want: awsStatic, by: "iam:PutRolePolicy + iam:UpdateAssumeRolePolicy gets around it"},
		{name: "another role with denies of its own", own: attach, deny: noUser, role: awsRoleOf(nil, "Deny * on *")},
		{name: "another user", own: attach, deny: "Deny iam:CreateUser,iam:*Role*,iam:CreatePolicy*,iam:Set* on *|Deny iam:* on " + x, role: awsRoleOf(nil), other: awsWorld{"user/y": awsInline()}, want: awsStatic, by: "iam:PutUserPolicy + iam:CreateAccessKey gets around it"},
		{name: "an administrator under an organization that denies a little", own: attach, deny: noIAM, role: awsAdmin(lambda), scp: []string{"Allow * on *", "Deny s3:DeleteBucket on *"}, want: awsStatic},
		{name: "the caller detaches the deny", own: attach + "|Allow iam:DetachUserPolicy on " + x, deny: "Deny * on *", role: awsRoleOf(nil), want: awsStatic, by: "a deny stays, and iam:DetachUserPolicy gets around it"},
		{name: "the caller detaches it on a condition", own: attach + "|Allow iam:DetachUserPolicy on " + x + " if IpAddress aws:SourceIp = 192.0.2.0/24", deny: "Deny * on *", role: awsRoleOf(nil), want: awsConditional},
		{name: "the caller can only delete inline policies", own: attach + "|Allow iam:DeleteUserPolicy on " + x, deny: "Deny * on *", role: awsRoleOf(nil)},
		{name: "the caller detaches it, and little stays", own: attach + "|Allow iam:DetachUserPolicy on " + x, deny: "Deny * on *", keep: "Deny s3:DeleteBucket on *", role: awsRoleOf(nil), want: awsStatic},
		{name: "the caller detaches it, and another one stays", own: attach + "|Allow iam:DetachUserPolicy on " + x, deny: "Deny * on *", keep: "Deny * on *", role: awsRoleOf(nil)},
		{name: "the caller overwrites the inline deny and detaches the other", own: "Allow iam:PutUserPolicy,iam:CreateAccessKey,iam:DetachUserPolicy on " + x + "|Allow iam:DeleteUserPolicy on * if IpAddress aws:SourceIp = 192.0.2.0/24", deny: "Deny * on *", keep: "Deny * on *", role: awsRoleOf(nil), want: awsStatic},
		{name: "the caller detaches from another user", own: attach + "|Allow iam:DetachUserPolicy on " + awsARN("user/y"), deny: "Deny * on *", role: awsRoleOf(nil)},
	} {
		w := awsWorld{"user/dana": awsInline(strings.Split(tt.own, "|")...), "user/x": {Attached: []string{guard}}, "role/r": tt.role}
		if tt.keep != "" {
			w["user/x"] = awsIdentity{Attached: []string{guard}, Inline: []awsDocument{*awsDoc(tt.keep)}}
		}
		maps.Copy(w, tt.other)
		g := awsGraphOf(t, w, func(c *Collector) {
			awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{guard: {Current: awsDoc(strings.Split(tt.deny, "|")...)}})
			if tt.on != "" {
				tt.box.Name, tt.box.Roles = "web", []string{awsARN("role/r")}
				awsKeep(t, c, kindAWSResource, map[string]awsResource{tt.on: tt.box})
			}
			if tt.scp != nil {
				awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Guards: []string{"p-1"}, Listed: true}})
				awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": {Name: "all", Document: awsDoc(tt.scp...)}})
			}
		})
		if got := related(g, awsARN("user/dana"), awsRaiseUser.name, awsControl); got != tt.want {
			t.Errorf("%s: got %q, want %q (%q)", tt.name, got, tt.want, blockedBy(g, awsARN("user/dana"), awsRaiseUser.name, awsControl))
		} else if by := awsGrounds(g, awsARN("user/dana"), awsRaiseUser.name, awsControl); !strings.Contains(by, tt.by) {
			t.Errorf("%s: the reason is %q", tt.name, by)
		}
	}
}

// An own way to every right under an organization that denies something still goes over the
// administrators that the account has.
func TestAWSAdministratorsOfAnOrganization(t *testing.T) {
	g := awsGraphOf(t, awsWorld{
		"user/dana": awsInline("Allow iam:AttachUserPolicy on "+awsARN("user/dana"), "Deny iam:* on !"+awsARN("user/boss")+","+awsARN("user/dana"), "Deny iam:Detach*,iam:Delete*,iam:Put*,iam:CreateUser on *", "Deny iam:Attach* on "+awsARN("user/boss")),
		"user/boss": awsInline("Allow * on *"),
	}, func(c *Collector) {
		awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Guards: []string{"p-1"}, Listed: true}})
		awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": {Name: "all", Document: awsDoc("Allow * on *", "Deny s3:DeleteBucket on *")}})
	})
	awsWant(t, g, awsARN("user/dana"), "iam:AttachUserPolicy", awsControl, awsStatic)
	if by := awsGrounds(g, awsARN("user/dana"), "iam:AttachUserPolicy", awsControl); !strings.Contains(by, "the use of user boss gets around it") {
		t.Errorf("the reason is %q", by)
	}
	awsWant(t, g, awsARN("user/boss"), "administrator policy", awsControl, "")
	// That the first of them depends on something does not end the search.
	const use = "Deny iam:CreateAccessKey,iam:CreateLoginProfile,iam:UpdateLoginProfile on "
	g = awsGraphOf(t, awsWorld{
		"user/dana": awsInline("Allow iam:AttachUserPolicy on "+awsARN("user/dana"), "Deny sts:*,iam:Detach*,iam:Delete*,iam:Put*,iam:*Role*,iam:CreateUser,iam:*Group*,iam:*PolicyVersion on *",
			use+"!"+awsARN("user/boss")+","+awsARN("user/a-boss"), use+awsARN("user/a-boss")+" if Bool aws:MultiFactorAuthPresent = false"),
		"user/a-boss": awsInline("Allow * on *"), "user/boss": awsInline("Allow * on *"),
	})
	awsWant(t, g, awsARN("user/dana"), "iam:AttachUserPolicy", awsControl, awsStatic)
	// A role that names a user opens for him whatever his boundary allows.
	dana := awsInline("Allow iam:PutUserPolicy on *")
	dana.Boundary = awsARN("policy/cap")
	g = awsGraphOf(t, awsWorld{"user/dana": dana, "role/admin": awsAdmin("Allow sts:AssumeRole to AWS:" + awsARN("user/dana"))}, func(c *Collector) {
		awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{dana.Boundary: {Current: awsDoc("Allow iam:PutUserPolicy on *")}})
	})
	awsWant(t, g, awsARN("user/dana"), "iam:PutUserPolicy", awsControl, awsStatic)
}

// Many identities with a deny on a condition, which can all change each other and never be sure,
// stay far from the budget.
func TestAWSManyGuardedRoles(t *testing.T) {
	c := NewCollector(Limits{})
	w := awsWorld{}
	for i := range 30 {
		w[fmt.Sprintf("role/admin%02d", i)] = awsAdmin()
	}
	for i := range 120 {
		id := awsRoleOf(awsDoc(awsTrustHome), "Allow iam:PutRolePolicy,iam:AttachRolePolicy,iam:UpdateAssumeRolePolicy on arn:aws:iam::*:role/r*")
		id.Attached = []string{awsARN("policy/guard")}
		w[fmt.Sprintf("role/r%03d", i)] = id
	}
	w.in(t, awsHome, c)
	awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{awsARN("policy/guard"): {Current: awsDoc("Deny !iam:Get* on * if BoolIfExists aws:MultiFactorAuthPresent = false")}})
	v := awsViewOf(c)
	if took := v.b.lim.Work - v.b.work; took > 4_000_000 {
		t.Errorf("it took %d steps", took)
	}
	awsWant(t, graphOf(t, c), awsARN("role/r007"), "iam:PutRolePolicy", awsControl, awsConditional)
}

// A deny can come from a group, and the group or the membership can change.
func TestAWSDropGroupDenies(t *testing.T) {
	denies := "Deny iam:Put*,iam:Attach*,iam:Create*,iam:AddUserToGroup on *"
	for _, tt := range []struct {
		name  string
		group []string
		own   string
		edge  string
		want  string
	}{
		{"the inline policy of the group", []string{denies}, "Allow iam:* on *", awsDropGroup[0].name, awsStatic},
		{"the membership", []string{denies}, "Allow iam:* on *", awsLeaveGroup.name, awsStatic},
		{"without the permission", []string{denies}, "Allow iam:Put* on *", awsDropGroup[0].name, ""},
		{"the group gives the rights too", []string{denies, "Allow iam:* on *"}, "Allow iam:DeleteGroupPolicy,iam:RemoveUserFromGroup on *", awsLeaveGroup.name, ""},
		{"a deny of the removal itself", []string{"Deny iam:* on *"}, "Allow iam:* on *", awsDropGroup[0].name, ""},
	} {
		member := awsInline(tt.own)
		member.Groups = []string{"team"}
		g := awsGraphOf(t, awsWorld{"user/dana": member, "group/team": awsInline(tt.group...)})
		if got := related(g, awsARN("user/dana"), tt.edge, awsControl); got != tt.want {
			t.Errorf("%s: got %q, want %q\n%s", tt.name, got, tt.want, strings.Join(edgeList(g), "\n"))
		}
	}
	// Two attached policies that deny fall only together.
	team := awsIdentity{Attached: []string{awsARN("policy/one"), awsARN("policy/two")}}
	member := awsInline("Allow iam:* on *")
	member.Groups = []string{"team"}
	g := awsGraphOf(t, awsWorld{"user/dana": member, "group/team": team}, func(c *Collector) {
		awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{awsARN("policy/one"): {Current: awsDoc(denies)}, awsARN("policy/two"): {Current: awsDoc(denies)}})
	})
	awsWant(t, g, awsARN("user/dana"), awsDropGroup[1].name, awsControl, awsStatic)
}

// TestAWSChangesTogether checks changes after each other: the second one must not take away what the
// first one gave, and cannot use what the first one removed.
func TestAWSChangesTogether(t *testing.T) {
	guard, both, plain := awsARN("policy/guard"), awsARN("policy/both"), awsARN("policy/plain")
	noVersion := "Deny iam:CreatePolicyVersion on *"
	for _, tt := range []struct {
		name  string
		own   string // of dana
		out   bool   // she is not in the group
		at    []string
		team  string
		on    []string
		other string // an inline policy of another user
		edge  string
		want  string
	}{
		{name: "who leaves the group loses its new statement", own: "Allow iam:AttachGroupPolicy on *", team: "Deny !iam:RemoveUserFromGroup,iam:AttachGroupPolicy on *", edge: "iam:AttachGroupPolicy"},
		{name: "the own new statement stays", own: "Allow iam:AttachUserPolicy on *", team: "Deny !iam:RemoveUserFromGroup,iam:AttachUserPolicy on *", edge: "iam:AttachUserPolicy", want: awsStatic},
		{name: "who joins is no other user", out: true, own: "Allow iam:AttachGroupPolicy,iam:AddUserToGroup on *", team: "Deny !iam:PutUserPolicy,iam:CreateAccessKey on *", edge: awsRaiseGroup.name},
		{name: "another user without denies", out: true, own: "Allow iam:AttachGroupPolicy,iam:AddUserToGroup on *", team: "Deny !iam:PutUserPolicy,iam:CreateAccessKey on *", other: "Allow s3:Get* on *", edge: awsRaiseGroup.name, want: awsStatic},
		{name: "a policy of who joins", out: true, own: "Allow iam:AttachGroupPolicy,iam:AddUserToGroup on *", at: []string{plain}, team: "Deny !iam:CreatePolicyVersion,iam:CreateAccessKey on *", edge: awsRaiseGroup.name},
		{name: "a policy that the user has no more", own: "Allow iam:DetachUserPolicy,iam:CreatePolicyVersion on *", at: []string{guard}, edge: "iam:DetachUserPolicy"},
		{name: "a policy that the group has no more", own: "Allow iam:DetachGroupPolicy,iam:CreatePolicyVersion on *", on: []string{guard}, edge: "iam:DetachGroupPolicy"},
		{name: "a policy that the group still has", own: "Allow iam:DetachUserPolicy,iam:CreatePolicyVersion on *", at: []string{guard, both}, on: []string{both}, edge: "iam:DetachUserPolicy", want: awsStatic},
	} {
		dana, team := awsInline(tt.own), awsIdentity{Attached: tt.on}
		if dana.Attached = tt.at; !tt.out {
			dana.Groups = []string{"team"}
		}
		if tt.team != "" {
			team.Inline = awsInline(tt.team).Inline
		}
		w := awsWorld{"user/dana": dana, "group/team": team}
		if tt.other != "" {
			w["user/y"] = awsInline(tt.other)
		}
		g := awsGraphOf(t, w, func(c *Collector) {
			awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{guard: {Current: awsDoc(noVersion)}, both: {Current: awsDoc("Deny !iam:DetachUserPolicy,iam:CreatePolicyVersion on *")}, plain: {Current: awsDoc("Allow s3:Get* on *")}})
		})
		if got := related(g, awsARN("user/dana"), tt.edge, awsControl); got != tt.want {
			t.Errorf("%s: got %q, want %q\n%s", tt.name, got, tt.want, strings.Join(edgeList(g), "\n"))
		}
	}
}

// TestAWSBoundaryOfTheRole checks iam:PermissionsBoundary in a change of a trust policy: it is the
// boundary of the role, and not one of the caller.
func TestAWSBoundaryOfTheRole(t *testing.T) {
	const open, change = "Allow iam:UpdateAssumeRolePolicy on *", "iam:UpdateAssumeRolePolicy"
	is, not := " if StringEquals iam:PermissionsBoundary = "+awsARN("policy/cap"), " if StringNotEquals iam:PermissionsBoundary = "+awsARN("policy/cap")
	for _, tt := range []struct {
		lines     []string
		cap, free string
	}{
		{[]string{open, "Deny iam:UpdateAssumeRolePolicy on *" + is}, "", awsStatic},
		{[]string{open, "Deny iam:UpdateAssumeRolePolicy on *" + not}, awsStatic, ""},
		{[]string{open + is}, awsStatic, ""},
		{[]string{open + " if Null iam:PermissionsBoundary = true"}, "", awsStatic},
	} {
		capped := awsAdmin()
		capped.Boundary = awsARN("policy/cap")
		g := awsGraphOf(t, awsWorld{"user/dana": awsInline(tt.lines...), "role/cap": capped, "role/free": awsAdmin()}, func(c *Collector) {
			awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{awsARN("policy/cap"): {Current: awsDoc("Allow s3:* on *")}})
		})
		for role, want := range map[string]string{"role/cap": tt.cap, "role/free": tt.free} {
			if got := related(g, awsARN("user/dana"), change, awsARN(role)); got != want {
				t.Errorf("%q for %s: got %q, want %q", tt.lines, role, got, want)
			}
		}
	}
}

// A boundary that forbids its own removal holds, in the two forms that are in use.
func TestAWSBoundaryGuardsItself(t *testing.T) {
	for line, want := range map[string]string{
		"Deny iam:DeleteUserPermissionsBoundary,iam:PutUserPermissionsBoundary on *":                                                 "",
		"Deny iam:DeleteUserPermissionsBoundary on * if StringEquals iam:PermissionsBoundary = arn:aws:iam::111122223333:policy/cap": "",
		"Deny iam:DeleteUserPermissionsBoundary on * if StringEquals iam:PermissionsBoundary = arn:aws:iam::111122223333:policy/x":   awsStatic,
	} {
		id := awsInline("Allow * on *")
		id.Boundary = awsARN("policy/cap")
		g := awsGraphOf(t, awsWorld{"user/dana": id}, func(c *Collector) {
			awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{id.Boundary: {Current: awsDoc("Allow s3:*,iam:DeleteUserPermissionsBoundary on *", line)}})
		})
		if got := related(g, awsARN("user/dana"), awsLiftUser.name, awsControl); got != want {
			t.Errorf("%s: got %q, want %q", line, got, want)
		}
	}
}

// A condition on the boundary is met when somebody changes the policies of an identity that has it.
// A request about a group does not have the key.
func TestAWSChangesUnderABoundary(t *testing.T) {
	limit := awsARN("policy/cap")
	for _, tt := range []struct{ edge, allow, boundary, want string }{
		{"iam:DetachUserPolicy", "iam:AttachUserPolicy", limit, awsStatic},
		{"iam:DetachUserPolicy", "iam:AttachUserPolicy", awsARN("policy/other"), ""},
		{"iam:PutGroupPolicy", "s3:GetObject", limit, ""},
	} {
		dana := awsInline("Allow "+tt.allow+" on *", "Allow "+tt.edge+" on * if StringEquals iam:PermissionsBoundary = "+tt.boundary)
		dana.Boundary, dana.Attached, dana.Groups = limit, []string{awsARN("policy/guard")}, []string{"team"}
		g := awsGraphOf(t, awsWorld{"user/dana": dana, "group/team": awsInline()}, func(c *Collector) {
			awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{limit: {Current: awsDoc("Allow iam:* on *")}, awsARN("policy/guard"): {Current: awsDoc("Deny iam:AttachUserPolicy on *")}})
		})
		if got := related(g, awsARN("user/dana"), tt.edge, awsControl); got != tt.want {
			t.Errorf("%s with the boundary %s: got %q, want %q\n%s", tt.edge, tt.boundary, got, tt.want, strings.Join(edgeList(g), "\n"))
		}
	}
}

// Two statements for everybody, one for the organization and one for a network, are both seen.
func TestAWSTrustOfSeveral(t *testing.T) {
	g := awsGraphOf(t, awsWorld{
		"user/dana": awsInline(),
		"role/two": awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:* if StringEquals aws:PrincipalOrgID = o-corpexample",
			"Allow sts:AssumeRole to AWS:* if IpAddress aws:SourceIp = 192.0.2.0/24")),
		"role/never": awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:* if StringEquals aws:PrincipalOrgID = o-corpexample",
			"Allow sts:AssumeRole to AWS:* if Bool aws:SecureTransport = false")),
		"role/capped": {Boundary: "arn:aws:iam::aws:policy/AdministratorAccess"},
		"role/free":   awsRoleOf(nil),
		"role/but":    awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:"+awsARN("role/capped")+",AWS:"+awsARN("role/free"), "Deny sts:AssumeRole to !AWS:"+awsARN("role/capped")+",AWS:"+awsARN("role/free"))),
	})
	awsWant(t, g, "aws:public", "sts:AssumeRole", awsARN("role/two"), awsConditional)
	awsWant(t, g, awsARN("user/dana"), "sts:AssumeRole", awsARN("role/two"), awsConditional)
	awsWant(t, g, "aws:public", "sts:AssumeRole", awsARN("role/never"), "")
	awsWant(t, g, "aws:outside", "sts:AssumeRole", awsARN("role/never"), awsConditional)
	// NotPrincipal in a deny also stops who has a boundary, although it names him.
	awsWant(t, g, awsARN("role/free"), "sts:AssumeRole", awsARN("role/but"), awsStatic)
	awsWant(t, g, awsARN("role/capped"), "sts:AssumeRole", awsARN("role/but"), "")
}

// Many roles that let a whole organization in cost one edge for each identity.
func TestAWSManyOpenRoles(t *testing.T) {
	w := awsWorld{"user/a": awsInline(), "user/b": awsInline(), "user/no": awsInline("Deny sts:AssumeRole on " + awsARN("role/r07"))}
	for i := range 40 {
		w[fmt.Sprintf("role/r%02d", i)] = awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:* if StringEquals aws:PrincipalOrgID = o-corpexample"))
	}
	g := awsGraphOf(t, w, func(c *Collector) {
		awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Org: "o-corpexample"}})
	})
	direct := 0
	for _, e := range g.edges {
		if e.kind == &awsAssume && g.nodes[e.from].kind == "user" {
			direct++
		}
	}
	if direct != 3 || !reaches(g, awsARN("user/a"), awsARN("role/r07")) || !reaches(g, awsARN("user/no"), awsARN("role/r08")) || reaches(g, awsARN("user/a"), awsControl) {
		t.Errorf("%d edges for three users", direct)
	}
	if n := len(g.edges); n > 500 {
		t.Errorf("%d edges", n)
	}
}

// What is over or cannot be started any more gives nothing, and a role that only its service
// can use is no gap in the exports.
func TestAWSGoneResources(t *testing.T) {
	const linked = "role/aws-service-role/batch.amazonaws.com/AWSServiceRoleForBatch"
	job, asleep, table := "arn:aws:sagemaker:eu-west-1:111122223333:training-job/fit", awsThings["lambda:function"], "arn:aws:apprunner:eu-west-1:111122223333:service/x/1"
	for state, want := range map[string]bool{"inprogress": true, "completed": false, "failed": false, "stopped": false} {
		g := awsGraphOf(t, awsWorld{"role/app": awsRoleOf(nil), linked: awsRoleOf(nil)}, func(c *Collector) {
			awsKeep(t, c, kindAWSResource, map[string]awsResource{
				job: {Name: "fit", Roles: []string{awsARN("role/app")}, State: state}, asleep: {Name: "f", Roles: []string{awsARN("role/app")}, State: "inactive"},
				table: {Name: "x", Roles: []string{awsARN(linked)}, State: "running"},
			})
		})
		if _, ok := g.index[job]; ok != want {
			t.Errorf("a job that is %s: %v", state, ok)
		}
		awsWant(t, g, asleep, awsRuns.name, awsARN("role/app"), awsStatic)
		if slices.Contains(g.notes, noteAWSRoles) {
			t.Error("a service-linked role is in the exports")
		}
	}
}

// awsLarge makes an account with roles of ten statements each, and resources that use them.
func awsLarge(t testing.TB, roles, resources int) *Collector {
	c := NewCollector(Limits{})
	w := awsWorld{"role/admin": awsAdmin("Allow sts:AssumeRole to Service:lambda.amazonaws.com")}
	services := []string{"lambda.amazonaws.com", "ec2.amazonaws.com", "ecs-tasks.amazonaws.com", "glue.amazonaws.com"}
	for i := range roles {
		name := fmt.Sprintf("role-%05d", i)
		trust := "Allow sts:AssumeRole to Service:" + services[i%len(services)]
		if i%3 == 0 {
			trust = awsTrustHome
		}
		lines := []string{
			"Allow s3:GetObject,s3:PutObject on arn:aws:s3:::bucket-" + name + "/*",
			"Allow logs:* on *",
			"Allow dynamodb:* on arn:aws:dynamodb:*:*:table/" + name,
			"Allow sts:AssumeRole on " + awsARN(fmt.Sprintf("role/role-%05d", (i+7)%roles)),
			"Allow iam:PassRole on " + awsARN(fmt.Sprintf("role/role-%05d", (i+11)%roles)[:len("role/role-0000")]) + "*",
			"Allow lambda:UpdateFunctionCode,lambda:CreateFunction,lambda:InvokeFunction on arn:aws:lambda:*:*:function:" + name[:8] + "*",
			"Allow ec2:Describe*,ssm:StartSession on *",
			"Allow kms:Decrypt on * if StringEquals kms:ViaService = s3.eu-west-1.amazonaws.com",
			"Deny iam:* on " + awsARN("role/admin"),
			"Deny * on * if Bool aws:SecureTransport = false",
		}
		if i%50 == 0 {
			lines[6] = "Allow iam:PassRole,iam:Get*,sts:AssumeRole,ec2:*,ssm:* on *"
		}
		w["role/"+name] = awsRoleOf(awsDoc(trust), lines...)
	}
	w.in(t, awsHome, c)
	for i := range resources {
		arn := fmt.Sprintf("arn:aws:lambda:eu-west-1:111122223333:function:role-%05d", i)
		if i%2 == 0 {
			arn = fmt.Sprintf("arn:aws:ec2:eu-west-1:111122223333:instance/i-%05d", i)
		}
		c.put(kindAWSResource, arn, awsResource{Name: "r", State: "running", Roles: []string{awsARN(fmt.Sprintf("role/role-%05d", i%roles))}})
	}
	return c
}

func TestAWSLargeAccounts(t *testing.T) {
	within := func(name string, limit time.Duration, c *Collector) *Graph {
		begin := time.Now()
		g, err := c.Graph(t.Context())
		if took := time.Since(begin); err != nil || took > limit {
			t.Errorf("%s: %v after %v", name, err, took)
		}
		return g
	}
	if g := within("an ordinary account", 30*time.Second, awsLarge(t, 1500, 600)); len(g.full) != 0 {
		t.Errorf("a limit was reached: %q", g.full)
	}
	// Patterns that are made to need many steps, on many targets, end with the budget.
	c := NewCollector(Limits{Work: 2_000_000})
	w := awsWorld{}
	hard := "Allow iam:PassRole,iam:UpdateAssumeRolePolicy,sts:AssumeRole on arn:aws:iam::111122223333:role/*" + strings.Repeat("a*", 40) + "b"
	for i := range 800 {
		name := fmt.Sprintf("%s%04d", strings.Repeat("a", 50), i)
		w["role/"+name] = awsRoleOf(awsDoc(awsTrustHome+fmt.Sprintf(" if StringLike aws:PrincipalArn = *%d*", i)), hard, "Allow sts:AssumeRole on *")
	}
	w.in(t, awsHome, c)
	if g := within("hostile patterns", 60*time.Second, c); !slices.Contains(g.full, fullWork) {
		t.Errorf("the budget was not reached: %q", g.full)
	}
}

func BenchmarkAWSGraph(b *testing.B) {
	c := awsLarge(b, 5000, 2000)
	b.ResetTimer()
	for b.Loop() {
		g, err := c.Graph(b.Context())
		if err != nil || len(g.full) != 0 {
			b.Fatal(err, g.full)
		}
		b.ReportMetric(float64(len(g.edges)), "edges")
	}
}
