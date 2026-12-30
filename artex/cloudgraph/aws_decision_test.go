package cloudgraph

import (
	"strings"
	"testing"
)

// awsDecide stores an answer of the policy simulator.
func awsDecide(t testing.TB, c *Collector, d awsDecision) {
	awsKeep(t, c, kindAWSDecision, map[string]awsDecision{join(d.Principal, d.Action, d.Resource): d})
}

// The roles of IAM Identity Center can only be changed by AWS, whatever a policy allows.
func TestAWSReservedRoles(t *testing.T) {
	const sso = "role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_Ops_0123456789abcdef"
	ops := awsRoleOf(awsDoc("Allow sts:AssumeRoleWithSAML,sts:TagSession to Federated:"+awsARN("saml-provider/AWSSSO_x_DO_NOT_DELETE")+" if StringEquals SAML:aud = https://signin.aws.amazon.com/saml"),
		"Allow iam:PutRolePolicy,iam:AttachRolePolicy on *")
	ops.Attached = []string{awsARN("policy/held")}
	g := awsGraphOf(t, awsWorld{
		sso: ops, "role/ops": awsRoleOf(nil, "Allow iam:PutRolePolicy on *"),
		"user/dana":  awsInline("Allow iam:UpdateAssumeRolePolicy,iam:PutRolePolicy on " + awsARN("role/aws-reserved/*")),
		"user/erin":  awsInline("Allow iam:UpdateAssumeRolePolicy on *"),
		"user/frank": awsInline("Allow iam:CreatePolicyVersion on "+awsARN("policy/held"), "Allow iam:UpdateAssumeRolePolicy on "+awsARN("role/aws-reserved/*")),
	})
	awsWant(t, g, awsARN("role/ops"), "iam:PutRolePolicy", awsControl, awsStatic)
	awsWant(t, g, awsARN(sso), "iam:PutRolePolicy", awsControl, "")
	awsWant(t, g, awsARN(sso), "iam:AttachRolePolicy", awsControl, "")
	awsWant(t, g, awsARN("user/dana"), "iam:UpdateAssumeRolePolicy", awsARN(sso), "")
	awsWant(t, g, awsARN("user/dana"), awsRaiseTrust.name, awsControl, "")
	awsWant(t, g, awsARN("user/erin"), "iam:UpdateAssumeRolePolicy", awsARN(sso), "")
	awsWant(t, g, awsARN("user/erin"), "iam:UpdateAssumeRolePolicy", awsARN("role/ops"), awsStatic)
	awsWant(t, g, awsControl, awsHolds.name, awsARN(sso), awsStatic)
	awsWant(t, g, awsARN("user/frank"), awsRaisePolicy.name, awsControl, "")

	// The own policy of the account that a permission set refers to can be changed.
	custom := awsPolicy{Current: awsDoc("Allow iam:CreatePolicyVersion,iam:DetachRolePolicy,iam:DeleteRolePermissionsBoundary on *", "Deny s3:* on *")}
	ops.Inline, ops.Attached = nil, []string{awsARN("policy/custom")}
	keep := func(c *Collector) {
		awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{awsARN("policy/custom"): custom})
	}
	awsWant(t, awsGraphOf(t, awsWorld{sso: ops}, keep), awsARN(sso), "iam:CreatePolicyVersion", awsControl, awsStatic)
	// Neither its boundary nor its policies can be taken away.
	ops.Inline = []awsDocument{*awsDoc("Allow * on *")}
	custom.Current = awsDoc("Deny iam:Put*,iam:Attach*,iam:Create* on *")
	awsWant(t, awsGraphOf(t, awsWorld{sso: ops}, keep), awsARN(sso), "iam:DetachRolePolicy", awsControl, "")
	custom.Current = awsDoc("Allow s3:* on *")
	ops.Boundary = "arn:aws:iam::aws:policy/PowerUserAccess"
	awsWant(t, awsGraphOf(t, awsWorld{sso: ops}, keep), awsARN(sso), "iam:DeleteRolePermissionsBoundary", awsControl, "")
}

// A deny of one managed policy leaves others that are as good.
func TestAWSAttachAnotherPolicy(t *testing.T) {
	admin, iam := "arn:aws:iam::aws:policy/AdministratorAccess", "arn:aws:iam::aws:policy/IAMFullAccess"
	for lines, want := range map[string]string{
		"Deny iam:AttachUserPolicy on * if ArnEquals iam:PolicyARN = " + admin:             awsStatic,
		"Deny iam:AttachUserPolicy on * if ArnEquals iam:PolicyARN = " + admin + "," + iam: "",
		"Deny iam:AttachUserPolicy on * if ArnLike iam:PolicyARN = arn:aws:iam::aws:*":     "",
	} {
		g := awsGraphOf(t, awsWorld{"user/dana": awsInline("Allow iam:AttachUserPolicy on *", lines)})
		awsWant(t, g, awsARN("user/dana"), "iam:AttachUserPolicy", awsControl, want)
	}
}

// A policy with five versions takes a new one only when an old one goes.
func TestAWSFiveVersions(t *testing.T) {
	const own = "arn:aws:iam::111122223333:policy/own"
	old := *awsDoc("Allow s3:GetObject on *")
	for lines, want := range map[string]string{
		"Allow iam:CreatePolicyVersion on *":                                       "",
		"Allow iam:CreatePolicyVersion,iam:DeletePolicyVersion on *":               awsStatic,
		"Allow iam:CreatePolicyVersion,iam:DeletePolicyVersion on " + own + "-old": "",
	} {
		g := awsGraphOf(t, awsWorld{"user/dana": {Attached: []string{own}, Inline: []awsDocument{*awsDoc(lines)}}}, func(c *Collector) {
			awsKeep(t, c, kindAWSPolicy, map[string]awsPolicy{own: {Current: &old, Older: []awsDocument{old, old, old, old}}})
		})
		awsWant(t, g, awsARN("user/dana"), "iam:CreatePolicyVersion", awsControl, want)
	}
}

// A scaling group checks ec2:RunInstances when it gets a launch template.
func TestAWSScalingGroupTemplate(t *testing.T) {
	const name = "iam:PassRole + autoscaling:CreateAutoScalingGroup"
	for lines, want := range map[string]string{
		"Allow iam:PassRole,ec2:CreateLaunchTemplate,autoscaling:CreateAutoScalingGroup on *":              "",
		"Allow iam:PassRole,autoscaling:CreateLaunchConfiguration,autoscaling:CreateAutoScalingGroup on *": awsStatic,
	} {
		g := awsGraphOf(t, awsWorld{"user/dana": awsInline(lines), "role/admin": awsAdmin("Allow sts:AssumeRole to Service:ec2.amazonaws.com")}, func(c *Collector) {
			awsKeep(t, c, kindAWSProfile, map[string]awsProfile{awsARN("instance-profile/p"): {Role: awsARN("role/admin")}})
		})
		awsWant(t, g, awsARN("user/dana"), name, awsARN("role/admin"), want)
	}
}

// A job is submitted from a definition, and the policy has to allow the new one.
func TestAWSBatchDefinition(t *testing.T) {
	for on, want := range map[string]string{"night:3": "", "*": awsStatic} {
		g := awsGraphOf(t, awsWorld{
			"user/dana": awsInline("Allow iam:PassRole on *", "Allow batch:RegisterJobDefinition on arn:aws:batch:*:*:job-definition/dana-*",
				"Allow batch:SubmitJob on arn:aws:batch:*:*:job/*,arn:aws:batch:*:*:job-queue/*,arn:aws:batch:*:*:job-definition/"+on),
			"role/admin": awsAdmin("Allow sts:AssumeRole to Service:ecs-tasks.amazonaws.com"),
		})
		awsWant(t, g, awsARN("user/dana"), "iam:PassRole + batch:RegisterJobDefinition", awsARN("role/admin"), want)
	}
}

// In China some services have .cn at the end of their name, also in a condition.
func TestAWSPassedToServiceInChina(t *testing.T) {
	const at = "arn:aws-cn:iam::111122223333:"
	for service, want := range map[string]string{"ec2.amazonaws.com.cn": awsStatic, "ec2.amazonaws.com": awsStatic, "lambda.amazonaws.com": ""} {
		c := NewCollector(Limits{})
		awsKeep(t, c, kindAWSIdentity, map[string]awsIdentity{
			at + "user/dana":  awsInline("Allow ec2:RunInstances on *", "Allow iam:PassRole on * if StringEquals iam:PassedToService = "+service),
			at + "role/admin": awsAdmin("Allow sts:AssumeRole to Service:ec2.amazonaws.com.cn"),
		})
		awsKeep(t, c, kindAWSProfile, map[string]awsProfile{at + "instance-profile/p": {Role: at + "role/admin"}})
		awsWant(t, graphOf(t, c), at+"user/dana", "iam:PassRole + ec2:RunInstances", at+"role/admin", want)
	}
}

// Whoever joins a group keeps what the own policies deny.
func TestAWSJoinWithDeny(t *testing.T) {
	g := awsGraphOf(t, awsWorld{
		"user/dana": awsInline("Allow iam:AddUserToGroup on *", "Deny iam:CreateAccessKey on *"), "user/erin": awsInline("Allow iam:AddUserToGroup on *"),
		"group/keys": awsInline("Allow iam:CreateAccessKey on *"), "user/boss": awsInline("Allow * on *"),
	})
	awsWant(t, g, awsARN("user/dana"), "iam:AddUserToGroup", awsARN("group/keys"), awsConditional)
	awsWant(t, g, awsARN("user/erin"), "iam:AddUserToGroup", awsARN("group/keys"), awsStatic)
	if by := awsGrounds(g, awsARN("user/dana"), "iam:AddUserToGroup", awsARN("group/keys")); !strings.Contains(by, "deny") {
		t.Errorf("the open point does not say what to check: %q", by)
	}
}

// The output of the simulator does not have the values of the conditions that it was given.
func TestAWSSimulationValues(t *testing.T) {
	role, dana := awsARN("role/app"), awsARN("user/dana")
	const create = "Allow lambda:* on *"
	trust := awsAdmin("Allow sts:AssumeRole to Service:lambda.amazonaws.com")
	for _, tt := range []struct {
		name     string
		own      []string
		scp      string
		on       string
		decision string
		want     string
		names    string
	}{
		{name: "no condition", own: []string{"Allow iam:PassRole on *"}, on: role, decision: "allowed", want: awsStatic}, // the other steps come from the policies
		{name: "allowed for another service", own: []string{"Allow iam:PassRole on * if StringEquals iam:PassedToService = ec2.amazonaws.com"}, on: role, decision: "allowed", want: ""},
		{name: "allowed for all, for another service", own: []string{"Allow iam:PassRole on * if StringEquals iam:PassedToService = ec2.amazonaws.com"}, on: "*", decision: "allowed", want: ""},
		{name: "denied for this service", own: []string{"Allow iam:PassRole on *", "Deny iam:PassRole on * if StringEquals iam:PassedToService = lambda.amazonaws.com"}, on: role, decision: "allowed", want: ""},
		{name: "with a second factor", own: []string{"Allow iam:PassRole on * if Bool aws:MultiFactorAuthPresent = true"}, on: role, decision: "allowed", want: awsConditional, names: "aws:MultiFactorAuthPresent"},
		{name: "a value that the simulator knows", own: []string{"Allow iam:PassRole on * if StringEquals aws:PrincipalOrgID = o-corpexample"}, on: role, decision: "allowed", want: awsStatic},
		{name: "under a policy of the organization", own: []string{"Allow iam:PassRole on *"}, scp: "Deny iam:* on * if NotIpAddress aws:SourceIp = 10.0.0.0/8", on: role, decision: "allowed", want: awsConditional, names: "aws:SourceIp"},
		{name: "denied by the organization without a second factor", own: []string{"Allow iam:PassRole on *"}, scp: "Deny iam:* on * if BoolIfExists aws:MultiFactorAuthPresent = false", on: role, decision: "implicitDeny", want: awsConditional, names: "aws:MultiFactorAuthPresent"},
		{name: "denied against the policies", own: []string{"Allow iam:PassRole on *"}, on: role, decision: "implicitDeny", want: ""},
		{name: "a deny of all but some", own: []string{"Allow iam:PassRole on *", "Deny iam:PassRole on !" + awsARN("role/a*")}, on: "*", decision: "explicitDeny", want: awsStatic},
		{name: "a deny of all but others", own: []string{"Allow iam:PassRole on *", "Deny iam:PassRole on !" + awsARN("role/b*")}, on: "*", decision: "explicitDeny", want: ""},
		{name: "a deny of all", own: []string{"Allow iam:PassRole on *"}, on: "*", decision: "explicitDeny", want: ""},
	} {
		g := awsGraphOf(t, awsWorld{"user/dana": awsInline(append(tt.own, create)...), "role/app": trust}, func(c *Collector) {
			awsDecide(t, c, awsDecision{Principal: dana, Action: "iam:PassRole", Resource: tt.on, Decision: tt.decision})
			if tt.scp != "" {
				awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Guards: []string{"p-1"}}})
				awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": {Name: "guard", Document: awsDoc(tt.scp)}})
			}
		})
		if got := related(g, dana, "iam:PassRole + lambda:CreateFunction", role); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
		if by := awsGrounds(g, dana, "iam:PassRole + lambda:CreateFunction", role); !strings.Contains(by, tt.names) {
			t.Errorf("%s: the open point is not named: %q", tt.name, by)
		}
	}
}

// With answers for single resources only, the question about all of them stays open.
func TestAWSSimulationOfOne(t *testing.T) {
	g := awsGraphOf(t, awsWorld{
		"user/dana": awsInline("Allow iam:UpdateAssumeRolePolicy on * if Bool aws:MultiFactorAuthPresent = true"), "role/a": awsRoleOf(nil), "role/b": awsRoleOf(nil),
	}, func(c *Collector) {
		awsDecide(t, c, awsDecision{Principal: awsARN("user/dana"), Action: "iam:UpdateAssumeRolePolicy", Resource: awsARN("role/a"), Decision: "allowed"})
	})
	for role, simulated := range map[string]bool{"role/a": true, "role/b": false} {
		awsWant(t, g, awsARN("user/dana"), "iam:UpdateAssumeRolePolicy", awsARN(role), awsConditional)
		if by := awsGrounds(g, awsARN("user/dana"), "iam:UpdateAssumeRolePolicy", awsARN(role)); strings.Contains(by, "policy simulation: allowed") != simulated {
			t.Errorf("%s: %q", role, by)
		}
	}
}

// A statement can be certain for one role and depend on the caller for the others.
func TestAWSCertainForOne(t *testing.T) {
	both := " on " + awsARN("role/a") + ",arn:aws:iam::*:role/${aws:PrincipalTag/team}"
	g := awsGraphOf(t, awsWorld{
		"user/dana": awsInline("Allow iam:UpdateAssumeRolePolicy" + both), "user/erin": awsInline("Allow iam:UpdateAssumeRolePolicy on *", "Deny iam:UpdateAssumeRolePolicy"+both),
		"role/a": awsRoleOf(nil), "role/b": awsRoleOf(nil),
	})
	awsWant(t, g, awsARN("user/dana"), "iam:UpdateAssumeRolePolicy", awsARN("role/a"), awsStatic)
	awsWant(t, g, awsARN("user/dana"), "iam:UpdateAssumeRolePolicy", awsARN("role/b"), awsConditional)
	awsWant(t, g, awsARN("user/erin"), "iam:UpdateAssumeRolePolicy", awsARN("role/a"), "")
	awsWant(t, g, awsARN("user/erin"), "iam:UpdateAssumeRolePolicy", awsARN("role/b"), awsConditional)
}

// A resource control policy that is about a role only for some tags of the caller may deny it.
func TestAWSGuardWithVariable(t *testing.T) {
	g := awsGraphOf(t, awsWorld{"user/dana": awsInline(), "role/app": awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:" + awsARN("user/dana")))}, func(c *Collector) {
		awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Guards: []string{"p-1"}}})
		awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": {Name: "guard", Resource: true, Document: awsDoc("Deny sts:* on arn:aws:iam::*:role/${aws:PrincipalTag/team} to AWS:*")}})
	})
	awsWant(t, g, awsARN("user/dana"), "sts:AssumeRole", awsARN("role/app"), awsConditional)
	if by := awsGrounds(g, awsARN("user/dana"), "sts:AssumeRole", awsARN("role/app")); !strings.Contains(by, "organization policy guard, statement 1") {
		t.Errorf("the open point is %q", by)
	}

	// It takes nothing away when its condition does not hold for the caller.
	g = awsGraphOf(t, awsWorld{"user/dana": awsInline(), "role/app": awsRoleOf(awsDoc("Allow sts:AssumeRole to AWS:" + awsARN("user/dana")))}, func(c *Collector) {
		awsKeep(t, c, kindAWSUnit, map[string]awsUnit{awsHome: {Kind: "account", Guards: []string{"p-1"}}})
		awsKeep(t, c, kindAWSGuard, map[string]awsGuard{"p-1": {Name: "guard", Resource: true,
			Document: awsDoc("Deny sts:* on arn:aws:iam::*:role/${aws:PrincipalTag/team} to AWS:* if StringNotEquals aws:PrincipalAccount = " + awsHome)}})
	})
	awsWant(t, g, awsARN("user/dana"), "sts:AssumeRole", awsARN("role/app"), awsStatic)
}

// Without the audiences of the provider, only a trust policy that tests the audience is certain.
func TestAWSAudienceNotKnown(t *testing.T) {
	const issuer = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"
	provider := awsARN("oidc-provider/" + issuer)
	subject := "StringEquals " + issuer + ":sub = system:serviceaccount:shop:api"
	trust := func(conditions ...string) awsIdentity {
		return awsRoleOf(awsDoc("Allow sts:AssumeRoleWithWebIdentity to Federated:" + provider + " if " + strings.Join(conditions, "; ")))
	}
	for _, tt := range []struct {
		name   string
		issuer *awsIssuer
		role   string
		want   answer
	}{
		{"nothing is known", nil, "any", unknown},
		{"the provider is known and its audiences are not", &awsIssuer{URL: issuer}, "any", unknown},
		{"every audience by a pattern", nil, "wild", unknown},
		{"the audience is known", &awsIssuer{URL: issuer, Audiences: []string{"sts.amazonaws.com"}}, "any", yes},
		{"another audience is known", &awsIssuer{URL: issuer, Audiences: []string{"other"}}, "any", no},
		{"the trust policy tests it", nil, "exact", yes},
		{"the trust policy wants another", nil, "other", no},
	} {
		c := NewCollector(Limits{})
		awsWorld{
			"role/any": trust(subject), "role/exact": trust(subject, "StringEquals "+issuer+":aud = sts.amazonaws.com"),
			"role/other": trust(subject, "StringEquals "+issuer+":aud = other"), "role/wild": trust(subject, "StringLike "+issuer+":aud = *"),
		}.in(t, awsHome, c)
		if tt.issuer != nil {
			awsKeep(t, c, kindAWSIssuer, map[string]awsIssuer{provider: *tt.issuer})
		}
		v := awsViewOf(c)
		got, grounds := v.acceptsToken(awsARN("role/"+tt.role), issuer, "system:serviceaccount:shop:api", "sts.amazonaws.com")
		if got != tt.want {
			t.Errorf("%s: got %d, want %d", tt.name, got, tt.want)
		}
		open := ""
		for _, n := range grounds {
			if v.b.grounds[n].open {
				open += v.b.grounds[n].text
			}
		}
		if (got == unknown) != (strings.Contains(open, issuer) && strings.Contains(open, "sts.amazonaws.com")) {
			t.Errorf("%s: the open point is %q", tt.name, open)
		}
	}
}
