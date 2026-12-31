package cloudgraph

import (
	"slices"
	"strings"
	"testing"
)

// The exports of two accounts of one organization, as an administrator would write them: one
// file for each question to AWS. Only the first two files have the identities.
const (
	awsFileHome = `{
"UserDetailList":[
 {"UserName":"dana","UserId":"AIDAEXAMPLEDANA00001","Arn":"arn:aws:iam::111122223333:user/staff/dana","GroupList":["developers"],"AttachedManagedPolicies":[],
  "Tags":[{"Key":"note","Value":"FAKE-SECRET-MARKER"}]},
 {"UserName":"erin","UserId":"AIDAEXAMPLEERIN00001","Arn":"arn:aws:iam::111122223333:user/staff/erin","GroupList":[],
  "AttachedManagedPolicies":[{"PolicyName":"identities","PolicyArn":"arn:aws:iam::111122223333:policy/identities"}],
  "PermissionsBoundary":{"PermissionsBoundaryType":"Policy","PermissionsBoundaryArn":"arn:aws:iam::111122223333:policy/cap"}},
 {"UserName":"frank","UserId":"AIDAEXAMPLEFRANK0001","Arn":"arn:aws:iam::111122223333:user/staff/frank","GroupList":[],"AttachedManagedPolicies":[],
  "UserPolicyList":[{"PolicyName":"functions","PolicyDocument":{"Version":"2012-10-17","Statement":[
   {"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction","lambda:InvokeFunction"],"Resource":"*"},
   {"Sid":"NotTheAdministrator","Effect":"Deny","Action":"iam:PassRole","Resource":"arn:aws:iam::111122223333:role/service/fn-admin"}]}}]},
 {"UserName":"gina","UserId":"AIDAEXAMPLEGINA00001","Arn":"arn:aws:iam::111122223333:user/staff/gina","GroupList":["operators"],"AttachedManagedPolicies":[]},
 {"UserName":"henry","UserId":"AIDAEXAMPLEHENRY0001","Arn":"arn:aws:iam::111122223333:user/staff/henry","GroupList":["operators"],"AttachedManagedPolicies":[]},
 {"UserName":"boss","UserId":"AIDAEXAMPLEBOSS00001","Arn":"arn:aws:iam::111122223333:user/boss","GroupList":[],
  "AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}],
"GroupDetailList":[
 {"GroupName":"developers","GroupId":"AGPAEXAMPLEDEV000001","Arn":"arn:aws:iam::111122223333:group/developers","AttachedManagedPolicies":[],
  "GroupPolicyList":[{"PolicyName":"build","PolicyDocument":{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::111122223333:role/build"}}}]},
 {"GroupName":"operators","GroupId":"AGPAEXAMPLEOPS000001","Arn":"arn:aws:iam::111122223333:group/operators","AttachedManagedPolicies":[],
  "GroupPolicyList":[{"PolicyName":"operate","PolicyDocument":{"Version":"2012-10-17","Statement":[
   {"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::111122223333:role/emergency"},
   {"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"arn:aws:iam::111122223333:user/*"}]}}]}],
"RoleDetailList":[
 {"RoleName":"build","RoleId":"AROAEXAMPLEBUILD0001","Arn":"arn:aws:iam::111122223333:role/build","AttachedManagedPolicies":[],"InstanceProfileList":[],
  "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}]},
  "RolePolicyList":[{"PolicyName":"code","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["lambda:Get*","lambda:UpdateFunctionCode"],"Resource":"arn:aws:lambda:*:111122223333:function:report*"}]}}]},
 {"RoleName":"report","RoleId":"AROAEXAMPLEREPORT001","Arn":"arn:aws:iam::111122223333:role/service/report","AttachedManagedPolicies":[],"InstanceProfileList":[],
  "AssumeRolePolicyDocument":"%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22Service%22%3A%22lambda.amazonaws.com%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D",
  "RolePolicyList":[{"PolicyName":"publish","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::444455556666:role/deploy"}]}}]},
 {"RoleName":"fn-admin","RoleId":"AROAEXAMPLEFNADM0001","Arn":"arn:aws:iam::111122223333:role/service/fn-admin","RolePolicyList":[],
  "AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}],
  "InstanceProfileList":[{"InstanceProfileName":"legacy","Arn":"arn:aws:iam::111122223333:instance-profile/legacy"}],
  "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":["lambda.amazonaws.com","ec2.amazonaws.com"]},"Action":"sts:AssumeRole"}]}},
 {"RoleName":"emergency","RoleId":"AROAEXAMPLEEMERG0001","Arn":"arn:aws:iam::111122223333:role/emergency","RolePolicyList":[],"InstanceProfileList":[],
  "AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}],
  "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole","Condition":{"Bool":{"aws:MultiFactorAuthPresent":true}}}]}},
 {"RoleName":"pipeline","RoleId":"AROAEXAMPLEPIPE00001","Arn":"arn:aws:iam::111122223333:role/pipeline","RolePolicyList":[],"AttachedManagedPolicies":[],"InstanceProfileList":[],
  "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
   "Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:*"}}}]}}],
"Policies":[
 {"PolicyName":"identities","Arn":"arn:aws:iam::111122223333:policy/identities","DefaultVersionId":"v1","PolicyVersionList":[
  {"VersionId":"v1","IsDefaultVersion":true,"Document":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}}]},
 {"PolicyName":"cap","Arn":"arn:aws:iam::111122223333:policy/cap","DefaultVersionId":"v1","PolicyVersionList":[
  {"VersionId":"v1","IsDefaultVersion":true,"Document":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","iam:Get*","iam:List*"],"Resource":"*"}]}}]}]}`

	awsFileOther = `{
"UserDetailList":[{"UserName":"otto","UserId":"AIDAEXAMPLEOTTO00001","Arn":"arn:aws:iam::444455556666:user/otto","GroupList":[],"AttachedManagedPolicies":[],
  "UserPolicyList":[{"PolicyName":"keys","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"}]}}]},
 {"UserName":"root-like","UserId":"AIDAEXAMPLEROOT00001","Arn":"arn:aws:iam::444455556666:user/root-like","GroupList":[],
  "AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}],
"GroupDetailList":[],
"RoleDetailList":[
 {"RoleName":"deploy","RoleId":"AROAEXAMPLEDEPLOY001","Arn":"arn:aws:iam::444455556666:role/deploy","AttachedManagedPolicies":[],"InstanceProfileList":[],
  "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:role/service/report"},"Action":"sts:AssumeRole"}]},
  "RolePolicyList":[{"PolicyName":"roles","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:PutRolePolicy","Resource":"arn:aws:iam::444455556666:role/*"}]}}]},
 {"RoleName":"vendor","RoleId":"AROAEXAMPLEVENDOR001","Arn":"arn:aws:iam::444455556666:role/vendor","AttachedManagedPolicies":[],"InstanceProfileList":[],"RolePolicyList":[],
  "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::777788889999:root"},"Action":"sts:AssumeRole"}]}}],
"Policies":[]}`

	awsFileFunctions = `{"Functions":[{"FunctionName":"report","FunctionArn":"arn:aws:lambda:eu-west-1:111122223333:function:report","Role":"arn:aws:iam::111122223333:role/service/report",
 "State":"Active","Environment":{"Variables":{"DB_PASSWORD":"FAKE-SECRET-MARKER"}}}]}`

	awsFileInstances = `{"Reservations":[{"OwnerId":"111122223333","Instances":[{"InstanceId":"i-0example0000001","State":{"Name":"running"},"UserData":"FAKE-SECRET-MARKER",
 "IamInstanceProfile":{"Arn":"arn:aws:iam::111122223333:instance-profile/legacy"},"MetadataOptions":{"HttpTokens":"optional","HttpEndpoint":"enabled","HttpPutResponseHopLimit":1},
 "Placement":{"AvailabilityZone":"eu-west-1a"}}]}]}`

	awsFileGuard = `{"Policy":{"PolicySummary":{"Id":"p-example01","Name":"no-access-keys","Description":"FAKE-SECRET-MARKER","Type":"SERVICE_CONTROL_POLICY","AwsManaged":false},
 "Content":"{\"Version\":\"2012-10-17\",\"Statement\":{\"Effect\":\"Deny\",\"Action\":\"iam:CreateAccessKey\",\"Resource\":\"*\"}}"}}`
)

func awsFiles(t testing.TB) *Collector {
	guards := func(more string) string {
		return `{"Policies":[{"Id":"p-FullAWSAccess","Name":"FullAWSAccess","Type":"SERVICE_CONTROL_POLICY","AwsManaged":true}` + more + `]}`
	}
	simulated := func(action, resource, decision string) string {
		return `{"EvaluationResults":[{"EvalActionName":"` + action + `","EvalResourceName":"` + resource + `","EvalDecision":"` + decision + `","MatchedStatements":[],"MissingContextValues":[]}]}`
	}
	return collect(t,
		export{Origin{Name: "home.json"}, awsFileHome},
		export{Origin{Name: "other.json"}, awsFileOther},
		export{Origin{Name: "functions.json"}, awsFileFunctions},
		export{Origin{Name: "instances.json"}, awsFileInstances},
		export{Origin{Name: "organization.json"}, `{"Organization":{"Id":"o-corpexample","MasterAccountId":"999988887777","MasterAccountEmail":"FAKE-SECRET-MARKER","FeatureSet":"ALL"}}`},
		export{Origin{Name: "roots.json"}, `{"Roots":[{"Id":"r-corp","Arn":"arn:aws:organizations::999988887777:root/o-corpexample/r-corp","Name":"Root","PolicyTypes":[{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"}]}]}`},
		export{Origin{Name: "parent-home.json", Subject: awsHome}, `{"Parents":[{"Id":"r-corp","Type":"ROOT"}]}`},
		export{Origin{Name: "parent-other.json", Subject: awsOther}, `{"Parents":[{"Id":"ou-corp-00000001","Type":"ORGANIZATIONAL_UNIT"}]}`},
		export{Origin{Name: "parent-unit.json", Subject: "ou-corp-00000001"}, `{"Parents":[{"Id":"r-corp","Type":"ROOT"}]}`},
		export{Origin{Name: "guard.json"}, awsFileGuard},
		export{Origin{Name: "guards-root.json", Subject: "r-corp"}, guards("")},
		export{Origin{Name: "guards-home.json", Subject: awsHome}, guards("")},
		export{Origin{Name: "guards-other.json", Subject: awsOther}, guards("")},
		export{Origin{Name: "guards-unit.json", Subject: "ou-corp-00000001"}, guards(`,{"Id":"p-example01","Name":"no-access-keys","Type":"SERVICE_CONTROL_POLICY","AwsManaged":false}`)},
		export{Origin{Name: "simulation-gina.json", Subject: awsARN("user/staff/gina")}, simulated("iam:CreateAccessKey", awsARN("user/boss"), "allowed")},
		export{Origin{Name: "simulation-henry.json", Subject: awsARN("user/staff/henry")}, simulated("iam:CreateAccessKey", awsARN("user/boss"), "explicitDeny")},
		export{Origin{Name: "caller.json"}, `{"UserId":"AIDAEXAMPLEDANA00001","Account":"111122223333","Arn":"arn:aws:iam::111122223333:user/staff/dana"}`},
	)
}

// The files together give what no single one of them shows.
func TestAWSExports(t *testing.T) {
	const (
		other    = "arn:aws:iam::444455556666:"
		function = "arn:aws:lambda:eu-west-1:111122223333:function:report"
		instance = "arn:aws:ec2:eu-west-1:111122223333:instance/i-0example0000001"
		create   = "iam:PassRole + lambda:CreateFunction"
	)
	g := graphOf(t, awsFiles(t))
	user := func(name string) string { return awsARN("user/staff/" + name) }

	// A developer reaches the other account over six edges.
	for _, e := range [][3]string{
		{user("dana"), awsBelongs.name, awsARN("group/developers")},
		{awsARN("group/developers"), "sts:AssumeRole", awsARN("role/build")},
		{awsARN("role/build"), "lambda:UpdateFunctionCode", function},
		{function, awsRuns.name, awsARN("role/service/report")},
		{awsARN("role/service/report"), "sts:AssumeRole", other + "role/deploy"},
		{other + "role/deploy", "iam:PutRolePolicy", awsAdminID(awsOther)},
	} {
		awsWant(t, g, e[0], e[1], e[2], awsStatic)
	}
	if !reaches(g, user("dana"), awsAdminID(awsOther)) || reaches(g, user("dana"), awsControl) {
		t.Error("a developer reaches the administrator of the other account, and not the one of the own")
	}

	// What takes a way away.
	for _, b := range []struct{ from, name, to, by string }{
		{user("erin"), "iam:PutUserPolicy", awsControl, "permissions boundary arn:aws:iam::111122223333:policy/cap does not allow iam:PutUserPolicy"},
		{user("frank"), create, awsARN("role/service/fn-admin"),
			`inline policy functions of user frank, statement "NotTheAdministrator": Deny iam:PassRole on arn:aws:iam::111122223333:role/service/fn-admin`},
		{other + "user/otto", "iam:CreateAccessKey", other + "user/root-like", "organization policy no-access-keys, statement 1: Deny iam:CreateAccessKey on *"},
		{user("henry"), "iam:CreateAccessKey", awsARN("user/boss"), "policy simulation: explicitDeny for iam:CreateAccessKey on arn:aws:iam::111122223333:user/boss"},
	} {
		awsWant(t, g, b.from, b.name, b.to, "")
		if by := blockedBy(g, b.from, b.name, b.to); by != b.by {
			t.Errorf("%s [%s] %s is blocked by %q, want %q", b.from, b.name, b.to, by, b.by)
		}
	}
	for _, from := range []string{user("erin"), other + "user/otto"} {
		if reaches(g, from, awsControl) || reaches(g, from, awsAdminID(awsOther)) {
			t.Errorf("%s reaches an administrator", from)
		}
	}
	awsWant(t, g, user("frank"), create, awsARN("role/service/report"), awsStatic) // the deny is about one role
	// The policy of the organization takes one right from this user, who can still give himself any other.
	awsWant(t, g, other+"user/root-like", awsLiteral.name, awsAdminID(awsOther), "")
	awsWant(t, g, other+"user/root-like", "iam:PutUserPolicy", awsAdminID(awsOther), awsStatic)
	awsWant(t, g, awsARN("user/boss"), awsLiteral.name, awsControl, awsStatic)

	// What stays open, and what the simulator has confirmed.
	awsWant(t, g, awsARN("group/operators"), "sts:AssumeRole", awsARN("role/emergency"), awsConditional)
	if by := awsGrounds(g, awsARN("group/operators"), "sts:AssumeRole", awsARN("role/emergency")); !strings.Contains(by, "the trust policy demands Bool aws:MultiFactorAuthPresent = true") {
		t.Errorf("the open condition is not named: %q", by)
	}
	awsWant(t, g, user("gina"), "iam:CreateAccessKey", awsARN("user/boss"), awsConfirmed)

	awsWant(t, g, instance, awsRuns.name, awsARN("role/service/fn-admin"), awsStatic)
	for _, x := range []struct {
		what *exposure
		want []string
	}{
		{&exposedAWSMetadata, []string{"i-0example0000001"}},
		{&exposedAWSToken, []string{"role pipeline of account 111122223333 trusts token.actions.githubusercontent.com"}},
		{&exposedAWSThird, []string{"role vendor of account 444455556666 trusts account 777788889999"}},
		{&exposedAWSTrust, nil}, {&exposedAWSStale, nil}, {&exposedAWSPass, nil}, {&exposedAWSGuards, nil},
	} {
		if got := awsExposed(g, x.what); !slices.Equal(got, x.want) {
			t.Errorf("%s: %q", x.what.title, got)
		}
	}
	if !g.nodes[g.index[user("dana")]].caller {
		t.Error("dana made the exports")
	}
	if !slices.Equal(g.notes, []string{noteAWSSessions}) { // everything else was exported
		t.Errorf("notes: %q", g.notes)
	}
	if strings.Contains(strings.Join(edgeList(g), "\n"), marker) {
		t.Error("a secret is in the graph")
	}
}
