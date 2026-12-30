package cloudgraph

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	awsHomeARN = "arn:aws:iam::111122223333:"
	awsDana    = awsHomeARN + "user/staff/dana"
	awsFnAdmin = awsHomeARN + "role/service/fn-admin"
	awsBase    = awsHomeARN + "policy/dev-base"

	awsFullAccess = `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`
)

const awsDetails = `{
"UserDetailList":[{"Path":"/staff/","UserName":"dana","UserId":"AIDAEXAMPLEDANA00001","Arn":"arn:aws:iam::111122223333:user/staff/dana",
  "CreateDate":"2024-02-03T08:00:00+00:00","UserPolicyList":[{"PolicyName":"deploy","PolicyDocument":{"Version":"2012-10-17","Statement":
  {"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction"],"Resource":"*"}}}],
  "GroupList":["developers"],"AttachedManagedPolicies":[],"Tags":[{"Key":"note","Value":"FAKE-SECRET-MARKER"}],
  "PermissionsBoundary":{"PermissionsBoundaryType":"Policy","PermissionsBoundaryArn":"arn:aws:iam::111122223333:policy/dev-boundary"}}],
"GroupDetailList":[{"Path":"/","GroupName":"developers","GroupId":"AGPAEXAMPLEDEV000001","Arn":"arn:aws:iam::111122223333:group/developers",
  "GroupPolicyList":[{"PolicyName":"look","PolicyDocument":{"Statement":[]}}],
  "AttachedManagedPolicies":[{"PolicyName":"dev-base","PolicyArn":"arn:aws:iam::111122223333:policy/dev-base"}]}],
"RoleDetailList":[{"Path":"/service/","RoleName":"fn-admin","RoleId":"AROAEXAMPLEFNADM0001","Arn":"arn:aws:iam::111122223333:role/service/fn-admin",
  "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":["lambda.amazonaws.com","ec2.amazonaws.com"]},"Action":"sts:AssumeRole"}]},
  "InstanceProfileList":[{"InstanceProfileName":"fn","Arn":"arn:aws:iam::111122223333:instance-profile/fn","Roles":[{"RoleName":"fn-admin","Arn":"arn:aws:iam::111122223333:role/service/fn-admin"}]}],
  "RolePolicyList":[{"PolicyName":"logs","PolicyDocument":{"Statement":[{"Effect":"Deny","NotAction":"logs:*","NotResource":"*"}]}}],
  "AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}],"RoleLastUsed":{}}],
"Policies":[{"PolicyName":"dev-base","PolicyId":"ANPAEXAMPLEBASE00001","Arn":"arn:aws:iam::111122223333:policy/dev-base","DefaultVersionId":"v2","AttachmentCount":1,
  "Description":"FAKE-SECRET-MARKER","PolicyVersionList":[
  {"VersionId":"v2","IsDefaultVersion":true,"Document":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:Get*","Resource":"*"}]}},
  {"VersionId":"v1","IsDefaultVersion":false,"Document":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}}]}]}`

const awsSimulation = `{"EvaluationResults":[{"EvalActionName":"iam:PassRole","EvalResourceName":"arn:${Partition}:iam::${Account}:role/${RoleNameWithPath}","EvalDecision":"implicitDeny",
  "MatchedStatements":[],"MissingContextValues":["iam:PassedToService"],"PermissionsBoundaryDecisionDetail":{"AllowedByPermissionsBoundary":true},
  "ResourceSpecificResults":[
  {"EvalResourceName":"arn:aws:iam::111122223333:role/a","EvalResourceDecision":"allowed","MatchedStatements":[{"SourcePolicyId":"deploy"}],"MissingContextValues":[]},
  {"EvalResourceName":"arn:aws:iam::111122223333:role/b","EvalResourceDecision":"implicitDeny","MissingContextValues":["iam:PassedToService"]}]}]}`

const awsReservations = `{"Reservations":[{"ReservationId":"r-0example","OwnerId":"111122223333","Instances":[{"InstanceId":"i-0example0000001","State":{"Code":16,"Name":"running"},
  "IamInstanceProfile":{"Arn":"arn:aws:iam::111122223333:instance-profile/web-profile"},"UserData":"FAKE-SECRET-MARKER",
  "MetadataOptions":{"State":"applied","HttpTokens":"optional","HttpPutResponseHopLimit":2,"HttpEndpoint":"enabled"},
  "Placement":{"AvailabilityZone":"eu-west-1a"},"Tags":[{"Key":"env","Value":"FAKE-SECRET-MARKER"}]},
  {"InstanceId":"i-0example0000002","State":{"Name":"stopped"},"MetadataOptions":{"HttpTokens":"required","HttpEndpoint":"disabled"},"Placement":{"AvailabilityZone":"us-west-2-lax-1a"}}]}]}`

const awsPipeline = `{"objects":[{"id":"Default","name":"Default","role":"PipelineRole","resourceRole":"PipelineResourceRole","schedule":{"ref":"S"}},
  {"id":"Db","type":"MySqlDatabase","*password":"FAKE-SECRET-MARKER","command":"FAKE-SECRET-MARKER"}],"parameters":[{"id":"myP","default":"FAKE-SECRET-MARKER"}],"values":{"myP":"FAKE-SECRET-MARKER"}}`

// awsWorkloadExports have the type and the one role of what they describe.
var awsWorkloadExports = []struct {
	arn, name, state, role string
	Origin
	data string
}{
	{arn: "arn:aws:lambda:eu-west-1:111122223333:function:report", name: "report", state: "active", role: awsFnAdmin,
		data: `{"Functions":[{"FunctionName":"report","FunctionArn":"arn:aws:lambda:eu-west-1:111122223333:function:report","Role":"arn:aws:iam::111122223333:role/service/fn-admin","State":"Active",
		"Description":"FAKE-SECRET-MARKER","Environment":{"Variables":{"DB_PASSWORD":"FAKE-SECRET-MARKER"},"Error":{"Message":"FAKE-SECRET-MARKER"}},"ImageConfigResponse":{"ImageConfig":{"Command":["FAKE-SECRET-MARKER"]}}}]}`},
	{arn: "arn:aws:lambda:eu-west-1:111122223333:function:one", name: "one", role: awsHomeARN + "role/one",
		data: `{"Configuration":{"FunctionName":"one","FunctionArn":"arn:aws:lambda:eu-west-1:111122223333:function:one","Role":"arn:aws:iam::111122223333:role/one"},"Code":{"Location":"https://corp.example/?FAKE-SECRET-MARKER"}}`},
	{arn: "arn:aws:ecs:eu-west-1:111122223333:task-definition/api:3", name: "api", state: "active", role: awsHomeARN + "role/api-task",
		data: `{"taskDefinition":{"taskDefinitionArn":"arn:aws:ecs:eu-west-1:111122223333:task-definition/api:3","family":"api","revision":3,"status":"ACTIVE",
		"taskRoleArn":"arn:aws:iam::111122223333:role/api-task","executionRoleArn":"arn:aws:iam::111122223333:role/ecs-exec","containerDefinitions":[{"name":"api",
		"environment":[{"name":"TOKEN","value":"FAKE-SECRET-MARKER"}],"command":["run","--key=FAKE-SECRET-MARKER"],"logConfiguration":{"options":{"splunk-token":"FAKE-SECRET-MARKER"}}}]},"tags":[]}`},
	{arn: "arn:aws:glue:eu-west-1:111122223333:job/nightly", name: "nightly", role: "glue-etl", Origin: Origin{Subject: "arn:aws:glue:eu-west-1:111122223333:catalog"},
		data: `{"Jobs":[{"Name":"nightly","Role":"glue-etl","DefaultArguments":{"--db_password":"FAKE-SECRET-MARKER"},"SourceControlDetails":{"AuthToken":"FAKE-SECRET-MARKER"},"CreatedOn":1706947200.0}]}`},
	{arn: "arn:aws:glue::111122223333:devEndpoint/dev", name: "dev", state: "ready", role: awsHomeARN + "role/dev",
		data: `{"DevEndpoints":[{"EndpointName":"dev","RoleArn":"arn:aws:iam::111122223333:role/dev","Status":"READY","PublicKey":"FAKE-SECRET-MARKER","Arguments":{"x":"FAKE-SECRET-MARKER"}}]}`},
	{arn: "arn:aws:cloudformation:eu-west-1:111122223333:stack/base/00000000-0000-0000-0000-000000000001", name: "base", state: "update_complete", role: awsHomeARN + "role/cfn-admin",
		data: `{"Stacks":[{"StackId":"arn:aws:cloudformation:eu-west-1:111122223333:stack/base/00000000-0000-0000-0000-000000000001","StackName":"base","StackStatus":"UPDATE_COMPLETE",
		"RoleARN":"arn:aws:iam::111122223333:role/cfn-admin","Parameters":[{"ParameterKey":"Pw","ParameterValue":"FAKE-SECRET-MARKER","ResolvedValue":"FAKE-SECRET-MARKER"}],"Outputs":[{"OutputKey":"Key","OutputValue":"FAKE-SECRET-MARKER"}]}]}`},
	{arn: "arn:aws:codebuild:eu-west-1:111122223333:project/build", name: "build", role: awsHomeARN + "role/cb",
		data: `{"projects":[{"name":"build","arn":"arn:aws:codebuild:eu-west-1:111122223333:project/build","serviceRole":"arn:aws:iam::111122223333:role/cb",
		"source":{"location":"https://user:FAKE-SECRET-MARKER@git.corp.example/x.git","buildspec":"env: FAKE-SECRET-MARKER"},
		"environment":{"environmentVariables":[{"name":"T","value":"FAKE-SECRET-MARKER"}]},"webhook":{"secret":"FAKE-SECRET-MARKER"}}],"projectsNotFound":[]}`},
	{arn: "arn:aws:sagemaker:eu-west-1:111122223333:notebook-instance/lab", name: "lab", state: "inservice", role: awsHomeARN + "role/sm-exec",
		data: `{"NotebookInstanceArn":"arn:aws:sagemaker:eu-west-1:111122223333:notebook-instance/lab","NotebookInstanceName":"lab","NotebookInstanceStatus":"InService","RoleArn":"arn:aws:iam::111122223333:role/sm-exec","Url":"FAKE-SECRET-MARKER"}`},
	{arn: "arn:aws:sagemaker:eu-west-1:111122223333:training-job/fit", name: "fit", state: "completed", role: awsHomeARN + "role/sm-exec",
		data: `{"TrainingJobArn":"arn:aws:sagemaker:eu-west-1:111122223333:training-job/fit","TrainingJobName":"fit","TrainingJobStatus":"Completed","RoleArn":"arn:aws:iam::111122223333:role/sm-exec","HyperParameters":{"x":"FAKE-SECRET-MARKER"},"Environment":{"x":"FAKE-SECRET-MARKER"}}`},
	{arn: "arn:aws:sagemaker:eu-west-1:111122223333:processing-job/prep", name: "prep", state: "failed", role: awsHomeARN + "role/sm-exec",
		data: `{"ProcessingJobArn":"arn:aws:sagemaker:eu-west-1:111122223333:processing-job/prep","ProcessingJobName":"prep","ProcessingJobStatus":"Failed","RoleArn":"arn:aws:iam::111122223333:role/sm-exec","AppSpecification":{"ContainerArguments":["FAKE-SECRET-MARKER"]}}`},
	{arn: "arn:aws:sagemaker:eu-west-1:111122223333:model/m", name: "m", role: awsHomeARN + "role/sm-exec",
		data: `{"ModelArn":"arn:aws:sagemaker:eu-west-1:111122223333:model/m","ModelName":"m","ExecutionRoleArn":"arn:aws:iam::111122223333:role/sm-exec","PrimaryContainer":{"Environment":{"x":"FAKE-SECRET-MARKER"}}}`},
	{arn: "arn:aws:sagemaker:eu-west-1:111122223333:domain/d-1", name: "studio", state: "inservice", role: awsHomeARN + "role/sm-user",
		data: `{"DomainArn":"arn:aws:sagemaker:eu-west-1:111122223333:domain/d-1","DomainName":"studio","Status":"InService","DefaultUserSettings":{"ExecutionRole":"arn:aws:iam::111122223333:role/sm-user"},"DefaultSpaceSettings":{"ExecutionRole":"arn:aws:iam::111122223333:role/sm-user"}}`},
	{arn: "arn:aws:sagemaker:eu-west-1:111122223333:user-profile/d-1/dana", name: "dana", role: awsHomeARN + "role/sm-dana",
		data: `{"UserProfileArn":"arn:aws:sagemaker:eu-west-1:111122223333:user-profile/d-1/dana","UserProfileName":"dana","UserSettings":{"ExecutionRole":"arn:aws:iam::111122223333:role/sm-dana"}}`},
	{arn: "arn:aws:apprunner:eu-west-1:111122223333:service/web/0123", name: "web", state: "running", role: awsHomeARN + "role/web",
		data: `{"Service":{"ServiceArn":"arn:aws:apprunner:eu-west-1:111122223333:service/web/0123","ServiceName":"web","Status":"RUNNING","InstanceConfiguration":{"InstanceRoleArn":"arn:aws:iam::111122223333:role/web"},
		"SourceConfiguration":{"ImageRepository":{"ImageConfiguration":{"RuntimeEnvironmentVariables":{"x":"FAKE-SECRET-MARKER"}}}}}}`},
	{arn: "arn:aws:states:eu-west-1:111122223333:stateMachine:flow", name: "flow", state: "active", role: awsHomeARN + "role/flow",
		data: `{"stateMachineArn":"arn:aws:states:eu-west-1:111122223333:stateMachine:flow","name":"flow","status":"ACTIVE","roleArn":"arn:aws:iam::111122223333:role/flow","definition":"{\"x\":\"FAKE-SECRET-MARKER\"}"}`},
	{arn: "arn:aws:batch:eu-west-1:111122223333:job-definition/a:1", name: "a", state: "active", role: awsHomeARN + "role/batch",
		data: `{"jobDefinitions":[{"jobDefinitionName":"a","jobDefinitionArn":"arn:aws:batch:eu-west-1:111122223333:job-definition/a:1","status":"ACTIVE","parameters":{"x":"FAKE-SECRET-MARKER"},
		"containerProperties":{"command":["FAKE-SECRET-MARKER"],"jobRoleArn":"arn:aws:iam::111122223333:role/batch","executionRoleArn":"arn:aws:iam::111122223333:role/ecs-exec","environment":[{"name":"x","value":"FAKE-SECRET-MARKER"}]}}]}`},
	{arn: "arn:aws:batch:eu-west-1:111122223333:job-definition/b:1", name: "b", role: awsHomeARN + "role/node",
		data: `{"jobDefinitions":[{"jobDefinitionName":"b","jobDefinitionArn":"arn:aws:batch:eu-west-1:111122223333:job-definition/b:1","nodeProperties":{"nodeRangeProperties":[{"container":{"jobRoleArn":"arn:aws:iam::111122223333:role/node"}}]}}]}`},
	{arn: "arn:aws:batch:eu-west-1:111122223333:job-definition/c:1", name: "c", role: awsHomeARN + "role/task",
		data: `{"jobDefinitions":[{"jobDefinitionName":"c","jobDefinitionArn":"arn:aws:batch:eu-west-1:111122223333:job-definition/c:1","ecsProperties":{"taskProperties":[{"taskRoleArn":"arn:aws:iam::111122223333:role/task"}]}}]}`},
}

func TestAWSDetails(t *testing.T) {
	c := collect(t, export{data: awsDetails})
	if len(c.left) != 0 {
		t.Errorf("something was left out: %v", c.left)
	}
	dana := kept[awsIdentity](t, c, kindAWSIdentity, awsDana)
	want := awsIdentity{ID: "AIDAEXAMPLEDANA00001", Groups: []string{"developers"}, Boundary: awsHomeARN + "policy/dev-boundary",
		Inline: []awsDocument{{Name: "deploy", Variables: true, Statements: []awsStatement{{Actions: []string{"iam:PassRole", "lambda:CreateFunction"}, Resources: []string{"*"}}}}}}
	if !reflect.DeepEqual(dana, want) {
		t.Errorf("user: %+v", dana)
	}
	group := kept[awsIdentity](t, c, kindAWSIdentity, awsHomeARN+"group/developers")
	if !slices.Equal(group.Attached, []string{awsBase}) || len(group.Inline) != 1 || group.Inline[0].Unreadable || group.Inline[0].Variables {
		t.Errorf("group: %+v", group)
	}
	role := kept[awsIdentity](t, c, kindAWSIdentity, awsFnAdmin)
	wantTrust := []awsStatement{{Actions: []string{"sts:AssumeRole"}, Principals: []awsPrincipal{{"Service", "lambda.amazonaws.com"}, {"Service", "ec2.amazonaws.com"}}}}
	if role.ID != "AROAEXAMPLEFNADM0001" || role.Trust == nil || !reflect.DeepEqual(role.Trust.Statements, wantTrust) {
		t.Errorf("role: %+v", role)
	}
	if !reflect.DeepEqual(role.Inline[0].Statements, []awsStatement{{Deny: true, NotActions: []string{"logs:*"}, NotResources: []string{"*"}}}) {
		t.Errorf("inline policy of the role: %+v", role.Inline)
	}
	if p := kept[awsProfile](t, c, kindAWSProfile, awsHomeARN+"instance-profile/fn"); p.Role != awsFnAdmin {
		t.Errorf("profile: %+v", p)
	}
	policy := kept[awsPolicy](t, c, kindAWSPolicy, awsBase)
	if policy.Current == nil || policy.Current.Name != "v2" || len(policy.Older) != 1 || policy.Older[0].Name != "v1" {
		t.Errorf("policy: %+v", policy)
	}
}

func TestAWSPolicyDocument(t *testing.T) {
	escaped, _ := json.Marshal(url.PathEscape(awsFullAccess))
	quoted, _ := json.Marshal(awsFullAccess)
	allowAll := []awsStatement{{Actions: []string{"*"}, Resources: []string{"*"}}}
	statement := func(s string) string { return `{"Statement":{"Effect":"Allow",` + s + `}}` }
	trust := func(p ...awsPrincipal) []awsStatement { return []awsStatement{{Principals: p}} }
	tests := []struct {
		name, data string
		bad        bool
		want       []awsStatement
	}{
		{"object", awsFullAccess, false, allowAll},
		{"percent signs", string(escaped), false, allowAll},
		{"plain string", string(quoted), false, allowAll},
		{"a plus sign stays", `"%7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Resource%22%3A%22a+b%22%7D%7D"`, false, []awsStatement{{Resources: []string{"a+b"}}}},
		{"plain string with a percent sign", `"{\"Statement\":{\"Effect\":\"Allow\",\"Resource\":\"a%2Fb\"}}"`, false, []awsStatement{{Resources: []string{"a%2Fb"}}}},
		{"sid and deny", `{"Statement":[{"Sid":"S","Effect":"Deny","NotAction":["a","b"],"NotResource":"c"}]}`, false,
			[]awsStatement{{Sid: "S", Deny: true, NotActions: []string{"a", "b"}, NotResources: []string{"c"}}}},
		{"everybody", statement(`"Principal":"*"`), false, trust(awsPrincipal{"AWS", "*"})},
		{"everybody as AWS", statement(`"Principal":{"AWS":"*"}`), false, trust(awsPrincipal{"AWS", "*"})},
		{"principals", statement(`"Principal":{"Service":"s","Federated":"f","CanonicalUser":"c","AWS":["111122223333","x"]}`), false,
			trust(awsPrincipal{"AWS", "111122223333"}, awsPrincipal{"AWS", "x"}, awsPrincipal{"CanonicalUser", "c"}, awsPrincipal{"Federated", "f"}, awsPrincipal{"Service", "s"})},
		{"not principal", statement(`"NotPrincipal":{"AWS":"x"}`), false, []awsStatement{{NotPrincipals: []awsPrincipal{{"AWS", "x"}}}}},
		{"conditions", statement(`"Condition":{"StringEquals":{"b":["1","2"],"a":"x"},"Bool":{"c":true},"NumericLessThan":{"d":3600},"StringLike":{}}`), false,
			[]awsStatement{{Conditions: []awsCondition{{Operator: "Bool", Key: "c", Values: []string{"true"}}, {Operator: "NumericLessThan", Key: "d", Values: []string{"3600"}},
				{Operator: "StringEquals", Key: "a", Values: []string{"x"}}, {Operator: "StringEquals", Key: "b", Values: []string{"1", "2"}}}}}},
		{"external id", statement(`"Condition":{"StringEquals":{"STS:externalid":"FAKE-SECRET-MARKER"}}`), false,
			[]awsStatement{{Conditions: []awsCondition{{Operator: "StringEquals", Key: "STS:externalid", Hidden: true}}}}},
		{"no statement at all", `{"Statement":[]}`, false, nil},

		{"other effect", `{"Statement":[{"Effect":"allow","Action":"*"},{"Effect":"Allow","Action":"*","Resource":"*"}]}`, true, allowAll},
		{"action of another type", statement(`"Action":{"x":1}`), true, nil},
		{"action null", statement(`"Action":null`), true, nil},
		{"principal of another type", statement(`"Principal":"x"`), true, nil},
		{"condition of another type", statement(`"Condition":"x"`), true, nil},
		{"operator of another type", statement(`"Condition":{"Bool":1}`), true, nil},
		{"condition without a value", statement(`"Condition":{"Bool":{"x":{}}}`), true, nil},
		{"no statement key", `{}`, true, nil},
		{"statement null", `{"Statement":null}`, true, nil},
		{"text", `"FAKE-SECRET-MARKER %zz"`, true, nil},
		{"number", `1`, true, nil},
	}
	for _, tt := range tests {
		doc := policyDocument("n", json.RawMessage(tt.data))
		if doc == nil || doc.Name != "n" || doc.Unreadable != tt.bad || !reflect.DeepEqual(doc.Statements, tt.want) {
			t.Errorf("%s: %+v", tt.name, doc)
		}
	}
	for _, none := range []string{"", " ", "null"} {
		if doc := policyDocument("", json.RawMessage(none)); doc != nil {
			t.Errorf("%q gives %+v", none, doc)
		}
	}
	if !policyDocument("", json.RawMessage(awsFullAccess)).Variables || policyDocument("", json.RawMessage(`{"Version":"2008-10-17","Statement":[]}`)).Variables {
		t.Error("only the version of 2012 has variables")
	}
}

func TestAWSTruncatedPage(t *testing.T) {
	c := collect(t, export{data: `{"RoleDetailList":[{"RoleName":"ci","Arn":"arn:aws:iam::111122223333:role/ci",
		"AssumeRolePolicyDocument":"%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22AWS%22%3A%22111122223333%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D"}],
		"IsTruncated":true,"Marker":"EXAMPLE"}`})
	role := kept[awsIdentity](t, c, kindAWSIdentity, awsHomeARN+"role/ci")
	if !c.Sources[0].Partial || role.Trust == nil || role.Trust.Unreadable || role.Trust.Statements[0].Principals[0].Value != "111122223333" {
		t.Errorf("%+v %+v", c.Sources, role)
	}
}

// What single exports know about one object comes together, in any order, and an export that
// lacks a part does not take it away.
func TestAWSCompletes(t *testing.T) {
	arn := awsHomeARN + "role/service/ci"
	about := Origin{Name: "x.json", Subject: arn}
	exports := []export{
		{data: `{"Role":{"RoleName":"ci","RoleId":"AROAEXAMPLECI0000001","Arn":"arn:aws:iam::111122223333:role/service/ci","Description":"FAKE-SECRET-MARKER",
			"PermissionsBoundary":{"PermissionsBoundaryArn":"arn:aws:iam::111122223333:policy/cap"}}}`},
		{Origin: about, data: `{"AttachedPolicies":[{"PolicyName":"b","PolicyArn":"arn:aws:iam::111122223333:policy/b"},{"PolicyName":"b","PolicyArn":"arn:aws:iam::111122223333:policy/b"}]}`},
		{Origin: about, data: `{"RoleName":"ci","PolicyName":"in","PolicyDocument":` + awsFullAccess + `}`},
		{Origin: about, data: awsFullAccess},
		{Origin: about, data: `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"sts:AssumeRole"}]}`},
	}
	want := awsIdentity{ID: "AROAEXAMPLECI0000001", Boundary: awsHomeARN + "policy/cap", Attached: []string{awsHomeARN + "policy/b"}}
	for i := range exports {
		order := slices.Concat(exports[i:], exports[:i], exports[i:i+1]) // one of them twice
		got := kept[awsIdentity](t, collect(t, order...), kindAWSIdentity, arn)
		var names []string
		for _, doc := range got.Inline {
			names = append(names, doc.Name)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"in", "x.json"}) || got.Trust == nil || got.Trust.Statements[0].Principals[0].Value != "444455556666" {
			t.Errorf("order %d: policies %v, trust %+v", i, names, got.Trust)
		}
		got.Inline, got.Trust = nil, nil
		if !reflect.DeepEqual(got, want) {
			t.Errorf("order %d: %+v", i, got)
		}
	}

	// The authorization details know all lists, so what they have replaces them.
	c := collect(t, append(exports, export{data: `{"RoleDetailList":[{"RoleName":"ci","Arn":"arn:aws:iam::111122223333:role/service/ci","RolePolicyList":[],"AttachedManagedPolicies":[]}]}`})...)
	if got := kept[awsIdentity](t, c, kindAWSIdentity, arn); got.Inline != nil || got.Attached != nil || got.Trust == nil || got.Boundary == "" {
		t.Errorf("after the details: %+v", got)
	}

	// Several documents in one file are several policies.
	c = collect(t, export{Origin: about, data: awsFullAccess + awsFullAccess})
	if got := kept[awsIdentity](t, c, kindAWSIdentity, arn); len(got.Inline) != 2 {
		t.Errorf("two documents: %+v", got.Inline)
	}
	// A policy without its text exists all the same.
	c = collect(t, export{Origin: about, data: `{"PolicyName":"in","PolicyDocument":null}`})
	if got := kept[awsIdentity](t, c, kindAWSIdentity, arn); len(got.Inline) != 1 || !got.Inline[0].Unreadable {
		t.Errorf("no text: %+v", got.Inline)
	}
}

func TestAWSUser(t *testing.T) {
	c := collect(t, export{data: awsDetails},
		export{data: `{"User":{"UserName":"dana","UserId":"AIDAEXAMPLEDANA00001","Arn":"arn:aws:iam::111122223333:user/staff/dana"}}`})
	if got := kept[awsIdentity](t, c, kindAWSIdentity, awsDana); len(got.Groups) != 1 || len(got.Inline) != 1 || got.Boundary == "" {
		t.Errorf("the short form took something away: %+v", got)
	}
}

func TestAWSPolicyVersions(t *testing.T) {
	version := func(id, isDefault string) export {
		return export{Origin{Subject: awsBase}, `{"PolicyVersion":{"VersionId":"` + id + `","IsDefaultVersion":` + isDefault + `,"Document":` + awsFullAccess + `}}`}
	}
	c := collect(t, version("v1", "true"), version("v2", "false"), version("v3", "true"), version("v2", "false"), version("v3", "true"))
	p := kept[awsPolicy](t, c, kindAWSPolicy, awsBase)
	var older []string
	for _, doc := range p.Older {
		older = append(older, doc.Name)
	}
	if p.Current == nil || p.Current.Name != "v3" || !slices.Equal(older, []string{"v1", "v2"}) {
		t.Errorf("%+v", p)
	}

	// Without DefaultVersionId the flag tells, and an export without documents keeps the known ones.
	c = collect(t,
		export{data: `[{"PolicyName":"p","Arn":"arn:aws:iam::111122223333:policy/p","PolicyVersionList":[{"VersionId":"v1","Document":` + awsFullAccess + `},{"VersionId":"v2","IsDefaultVersion":true,"Document":` + awsFullAccess + `}]}]`},
		export{data: `{"Policies":[{"PolicyName":"p","Arn":"arn:aws:iam::111122223333:policy/p","PolicyVersionList":[{"VersionId":"v2","IsDefaultVersion":true}]}]}`})
	if p := kept[awsPolicy](t, c, kindAWSPolicy, awsHomeARN+"policy/p"); p.Current == nil || p.Current.Name != "v2" || len(p.Older) != 1 {
		t.Errorf("%+v", p)
	}
}

func TestAWSPolicyEntities(t *testing.T) {
	entities := `{"PolicyGroups":[],"PolicyUsers":[{"UserName":"dana","UserId":"AIDAEXAMPLEDANA00001"}],"PolicyRoles":[{"RoleName":"fn-admin","RoleId":"AROAEXAMPLEOTHER0001"}]}`
	other := strings.ReplaceAll(strings.ReplaceAll(awsDetails, "111122223333", "444455556666"), "AIDAEXAMPLEDANA00001", "AIDAEXAMPLEDANA00002")
	has := func(c *Collector, arn, policy string) bool {
		return slices.Contains(kept[awsIdentity](t, c, kindAWSIdentity, arn).Attached, policy)
	}
	mine := awsHomeARN + "policy/x"
	c := collect(t, export{data: awsDetails}, export{data: other}, export{Origin{Subject: mine}, entities})
	if !has(c, awsDana, mine) || !has(c, awsFnAdmin, mine) || has(c, strings.Replace(awsDana, "111122223333", "444455556666", 1), mine) || c.Sources[2].Hint != "" {
		t.Errorf("a policy of the account: %+v", c.Sources[2])
	}
	// A policy of AWS does not say in which account, so the unique ID has to fit.
	const managed = "arn:aws:iam::aws:policy/ReadOnlyAccess"
	c = collect(t, export{data: awsDetails}, export{data: other}, export{Origin{Subject: managed}, entities})
	if !has(c, awsDana, managed) || has(c, awsFnAdmin, managed) || has(c, strings.Replace(awsDana, "111122223333", "444455556666", 1), managed) || c.Sources[2].Hint != hintEntities {
		t.Errorf("a policy of AWS: %+v", c.Sources[2])
	}
}

func TestAWSOrganization(t *testing.T) {
	const scp = `{"Policy":{"PolicySummary":{"Id":"p-example01","Name":"deny-iam-users","Description":"FAKE-SECRET-MARKER","Type":"SERVICE_CONTROL_POLICY","AwsManaged":false},
		"Content":"{\"Version\":\"2012-10-17\",\"Statement\":{\"Effect\":\"Deny\",\"Action\":\"iam:CreateAccessKey\",\"Resource\":\"*\"}}"}}`
	list := func(id, kind, rest string) string {
		return `{"Policies":[{"Id":"` + id + `","Name":"n","Description":"FAKE-SECRET-MARKER","Type":"` + kind + `","AwsManaged":true}]` + rest + `}`
	}
	const account, ou, root, org = "111122223333", "ou-exam-00000001", "r-exam", "o-corpexample"
	c := collect(t,
		export{data: scp},
		export{data: list("p-example01", "SERVICE_CONTROL_POLICY", "")},
		export{Origin{Subject: account}, list("p-FullAWSAccess", "SERVICE_CONTROL_POLICY", "")},
		export{Origin{Subject: "p-example01"}, `{"Targets":[{"TargetId":"111122223333","Name":"FAKE-SECRET-MARKER","Type":"ACCOUNT"},{"TargetId":"ou-exam-00000001","Type":"ORGANIZATIONAL_UNIT"}]}`},
		export{Origin{Subject: root}, list("p-r", "RESOURCE_CONTROL_POLICY", "")},
		export{Origin{Subject: account}, `{"Parents":[{"Id":"ou-exam-00000001","Type":"ORGANIZATIONAL_UNIT"}]}`},
		export{Origin{Subject: root}, `{"OrganizationalUnits":[{"Id":"ou-exam-00000001","Arn":"arn:aws:organizations::999988887777:ou/o-corpexample/ou-exam-00000001","Name":"x"}]}`},
		export{data: `{"Accounts":[{"Id":"999988887777","Arn":"arn:aws:organizations::999988887777:account/o-corpexample/999988887777","Email":"FAKE-SECRET-MARKER"},
			{"Id":"111122223333","Arn":"arn:aws:organizations::999988887777:account/o-corpexample/111122223333"}]}`},
		export{data: `{"Roots":[{"Id":"r-exam","Arn":"arn:aws:organizations::999988887777:root/o-corpexample/r-exam","PolicyTypes":[]}]}`},
		export{Origin{Name: "own.json", Subject: "444455556666"}, awsFullAccess},
	)
	if g := kept[awsGuard](t, c, kindAWSGuard, "p-example01"); g.Resource || g.Document == nil || !g.Document.Statements[0].Deny {
		t.Errorf("the summary took the document away: %+v", g)
	}
	if g := kept[awsGuard](t, c, kindAWSGuard, "p-r"); !g.Resource || g.Document != nil {
		t.Errorf("resource control policy: %+v", g)
	}
	if g := kept[awsGuard](t, c, kindAWSGuard, "444455556666/own.json"); g.Name != "own.json" || g.Document == nil {
		t.Errorf("bare document: %+v", g)
	}
	if c.Sources[1].Hint != hintTarget || c.Sources[2].Hint != "" {
		t.Errorf("hints: %+v", c.Sources)
	}
	want := map[string]awsUnit{
		account:        {Kind: "account", Parent: ou, Guards: []string{"p-FullAWSAccess", "p-example01"}, Listed: true, Org: org},
		ou:             {Kind: "ou", Parent: root, Guards: []string{"p-example01"}, Org: org},
		root:           {Kind: "root", Guards: []string{"p-r"}, Org: org},
		"999988887777": {Kind: "account", Management: true, Org: org},
		"444455556666": {Kind: "account", Guards: []string{"444455556666/own.json"}},
	}
	if got := load[awsUnit](c, kindAWSUnit); !reflect.DeepEqual(got, want) {
		t.Errorf("units: %+v", got)
	}

	c = collect(t, export{data: `{"Organization":{"Id":"o-corpexample","MasterAccountId":"012345678901","MasterAccountEmail":"FAKE-SECRET-MARKER"}}`},
		export{Origin{Subject: account}, `{"NextToken":"x",` + list("p-a", "SERVICE_CONTROL_POLICY", "")[1:]})
	if u := kept[awsUnit](t, c, kindAWSUnit, "012345678901"); !u.Management {
		t.Errorf("management account: %+v", u)
	}
	if u := kept[awsUnit](t, c, kindAWSUnit, account); u.Listed {
		t.Errorf("one page is not the whole list: %+v", u)
	}
}

func TestAWSReadSimulation(t *testing.T) {
	one := func(action, rest string) string {
		return `{"EvaluationResults":[{"EvalActionName":"` + action + `",` + rest + `}]}`
	}
	about := Origin{Subject: awsDana}
	c := collect(t,
		export{about, awsSimulation},
		export{about, one("a:Old", `"EvalResourceName":"arn:aws:s3:::corp-example/*","EvalDecision":"explicitDeny"`)},
		export{about, one("a:Form", `"EvalResourceName":"arn:${Partition}:s3:::${BucketName}","EvalDecision":"allowed"`)},
		export{about, one("a:None", `"EvalDecision":"allowed"`)},
		export{about, one("a:Org", `"EvalDecision":"allowed","OrganizationsDecisionDetail":{"AllowedByOrganizations":false}`)},
		export{about, one("a:Cap", `"EvalDecision":"allowed","PermissionsBoundaryDecisionDetail":{"AllowedByPermissionsBoundary":false}`)},
		export{about, one("a:Some", `"EvalDecision":"implicitDeny","OrganizationsDecisionDetail":{"AllowedByOrganizations":false},
			"ResourceSpecificResults":[{"EvalResourceName":"r1","EvalResourceDecision":"allowed"},{"EvalResourceName":"r2","EvalResourceDecision":"explicitDeny"}]`)},
	)
	got := map[string]string{}
	for _, d := range load[awsDecision](c, kindAWSDecision) {
		if d.Principal != awsDana {
			t.Errorf("principal: %+v", d)
		}
		got[d.Action+" "+d.Resource] = strings.Join(append([]string{d.Decision}, d.Missing...), " ")
	}
	want := map[string]string{
		"iam:PassRole " + awsHomeARN + "role/a": "allowed",
		"iam:PassRole " + awsHomeARN + "role/b": "implicitDeny iam:PassedToService",
		"a:Old arn:aws:s3:::corp-example/*":     "explicitDeny",
		"a:Form *":                              "allowed",
		"a:None *":                              "allowed",
		"a:Org *":                               "implicitDeny",
		"a:Cap *":                               "implicitDeny",
		"a:Some r2":                             "explicitDeny",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
	kept[awsDecision](t, c, kindAWSDecision, awsDana+" a:None *")
}

func TestAWSIssuers(t *testing.T) {
	const arn = awsHomeARN + "oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"
	one := export{Origin{Subject: arn}, `{"Url":"https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE","ClientIDList":["sts.amazonaws.com"],"ThumbprintList":["FAKE-SECRET-MARKER"]}`}
	list := export{data: `{"OpenIDConnectProviderList":[{"Arn":"` + arn + `"}]}`}
	want := awsIssuer{URL: "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE", Audiences: []string{"sts.amazonaws.com"}}
	for _, exports := range [][]export{{one, list}, {list, one}} {
		if got := kept[awsIssuer](t, collect(t, exports...), kindAWSIssuer, arn); !reflect.DeepEqual(got, want) {
			t.Errorf("%+v", got)
		}
	}
	c := collect(t, list, export{Origin{Subject: arn + "2"}, `{"Url":"x","ThumbprintList":[]}`})
	if got := kept[awsIssuer](t, c, kindAWSIssuer, arn); got.URL != want.URL || got.Audiences != nil {
		t.Errorf("only the list: %+v", got)
	}
}

func TestAWSProfilesAndCaller(t *testing.T) {
	profile := `{"InstanceProfileName":"web","Arn":"arn:aws:iam::111122223333:instance-profile/web","Roles":[{"RoleName":"web-role","Arn":"arn:aws:iam::111122223333:role/web-role"}]}`
	const arn = awsHomeARN + "instance-profile/web"
	for _, data := range []string{`{"InstanceProfiles":[` + profile + `]}`, `{"InstanceProfile":` + profile + `}`, `[` + profile + `]`} {
		c := collect(t, export{data: data}, export{data: `{"InstanceProfiles":[{"InstanceProfileName":"web","Arn":"` + arn + `","Roles":[]}]}`})
		if got := kept[awsProfile](t, c, kindAWSProfile, arn); got.Role != awsHomeARN+"role/web-role" {
			t.Errorf("%+v", got)
		}
	}
	c := collect(t, export{data: `{"UserId":"AROAEXAMPLE:me","Account":"012345678901","Arn":"arn:aws:sts::012345678901:assumed-role/ops/me"}`})
	kept[struct{}](t, c, kindCaller, "aws arn:aws:sts::012345678901:assumed-role/ops/me")
}

func TestAWSInstances(t *testing.T) {
	c := collect(t, export{data: awsReservations},
		export{data: `{"Reservations":[{"Instances":[{"InstanceId":"i-3","IamInstanceProfile":{"Arn":"arn:aws-cn:iam::444455556666:instance-profile/x"},"Placement":{"AvailabilityZone":"cn-north-1b"}}]},
			{"OwnerId":"444455556666","Instances":[{"InstanceId":"i-4","Placement":{"AvailabilityZone":"us-gov-west-1a"}}]},{"Instances":[{"InstanceId":"i-5"}]}]}`})
	want := map[string]awsResource{
		"arn:aws:ec2:eu-west-1:111122223333:instance/i-0example0000001": {Name: "i-0example0000001", State: "running", Tokens: "optional", Hops: 2,
			Roles: []string{awsHomeARN + "instance-profile/web-profile"}},
		"arn:aws:ec2:us-west-2:111122223333:instance/i-0example0000002": {Name: "i-0example0000002", State: "stopped", Tokens: "required", NoIMDS: true},
		"arn:aws-cn:ec2:cn-north-1:444455556666:instance/i-3":           {Name: "i-3", Roles: []string{"arn:aws-cn:iam::444455556666:instance-profile/x"}},
		"arn:aws-us-gov:ec2:us-gov-west-1:444455556666:instance/i-4":    {Name: "i-4"},
	}
	if got := load[awsResource](c, kindAWSResource); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	if c.left[leftName] != 1 || partitionOf("eusc-de-east-1") != "aws-eusc" || regionOf("nowhere") != "" {
		t.Errorf("left: %v", c.left)
	}
}

func TestAWSWorkloads(t *testing.T) {
	for _, w := range awsWorkloadExports {
		c := collect(t, export{w.Origin, w.data})
		want := awsResource{Name: w.name, State: w.state, Roles: []string{w.role}}
		if got := kept[awsResource](t, c, kindAWSResource, w.arn); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v", w.arn, got)
		}
	}

	about := Origin{Subject: "arn:aws:datapipeline:eu-west-1:111122223333:pipeline/df-1"}
	for _, data := range []string{awsPipeline, `{"pipelineObjects":[{"id":"Default","name":"Default","fields":[{"key":"role","stringValue":"PipelineRole"},
		{"key":"resourceRole","stringValue":"PipelineResourceRole"},{"key":"*password","stringValue":"FAKE-SECRET-MARKER"}]}]}`} {
		got := kept[awsResource](t, collect(t, export{about, data}), kindAWSResource, about.Subject)
		if got.Name != "df-1" || !slices.Equal(got.Roles, []string{"PipelineRole", "instance-profile/PipelineResourceRole"}) {
			t.Errorf("pipeline: %+v", got)
		}
	}
}

func TestAWSClusters(t *testing.T) {
	const (
		cluster = "arn:aws:eks:eu-west-1:111122223333:cluster/c1"
		pod     = "arn:aws:eks:eu-west-1:111122223333:podidentityassociation/c1/a-example01"
		ops     = awsHomeARN + "role/ops"
	)
	c := collect(t,
		export{data: `{"cluster":{"name":"c1","arn":"` + cluster + `","endpoint":"FAKE-SECRET-MARKER","certificateAuthority":{"data":"FAKE-SECRET-MARKER"},
			"identity":{"oidc":{"issuer":"https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"}},"accessConfig":{"authenticationMode":"API"}}}`},
		export{data: `{"association":{"clusterName":"c1","namespace":"default","serviceAccount":"api","roleArn":"arn:aws:iam::111122223333:role/pod-api",
			"targetRoleArn":"arn:aws:iam::444455556666:role/shared","externalId":"FAKE-SECRET-MARKER","associationArn":"` + pod + `","tags":{"env":"FAKE-SECRET-MARKER"}}}`},
		export{data: `{"associations":[{"clusterName":"c1","namespace":"default","serviceAccount":"api","associationArn":"` + pod + `"}]}`},
		export{data: `{"accessEntry":{"clusterName":"c1","principalArn":"` + ops + `","kubernetesGroups":["ops"],"accessEntryArn":"arn:aws:eks:eu-west-1:111122223333:access-entry/c1/role/111122223333/ops/1a2b","type":"STANDARD","username":"ops-user","tags":{}}}`},
		export{data: `{"clusterName":"c1","principalArn":"` + ops + `","associatedAccessPolicies":[
			{"policyArn":"arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy","accessScope":{"type":"cluster","namespaces":[]}},
			{"policyArn":"arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy","accessScope":{"type":"namespace","namespaces":["web"]}},
			{"policyArn":"arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy","accessScope":{"type":"namespace","namespaces":[]}},
			{"policyArn":"arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy"}]}`},
		export{Origin{Subject: cluster}, `{"accessEntries":["` + ops + `","` + awsDana + `"]}`},
	)
	if got := kept[awsCluster](t, c, kindAWSCluster, cluster); got != (awsCluster{"c1", "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE", "API"}) {
		t.Errorf("cluster: %+v", got)
	}
	if got := kept[awsPodRole](t, c, kindAWSPodRole, pod); got != (awsPodRole{"c1", "default", "api", awsHomeARN + "role/pod-api", "arn:aws:iam::444455556666:role/shared"}) {
		t.Errorf("pod identity: %+v", got)
	}
	newer := collect(t, export{data: `{"association":{"clusterName":"c1","namespace":"default","serviceAccount":"api","roleArn":"arn:aws:iam::111122223333:role/pod-api","targetRoleArn":"arn:aws:iam::444455556666:role/shared","associationArn":"` + pod + `"}}`},
		export{data: `{"association":{"clusterName":"c1","namespace":"default","serviceAccount":"api","roleArn":"arn:aws:iam::111122223333:role/pod-api","associationArn":"` + pod + `"}}`})
	if got := kept[awsPodRole](t, newer, kindAWSPodRole, pod); got.Target != "" {
		t.Errorf("a newer export has no target role: %+v", got)
	}
	want := awsEntry{Cluster: "c1", Principal: ops, ARN: "arn:aws:eks:eu-west-1:111122223333:access-entry/c1/role/111122223333/ops/1a2b", Type: "STANDARD", User: "ops-user", Groups: []string{"ops"}, Policies: []awsEntryGrant{
		{Policy: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"},
		{Policy: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", Namespaces: []string{"web"}}}}
	if got := kept[awsEntry](t, c, kindAWSEntry, "c1 "+ops); !reflect.DeepEqual(got, want) {
		t.Errorf("entry: %+v", got)
	}
	if got := kept[awsEntry](t, c, kindAWSEntry, "c1 "+awsDana); got.Principal != awsDana || got.Policies != nil {
		t.Errorf("listed entry: %+v", got)
	}
	// Entries of two clusters with one name share a record, and it says so.
	at := func(place, id string) export {
		return export{data: `{"accessEntry":{"clusterName":"c1","principalArn":"` + ops + `","accessEntryArn":"arn:aws:eks:` + place + `:access-entry/c1/role/111122223333/ops/` + id + `"}}`}
	}
	first := at("eu-west-1:111122223333", "1a2b")
	for name, tt := range map[string]struct {
		more []export
		want bool
	}{
		"the same":        {[]export{first}, false},
		"made again":      {[]export{at("eu-west-1:111122223333", "3c4d")}, false},
		"without an ARN":  {[]export{{data: `{"accessEntry":{"clusterName":"c1","principalArn":"` + ops + `"}}`}}, false},
		"another region":  {[]export{at("eu-west-2:111122223333", "1a2b"), at("eu-west-2:111122223333", "1a2b")}, true},
		"another account": {[]export{at("eu-west-1:444455556666", "1a2b"), first}, true},
	} {
		if got := kept[awsEntry](t, collect(t, append([]export{first}, tt.more...)...), kindAWSEntry, "c1 "+ops); got.Several != tt.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Exports that cannot be used as they are say what is missing.
func TestAWSHints(t *testing.T) {
	const summary = `"Id":"p-1","Name":"n","AwsManaged":true,"Type":`
	tests := []struct{ subject, data, hint, err string }{
		{"", `{"AttachedPolicies":[]}`, hintIdentity, ""},
		{"dana", awsSimulation, hintIdentity, ""},
		{"", `{"PolicyName":"x","PolicyDocument":{}}`, hintIdentity, ""},
		{"", awsFullAccess, hintDocument, ""},
		{"arn:aws:iam::111122223333:root", awsFullAccess, hintDocument, ""},
		{awsDana, `{"PolicyVersion":{"VersionId":"v1","Document":{}}}`, hintPolicy, ""},
		{"", `{"PolicyGroups":[],"PolicyUsers":[],"PolicyRoles":[]}`, hintPolicy, ""},
		{awsBase, `{"PolicyGroups":[{"GroupName":"x"}],"PolicyUsers":[],"PolicyRoles":[]}`, hintEntities, ""},
		{"", `{"Targets":[{"TargetId":"111122223333"}]}`, hintGuard, ""},
		{"", `{"Parents":[{"Id":"r-exam","Type":"ROOT"}]}`, hintChild, ""},
		{"r-exam", `{"Parents":[{"Id":"r-exam","Type":"ROOT"}]}`, hintChild, ""},
		{"", `{"Url":"x","ClientIDList":[]}`, hintIssuer, ""},
		{"", `{"accessEntries":[]}`, hintCluster, ""},
		{"", awsPipeline, hintPipeline, ""},
		{"", `{"Jobs":[{"Name":"n","Role":"r"}]}`, hintGlue, ""},
		{"", `{"Policies":[{` + summary + `"TAG_POLICY"}]}`, hintGuardType, ""},
		{"", `{"Policies":[{"PolicyName":"n","Arn":"a","DefaultVersionId":"v1","AttachmentCount":1}]}`, "", refuseNoDocument},
		{"", `{"Policy":{"PolicyName":"n","DefaultVersionId":"v1"}}`, "", refuseNoDocument},
		{"", `{"NotebookInstances":[]}`, "", "the list of notebook instances does not name their roles"},
		{"", `{"pipelineDescriptionList":[]}`, "", "the list of pipelines does not name their roles"},
		{"", `{"IamInstanceProfileAssociations":[]}`, "", "the list of profile associations does not name the region"},
		{"", `{"Policy":"{}","RevisionId":"x"}`, "", string(unknownExport)},
		{"", `{"objects":[{"id":"x","role":"y"}]}`, "", string(unknownExport)},
		{"", `{"UserId":"x","Account":"111122223333","Arn":"x"}`, hintNothing, ""},
		{"", `{"association":{"associationArn":"x","serviceAccount":"y"}}`, hintNothing, ""},
		{"", `{"cluster":{"name":"c1","arn":"x"}}`, hintNothing, ""},
		{"", `{"Functions":[{"FunctionName":"x","FunctionArn":"arn:aws:s3:::x/y","Role":"z"}]}`, hintNothing, ""},
	}
	for _, tt := range tests {
		c := NewCollector(Limits{})
		src, err := c.Read(context.Background(), Origin{Subject: tt.subject}, strings.NewReader(tt.data))
		if src.Records != 0 || src.Hint != tt.hint || (err == nil) != (tt.err == "") || err != nil && !strings.HasPrefix(err.Error(), tt.err) || len(c.entries) != 0 {
			t.Errorf("%s: %+v, %v, %d kept", tt.data, src, err, len(c.entries))
		}
	}
}

// awsBroken gives the document again and again, each time with one value of another type.
func awsBroken(doc any, each func(any)) {
	others := []any{nil, 7, true, "x", []any{}, []any{nil, 1, "x", map[string]any{}}, map[string]any{}, map[string]any{"x": []any{1}}}
	var walk func(v any)
	walk = func(v any) {
		change := func(old any, set func(any)) {
			for _, other := range others {
				set(other)
				each(doc)
			}
			set(old)
			walk(old)
		}
		switch v := v.(type) {
		case map[string]any:
			for key, old := range v {
				change(old, func(other any) { v[key] = other })
			}
		case []any:
			for i, old := range v {
				change(old, func(other any) { v[i] = other })
			}
		}
	}
	walk(doc)
}

func awsSamples() []export {
	out := []export{
		{data: awsDetails}, {Origin{Subject: awsDana}, awsSimulation}, {data: awsReservations},
		{Origin{Subject: "arn:aws:datapipeline:eu-west-1:111122223333:pipeline/df-1"}, awsPipeline},
		{Origin{Subject: awsFnAdmin}, `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"x"},"Action":"a","Condition":{"Bool":{"x":"y"},"StringEquals":{"sts:ExternalId":"FAKE-SECRET-MARKER"}}}]}`},
		{Origin{Subject: "111122223333"}, `{"Policies":[{"Id":"p-1","Name":"n","Type":"SERVICE_CONTROL_POLICY","AwsManaged":true}]}`},
		{data: `{"Policy":{"PolicySummary":{"Id":"p-1","Name":"n","Type":"SERVICE_CONTROL_POLICY"},"Content":"{}"}}`},
		{data: `{"cluster":{"name":"c1","arn":"arn:aws:eks:eu-west-1:111122223333:cluster/c1","identity":{"oidc":{"issuer":"x"}},"accessConfig":{"authenticationMode":"API"}}}`},
		{data: `{"clusterName":"c1","principalArn":"arn:aws:iam::111122223333:role/ops","associatedAccessPolicies":[{"policyArn":"p","accessScope":{"type":"namespace","namespaces":["a"]}}]}`},
		{data: `{"accessEntry":{"clusterName":"c1","principalArn":"arn:aws:iam::111122223333:role/ops","kubernetesGroups":["a"],"username":"u"}}`},
		{Origin{Subject: "c1"}, `{"accessEntries":["arn:aws:iam::111122223333:role/ops"]}`},
		{Origin{Subject: awsBase}, `{"PolicyGroups":[{"GroupName":"a","GroupId":"b"}],"PolicyUsers":[{"UserName":"a"}],"PolicyRoles":[{"RoleName":"a"}]}`},
		{Origin{Subject: awsDana}, `{"AttachedPolicies":[{"PolicyName":"a","PolicyArn":"b"}]}`},
		{Origin{Subject: "111122223333"}, `{"Parents":[{"Id":"r-exam","Type":"ROOT"}]}`},
		{Origin{Subject: awsHomeARN + "oidc-provider/x"}, `{"Url":"x","ClientIDList":["y"]}`},
	}
	for _, w := range awsWorkloadExports {
		out = append(out, export{w.Origin, w.data})
	}
	return out
}

func TestAWSWrongTypes(t *testing.T) {
	c := NewCollector(Limits{})
	for _, sample := range awsSamples() {
		var doc any
		if err := json.Unmarshal([]byte(sample.data), &doc); err != nil {
			t.Fatal(err)
		}
		awsBroken(doc, func(doc any) {
			raw, _ := json.Marshal(doc)
			if _, err := c.Read(context.Background(), sample.Origin, strings.NewReader(string(raw))); err != nil && strings.Contains(err.Error(), marker) {
				t.Errorf("the error repeats the export: %v", err)
			}
		})
	}
	checkKept(t, c)
}

// An export must not make the reader slow by its form.
func TestAWSHostileSizes(t *testing.T) {
	repeat := func(n int, format string) string {
		var b strings.Builder
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strings.ReplaceAll(format, "#", fmt.Sprint(i)))
		}
		return b.String()
	}
	const n = 2500
	big := `{"UserName":"dana","Arn":"` + awsDana + `","GroupList":[` + repeat(n, `"g#"`) + `]}`
	small := `{"UserName":"dana","Arn":"` + awsDana + `"}`
	tests := []struct{ name, subject, data string }{
		{"one user again and again", "", `{"UserDetailList":[` + big + `,` + repeat(n, small) + `]}`},
		{"inline policies of one role", awsFnAdmin, strings.ReplaceAll(repeat(n, `{"PolicyName":"p#","PolicyDocument":{"Statement":[]}}`), "},{", "}{")},
		{"policies of one target", "111122223333", `{"Policies":[` + repeat(n, `{"Id":"p-#","Type":"SERVICE_CONTROL_POLICY","AwsManaged":true}`) + `]}`},
		{"attached policies", awsDana, `{"AttachedPolicies":[` + repeat(n, `{"PolicyArn":"arn#"}`) + `]}`},
		{"statements", awsDana, `{"Statement":[` + repeat(n, `{"Effect":"Allow","Action":["a#"],"Condition":{"Bool":{"x":"#"}}}`) + `]}`},
	}
	for _, tt := range tests {
		c := NewCollector(Limits{KeptBytes: 1 << 20})
		start := time.Now()
		if _, err := c.Read(context.Background(), Origin{Subject: tt.subject}, strings.NewReader(tt.data)); err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
		if took := time.Since(start); took > 30*time.Second {
			t.Errorf("%s took %v", tt.name, took)
		}
		if tt.name == "one user again and again" && c.left[leftAgain] == 0 {
			t.Errorf("%s: there was no limit", tt.name)
		}
	}

	c := collect(t, export{data: awsDetails})
	reader := &awsReader{again: maxAgain * c.lim.KeptBytes}
	r := &record{origin: Origin{Subject: awsBase}, src: &Source{}, raw: json.RawMessage(`{"PolicyUsers":[{"UserName":"dana"}]}`)}
	if reader.policyEntities(c, r) {
		t.Error("the search for names has no limit")
	}
}

func FuzzAWSRead(f *testing.F) {
	for _, sample := range awsSamples() {
		f.Add(sample.Subject, strings.ReplaceAll(sample.data, marker, "x"))
	}
	f.Fuzz(func(t *testing.T, subject, data string) {
		subject = strings.ToValidUTF8(subject, "x") // as the arguments of a tool are
		c := NewCollector(Limits{FileBytes: 1 << 20, KeptBytes: 1 << 20})
		_, _ = c.Read(context.Background(), Origin{Name: "x", Subject: subject}, strings.NewReader(data))
		if !strings.Contains(strings.ToUpper(data+subject), marker) {
			checkKept(t, c)
		}
	})
}

func BenchmarkAWSRead(b *testing.B) {
	var roles strings.Builder
	for i := range 5000 {
		if i > 0 {
			roles.WriteByte(',')
		}
		statement := `{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::corp-example/*"}`
		fmt.Fprintf(&roles, `{"RoleName":"r%d","Arn":"arn:aws:iam::111122223333:role/r%d","RolePolicyList":[{"PolicyName":"p","PolicyDocument":{"Statement":[%s]}}]}`,
			i, i, strings.TrimSuffix(strings.Repeat(statement+",", 10), ","))
	}
	data := `{"RoleDetailList":[` + roles.String() + `]}`
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if _, err := NewCollector(Limits{}).Read(context.Background(), Origin{}, strings.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
}
