package cloudgraph

import "strings"

// awsStep is one permission that a way needs, or one of several that do the same.
type awsStep []awsAct

type awsAct struct {
	action int
	on     string // type of the resource when it is not the target of the way, see awsTypes
}

// awsSteps reads the notation of the tables: "ACTION TYPE | ACTION TYPE". Without a type the
// action is about the target.
func awsSteps(steps ...string) []awsStep {
	out := make([]awsStep, 0, len(steps))
	for _, text := range steps {
		var step awsStep
		for _, one := range strings.Split(text, " | ") {
			action, on, _ := strings.Cut(one, " ")
			step = append(step, awsAct{awsAction(action), on})
		}
		out = append(out, step)
	}
	return out
}

// awsWay is a rule: with all of these permissions a principal gets the target.
type awsWay struct {
	kind
	steps   []awsStep
	service string // who has to be able to assume a role that is passed
	thing   string // what the permissions are about when it has to exist, and the state that it is in
	open    string // what the exports cannot show and what decides
}

// awsTypes are the ARNs of types of resources behind the partition. ACCOUNT is the account of
// the principal. A "*" stands for text without a colon.
var awsTypes = map[string]string{
	"*":                    "",
	"user":                 "iam::ACCOUNT:user/*",
	"role":                 "iam::ACCOUNT:role/*",
	"instance-profile":     "iam::ACCOUNT:instance-profile/*",
	"function":             "lambda:*:ACCOUNT:function:*",
	"instance":             "ec2:*:ACCOUNT:instance/*",
	"image":                "ec2:*::image/*",
	"network-interface":    "ec2:*:ACCOUNT:network-interface/*",
	"security-group":       "ec2:*:ACCOUNT:security-group/*",
	"subnet":               "ec2:*:ACCOUNT:subnet/*",
	"volume":               "ec2:*:ACCOUNT:volume/*",
	"launch-configuration": "autoscaling:*:ACCOUNT:launchConfiguration:*:launchConfigurationName/*",
	"scaling-group":        "autoscaling:*:ACCOUNT:autoScalingGroup:*:autoScalingGroupName/*",
	"task-definition":      "ecs:*:ACCOUNT:task-definition/*:*",
	"ecs-service":          "ecs:*:ACCOUNT:service/*",
	"ecs-cluster":          "ecs:*:ACCOUNT:cluster/*",
	"task":                 "ecs:*:ACCOUNT:task/*",
	"job":                  "glue:*:ACCOUNT:job/*",
	"trigger":              "glue:*:ACCOUNT:trigger/*",
	"session":              "glue:*:ACCOUNT:session/*",
	"stack":                "cloudformation:*:ACCOUNT:stack/*",
	"stackset":             "cloudformation:*:ACCOUNT:stackset/*:*",
	"project":              "codebuild:*:ACCOUNT:project/*",
	"notebook":             "sagemaker:*:ACCOUNT:notebook-instance/*",
	"notebook-config":      "sagemaker:*:ACCOUNT:notebook-instance-lifecycle-config/*",
	"training-job":         "sagemaker:*:ACCOUNT:training-job/*",
	"processing-job":       "sagemaker:*:ACCOUNT:processing-job/*",
	"pipeline":             "datapipeline:*:ACCOUNT:pipeline/*",
	"apprunner-service":    "apprunner:*:ACCOUNT:service/*",
	"job-definition":       "batch:*:ACCOUNT:job-definition/*:*",
	"job-queue":            "batch:*:ACCOUNT:job-queue/*",
	"batch-job":            "batch:*:ACCOUNT:job/*",
	"state-machine":        "states:*:ACCOUNT:stateMachine:*",
	"document":             "ssm:*:ACCOUNT:document/*",
	"shell-document":       "ssm:*::document/AWS-RunShellScript", // these run what the caller gives them; AWS has no account in its ARNs
	"windows-document":     "ssm:*::document/AWS-RunPowerShellScript",
	"remote-document":      "ssm:*::document/AWS-RunRemoteScript",
	"automation":           "ssm:*:ACCOUNT:automation-execution/*",
	"cluster":              "eks:*:ACCOUNT:cluster/*",
	"identity-center":      "sso:::instance/*",
	"permission-set":       "sso:::permissionSet/*",
	"sso-account":          "sso:::account/*",
}

const (
	fixAWSSelf     = "Take this permission from the policy, or limit it with a permissions boundary that the holder cannot change."
	fixAWSUser     = "Allow it only for user/${aws:username}, and give it for other users to an administration role alone."
	fixAWSPass     = "Name the roles in iam:PassRole instead of using a wildcard, add a condition on iam:PassedToService, and keep the rights of service roles small."
	fixAWSWorkload = "Allow changes only through a deployment role, limit the resource to named ones, and keep the rights of its role small."
	fixAWSOrg      = "Give this permission only to a separate role for the administration of the organization."
)

// What an edge rests on that no permission gives.
var (
	awsLiteral = kind{name: "administrator policy", provider: AWS,
		allows: "The policies allow every action on every resource of the account.",
		fix:    "Replace the policy by one that lists the actions that are needed, or limit the identity with a permissions boundary."}
	awsHolds = kind{name: "administrator of the account", provider: AWS, weight: 1,
		allows: "An administrator of an account can use every role and every user of it.",
		fix:    "Keep the number of administrators small."}
	awsOneOf = kind{name: "stands for", provider: AWS,
		allows: "The permission holds for all of these alike.",
		fix:    "Name single resources in the statement."}
	awsBelongs = kind{name: "member of the group", provider: AWS,
		allows: "A member has all rights of the group.",
		fix:    "Remove the user from the group when it does not need these rights."}
	awsRuns = kind{name: "runs with the role", provider: AWS,
		allows: "What runs there acts with the rights of the role.",
		fix:    "Give the workload a role of its own that allows only what it needs."}
	awsAssume = kind{name: "sts:AssumeRole", provider: AWS, weight: 1,
		allows: "The trust policy of the role and the rights of the caller allow the use of the role.",
		fix:    "Name single principals in the trust policy and single roles in the policies of the callers."}
	awsToken = kind{name: "sts:AssumeRoleWithWebIdentity", provider: AWS, weight: 1,
		allows: "The role accepts tokens of this issuer; the holder needs no identity in AWS.",
		fix:    "Demand the exact audience and the exact subject in the trust policy."}
	awsSAML = kind{name: "sts:AssumeRoleWithSAML", provider: AWS, weight: 1,
		allows: "The role accepts users whom this identity provider signs in; they need no identity in AWS.",
		needs:  "The identity provider assigns the role to the user.",
		fix:    "Check in the identity provider who may get this role."}
	awsOrgHolds = kind{name: "administrator of the organization", provider: AWS, weight: 1,
		allows: "Who assigns the access to the accounts of an organization can also get access to each of them.",
		fix:    fixAWSOrg}
)

// awsPass is a role that is handed to a service which then runs what the caller wants.
func awsPass(service, action, allows, needs string, steps ...string) *awsWay {
	return &awsWay{service: service, steps: awsSteps(steps...),
		kind: kind{name: "iam:PassRole + " + action, provider: AWS, weight: 3, allows: allows, needs: needs, fix: fixAWSPass}}
}

func (w *awsWay) onlyIf(open string) *awsWay {
	w.open = open
	return w
}

var awsPassRole = awsSteps("iam:PassRole")

// awsMakeProfile makes a role usable for an instance when it has no instance profile yet.
var awsMakeProfile = awsSteps("iam:CreateInstanceProfile instance-profile", "iam:AddRoleToInstanceProfile instance-profile")

const awsEC2 = "ec2.amazonaws.com"

var awsPassWays = []*awsWay{
	awsPass("lambda.amazonaws.com", "lambda:CreateFunction", "A new function runs code of its creator with the role.", "",
		"lambda:CreateFunction function",
		"lambda:InvokeFunction function | lambda:CreateEventSourceMapping * | lambda:AddPermission function"),
	awsPass("lambda.amazonaws.com", "lambda:UpdateFunctionConfiguration", "An existing function gets the role and new code.",
		"The account has a function that something calls.",
		"lambda:UpdateFunctionConfiguration function", "lambda:UpdateFunctionCode function"),
	awsPass(awsEC2, "ec2:RunInstances", "A new instance gives the credentials of the role to whoever controls it.", "",
		"ec2:RunInstances instance", "ec2:RunInstances image", "ec2:RunInstances network-interface",
		"ec2:RunInstances security-group", "ec2:RunInstances subnet", "ec2:RunInstances volume"),
	awsPass(awsEC2, "ec2:AssociateIamInstanceProfile", "An existing instance gets the role.", "Control of code on the instance.",
		"ec2:AssociateIamInstanceProfile instance | ec2:ReplaceIamInstanceProfileAssociation instance").
		onlyIf("the caller controls code on an instance"),
	awsPass(awsEC2, "autoscaling:CreateAutoScalingGroup", "A scaling group starts instances that have the role.", "The account can still make launch configurations.",
		"autoscaling:CreateLaunchConfiguration launch-configuration", // with a template it takes ec2:RunInstances, which is enough alone
		"autoscaling:CreateAutoScalingGroup scaling-group | autoscaling:UpdateAutoScalingGroup scaling-group"),
	awsPass("ecs-tasks.amazonaws.com", "ecs:RegisterTaskDefinition", "A new task runs containers of its creator with the role.", "The account has an ECS cluster.",
		"ecs:RegisterTaskDefinition task-definition",
		"ecs:RunTask task-definition | ecs:CreateService ecs-service | ecs:UpdateService ecs-service"),
	awsPass("ecs-tasks.amazonaws.com", "ecs:RunTask", "The role and the command of a task can be replaced when it is started.", "The account has an ECS cluster and a task definition.",
		"ecs:RunTask task-definition | ecs:StartTask task-definition"),
	awsPass("ecs-tasks.amazonaws.com", "batch:RegisterJobDefinition", "A batch job runs a container of its creator with the role.", "The account has a job queue.",
		"batch:RegisterJobDefinition job-definition", "batch:SubmitJob job-definition", "batch:SubmitJob batch-job", "batch:SubmitJob job-queue"),
	awsPass("glue.amazonaws.com", "glue:CreateDevEndpoint", "A development endpoint gives its user a shell with the role.", "",
		"glue:CreateDevEndpoint *"),
	awsPass("glue.amazonaws.com", "glue:CreateJob", "A Glue job runs a script with the role.", "",
		"glue:CreateJob job | glue:UpdateJob job", "glue:StartJobRun job | glue:CreateTrigger trigger"),
	awsPass("glue.amazonaws.com", "glue:CreateSession", "An interactive session runs statements with the role.", "",
		"glue:CreateSession session", "glue:RunStatement session"),
	awsPass("cloudformation.amazonaws.com", "cloudformation:CreateStack", "CloudFormation makes the resources of a template with the role.", "",
		"cloudformation:CreateStack stack | cloudformation:UpdateStack stack"),
	awsPass("cloudformation.amazonaws.com", "cloudformation:ExecuteChangeSet", "CloudFormation makes the resources of a change set with the role.", "",
		"cloudformation:CreateChangeSet stack", "cloudformation:ExecuteChangeSet stack"),
	awsPass("cloudformation.amazonaws.com", "cloudformation:CreateStackSet", "CloudFormation makes the resources of a stack set with the role.",
		"An execution role in the accounts of the stack set.",
		"cloudformation:CreateStackSet *", "cloudformation:CreateStackInstances stackset"),
	awsPass("codebuild.amazonaws.com", "codebuild:CreateProject", "A build runs the commands of its creator with the role.", "",
		"codebuild:CreateProject project | codebuild:UpdateProject project", "codebuild:StartBuild project | codebuild:StartBuildBatch project"),
	awsPass("sagemaker.amazonaws.com", "sagemaker:CreateNotebookInstance", "A notebook gives its user a shell with the role.", "",
		"sagemaker:CreateNotebookInstance notebook",
		"sagemaker:CreatePresignedNotebookInstanceUrl notebook | sagemaker:CreateNotebookInstanceLifecycleConfig notebook-config"),
	awsPass("sagemaker.amazonaws.com", "sagemaker:CreateTrainingJob", "A training job runs a container of its creator with the role.", "",
		"sagemaker:CreateTrainingJob training-job"),
	awsPass("sagemaker.amazonaws.com", "sagemaker:CreateProcessingJob", "A processing job runs a container of its creator with the role.", "",
		"sagemaker:CreateProcessingJob processing-job"),
	awsPass("datapipeline.amazonaws.com", "datapipeline:CreatePipeline", "A pipeline runs activities of its creator with the role.",
		"The account still has access to Data Pipeline.",
		"datapipeline:CreatePipeline *", "datapipeline:PutPipelineDefinition pipeline", "datapipeline:ActivatePipeline pipeline"),
	awsPass("tasks.apprunner.amazonaws.com", "apprunner:CreateService", "An App Runner service runs a container of its creator with the role.", "",
		"apprunner:CreateService apprunner-service | apprunner:UpdateService apprunner-service"),
	awsPass("states.amazonaws.com", "states:CreateStateMachine", "A state machine calls AWS services with the role.", "",
		"states:CreateStateMachine state-machine | states:UpdateStateMachine state-machine", "states:StartExecution state-machine"),
	awsPass("ssm.amazonaws.com", "ssm:StartAutomationExecution", "An automation document runs its steps with the role.", "",
		"ssm:CreateDocument document", "ssm:StartAutomationExecution document", "ssm:StartAutomationExecution automation"),
	awsPass(awsPods, "eks:CreatePodIdentityAssociation", "The role is given to a service account of a cluster.", "The right to run a pod with this service account.",
		"eks:CreatePodIdentityAssociation cluster").
		onlyIf("the caller can run a pod in a cluster of the account"),
}

const awsPods = "pods.eks.amazonaws.com"

func awsOwn(name string, weight uint8, allows, needs, fix string, steps ...string) *awsWay {
	return &awsWay{steps: awsSteps(steps...), kind: kind{name: name, provider: AWS, weight: weight, allows: allows, needs: needs, fix: fix}}
}

// The ways to another identity.
var (
	awsUserWays = []*awsWay{
		awsOwn("iam:CreateAccessKey", 2, "It gives the caller a long-term credential of the user.",
			"The user has fewer than two access keys, or the caller can delete one.", fixAWSUser, "iam:CreateAccessKey"),
		awsOwn("iam:CreateLoginProfile", 2, "It sets the first console password of the user.", "The user has no password yet.", fixAWSUser, "iam:CreateLoginProfile"),
		awsOwn("iam:UpdateLoginProfile", 2, "It replaces the console password of the user.", "The user has a password.", fixAWSUser, "iam:UpdateLoginProfile"),
	}
	awsGroupWays = []*awsWay{
		awsOwn("iam:AddUserToGroup", 2, "It makes any user a member of the group.", "",
			"Allow it only for an administration role, and only for groups without high rights.", "iam:AddUserToGroup"),
	}
	awsRoleWays = []*awsWay{
		awsOwn("iam:UpdateAssumeRolePolicy", 2, "It decides who may assume the role.", "",
			"Allow it only for an administration role, and deny it for sensitive roles in a service control policy.", "iam:UpdateAssumeRolePolicy"),
	}
	awsSAMLWay = awsOwn("iam:UpdateSAMLProvider", 2, "It replaces the identity provider whose users the role accepts.", "",
		"Allow it only for the team that runs the identity provider.", "iam:UpdateSAMLProvider")
)

// The ways on which an identity widens its own rights. The target of the steps is the
// identity, its group or its policy.
var (
	awsSelfUser = []*awsWay{
		awsOwn("iam:PutUserPolicy", 2, "It puts any policy into the user itself.", "", fixAWSSelf, "iam:PutUserPolicy"),
		awsOwn("iam:AttachUserPolicy", 2, "It attaches any managed policy to the user itself.", "", fixAWSSelf, "iam:AttachUserPolicy"),
	}
	awsSelfRole = []*awsWay{
		awsOwn("iam:PutRolePolicy", 2, "It puts any policy into the role itself.", "", fixAWSSelf, "iam:PutRolePolicy"),
		awsOwn("iam:AttachRolePolicy", 2, "It attaches any managed policy to the role itself.", "", fixAWSSelf, "iam:AttachRolePolicy"),
	}
	awsSelfGroup = []*awsWay{
		awsOwn("iam:PutGroupPolicy", 2, "It puts any policy into a group of the caller.", "", fixAWSSelf, "iam:PutGroupPolicy"),
		awsOwn("iam:AttachGroupPolicy", 2, "It attaches any managed policy to a group of the caller.", "", fixAWSSelf, "iam:AttachGroupPolicy"),
	}
	awsSelfPolicy = awsOwn("iam:CreatePolicyVersion", 2, "It replaces the content of a policy that the caller has.", "The policy has fewer than five versions, or the caller can delete one.",
		"Allow it only for named policies that are not attached to the holder.", "iam:CreatePolicyVersion")
	awsOlder = awsOwn("iam:SetDefaultPolicyVersion", 2, "It brings back an older version of a policy or of the boundary of the caller, which allows more.", "",
		"Delete the old versions of the policy, and take this permission away.", "iam:SetDefaultPolicyVersion")

	awsLiftUser = awsOwn("iam:DeleteUserPermissionsBoundary", 2, "It removes the boundary that limits the rights of the user.", "",
		"Deny it in the boundary itself or in a service control policy.", "iam:DeleteUserPermissionsBoundary | iam:PutUserPermissionsBoundary")
	awsLiftRole = awsOwn("iam:DeleteRolePermissionsBoundary", 2, "It removes the boundary that limits the rights of the role.", "",
		"Deny it in the boundary itself or in a service control policy.", "iam:DeleteRolePermissionsBoundary | iam:PutRolePermissionsBoundary")
	awsLiftPolicy = awsOwn("iam:CreatePolicyVersion on the boundary", 2, "It replaces the content of the boundary that limits the rights of the caller.", "",
		"Deny changes of the boundary policy in the boundary itself or in a service control policy.", "iam:CreatePolicyVersion")

	awsDropUser = [2]*awsWay{
		awsOwn("iam:DeleteUserPolicy", 2, "It removes the policy of the user that denies the rest.", "", fixAWSDeny, "iam:DeleteUserPolicy"),
		awsOwn("iam:DetachUserPolicy", 2, "It detaches the policy that denies the user the rest.", "", fixAWSDeny, "iam:DetachUserPolicy"),
	}
	awsDropRole = [2]*awsWay{
		awsOwn("iam:DeleteRolePolicy", 2, "It removes the policy of the role that denies it the rest.", "", fixAWSDeny, "iam:DeleteRolePolicy"),
		awsOwn("iam:DetachRolePolicy", 2, "It detaches the policy that denies the role the rest.", "", fixAWSDeny, "iam:DetachRolePolicy"),
	}
	awsDropGroup = [2]*awsWay{
		awsOwn("iam:DeleteGroupPolicy", 2, "It removes the policy of the group that denies its members the rest.", "", fixAWSDeny, "iam:DeleteGroupPolicy"),
		awsOwn("iam:DetachGroupPolicy", 2, "It detaches the policy that denies the members of the group the rest.", "", fixAWSDeny, "iam:DetachGroupPolicy"),
	}
	awsLeaveGroup = awsOwn("iam:RemoveUserFromGroup", 2, "It takes the user out of the group whose policies deny the rest.", "", fixAWSDeny, "iam:RemoveUserFromGroup")
)

const fixAWSDeny = "Put guardrails into a service control policy or a permissions boundary, not into a policy that the holder can remove."

// The ways that change the rights of another identity and then use it. They need both.
var (
	awsRaiseUser = awsOwn("iam:PutUserPolicy + iam:CreateAccessKey", 2, "It gives any rights to another user and takes over that user.", "", fixAWSSelf,
		"iam:PutUserPolicy | iam:AttachUserPolicy", "iam:CreateAccessKey | iam:CreateLoginProfile | iam:UpdateLoginProfile")
	awsRaiseTrust = awsOwn("iam:PutRolePolicy + iam:UpdateAssumeRolePolicy", 2, "It gives any rights to a role and decides who may assume it.", "", fixAWSSelf,
		"iam:PutRolePolicy | iam:AttachRolePolicy", "iam:UpdateAssumeRolePolicy")
	awsRaiseRole = awsOwn("iam:PutRolePolicy + sts:AssumeRole", 2, "It gives any rights to a role that the caller can assume.", "", fixAWSSelf,
		"iam:PutRolePolicy | iam:AttachRolePolicy")
	awsRaisePassed = awsOwn("iam:PutRolePolicy + iam:PassRole", 4, "It gives any rights to a role and hands the role to a service that runs what the caller wants.", "",
		"Name the roles in iam:PassRole, and take the permission to change them away from whoever passes them.", "iam:PutRolePolicy | iam:AttachRolePolicy")
	awsRaiseGroup = awsOwn("iam:PutGroupPolicy + iam:AddUserToGroup", 2, "It gives any rights to a group and makes a user its member.", "Control of a user.", fixAWSSelf,
		"iam:PutGroupPolicy | iam:AttachGroupPolicy", "iam:AddUserToGroup")
	awsRaisePolicy = awsOwn("iam:CreatePolicyVersion + use of a holder", 2, "It replaces the content of a policy of another identity that the caller can use.", "", fixAWSSelf,
		"iam:CreatePolicyVersion")
	awsNew = []*awsWay{
		awsOwn("iam:CreateRole + iam:AttachRolePolicy", 3, "It makes a new role with any rights that trusts the caller.", "",
			"Demand a permissions boundary with a condition on iam:PermissionsBoundary in these permissions.",
			"iam:CreateRole role", "iam:AttachRolePolicy role | iam:PutRolePolicy role"),
		awsOwn("iam:CreateUser + iam:AttachUserPolicy", 3, "It makes a new user with any rights and a credential for it.", "",
			"Demand a permissions boundary with a condition on iam:PermissionsBoundary in these permissions.",
			"iam:CreateUser user", "iam:AttachUserPolicy user | iam:PutUserPolicy user", "iam:CreateAccessKey user | iam:CreateLoginProfile user"),
	}
	// What an identity needs to take over a user.
	awsTakeUser = awsSteps("iam:CreateAccessKey | iam:CreateLoginProfile | iam:UpdateLoginProfile")
)

func awsRun(thing, name string, weight uint8, allows, needs string, steps ...string) *awsWay {
	return &awsWay{thing: thing, steps: awsSteps(steps...), kind: kind{name: name, provider: AWS, weight: weight, allows: allows, needs: needs, fix: fixAWSWorkload}}
}

const (
	needsAgent   = "The agent of Systems Manager runs on the instance and is registered."
	needsNetwork = "Network access to the instance, and the agent of EC2 Instance Connect on it."
)

// awsRunWays are the ways into something that already runs with a role. The name of the thing
// is the service and the type in its ARN, and a state when it has to be in that.
var awsRunWays = []*awsWay{
	awsRun("lambda:function", "lambda:UpdateFunctionCode", 3, "It replaces the code of the function.", "Something calls the function, or the caller can do it.",
		"lambda:UpdateFunctionCode"),
	awsRun("lambda:function", "lambda:UpdateFunctionConfiguration", 3, "It changes the layers and the environment of the function, and with them the code that runs.",
		"Something calls the function, or the caller can do it.", "lambda:UpdateFunctionConfiguration"),
	awsRun("ec2:instance running", "ssm:SendCommand", 1, "It runs commands on the instance.", needsAgent,
		"ssm:SendCommand", "ssm:SendCommand shell-document | ssm:SendCommand windows-document | ssm:SendCommand remote-document"),
	awsRun("ec2:instance running", "ssm:StartSession", 1, "It opens a shell on the instance.", needsAgent, "ssm:StartSession"),
	awsRun("ec2:instance running", "ec2-instance-connect:SendSSHPublicKey", 1, "It lets the caller log in to the instance.", needsNetwork,
		"ec2-instance-connect:SendSSHPublicKey"),
	awsRun("ec2:instance running", "ec2-instance-connect:SendSerialConsoleSSHPublicKey", 1, "It lets the caller log in at the serial console of the instance.",
		"The serial console is switched on for the account, and a user of the instance has a password.", "ec2-instance-connect:SendSerialConsoleSSHPublicKey"),
	awsRun("ec2:instance", "ec2:ModifyInstanceAttribute", 4, "It changes what the instance runs when it starts.", "",
		"ec2:ModifyInstanceAttribute", "ec2:StopInstances", "ec2:StartInstances"),
	awsRun("ecs:task-definition", "ecs:ExecuteCommand", 1, "It runs commands in a container of a running task.", "A task of this definition runs with ECS Exec.",
		"ecs:ExecuteCommand ecs-cluster", "ecs:ExecuteCommand task").onlyIf("a task of this definition runs with ECS Exec switched on"),
	awsRun("glue:devEndpoint", "glue:UpdateDevEndpoint", 2, "It gives the caller access to the development endpoint.", "", "glue:UpdateDevEndpoint"),
	awsRun("cloudformation:stack", "cloudformation:UpdateStack", 3, "The stack makes the resources of a new template with its own role.", "", "cloudformation:UpdateStack"),
	awsRun("cloudformation:stack", "cloudformation:ExecuteChangeSet", 3, "The stack makes the resources of a change set with its own role.", "",
		"cloudformation:CreateChangeSet", "cloudformation:ExecuteChangeSet"),
	awsRun("codebuild:project", "codebuild:StartBuild", 3, "Who starts a build can replace the commands that it runs.", "", "codebuild:StartBuild | codebuild:StartBuildBatch"),
	awsRun("states:stateMachine", "states:UpdateStateMachine", 3, "It changes what the state machine does with its role.", "",
		"states:UpdateStateMachine", "states:StartExecution").onlyIf("the state machine keeps its role without iam:PassRole"),
	awsRun("apprunner:service", "apprunner:UpdateService", 3, "It changes the container that the service runs.", "", "apprunner:UpdateService"),
	awsRun("batch:job-definition", "batch:SubmitJob", 3, "Who submits a job can replace the command that it runs.", "The account has a job queue.",
		"batch:SubmitJob", "batch:SubmitJob batch-job", "batch:SubmitJob job-queue"),
	awsRun("sagemaker:notebook-instance inservice", "sagemaker:CreatePresignedNotebookInstanceUrl", 1, "It opens the notebook, which has a shell.", "",
		"sagemaker:CreatePresignedNotebookInstanceUrl"),
	awsRun("sagemaker:notebook-instance", "sagemaker:UpdateNotebookInstance", 4, "It gives the notebook a script that runs when it starts.", "",
		"sagemaker:UpdateNotebookInstance", "sagemaker:StopNotebookInstance", "sagemaker:StartNotebookInstance",
		"sagemaker:CreateNotebookInstanceLifecycleConfig notebook-config"),
	awsRun("sagemaker:user-profile", "sagemaker:CreatePresignedDomainUrl", 1, "It opens the workspace of the user profile, which has a shell.", "",
		"sagemaker:CreatePresignedDomainUrl"),
}

// Together these make the caller an administrator of an EKS cluster: a new entry, and an access
// policy for it. The first is about the cluster, the second about the entry.
var awsClusterSteps, awsClusterEntry = awsSteps("eks:CreateAccessEntry"), awsSteps("eks:AssociateAccessPolicy")

// The ways of the management account into the others.
var (
	awsOrgWays = []*awsWay{
		awsOwn("sso:CreateAccountAssignment", 2, "It gives a user or a group of IAM Identity Center a set of permissions in any account.", "", fixAWSOrg,
			"sso:CreateAccountAssignment identity-center", "sso:CreateAccountAssignment permission-set", "sso:CreateAccountAssignment sso-account").onlyIf(openIdentityCenter),
		awsOwn("sso:PutInlinePolicyToPermissionSet", 2, "It widens a set of permissions that people have in the accounts.", "", fixAWSOrg,
			"sso:PutInlinePolicyToPermissionSet permission-set | sso:AttachManagedPolicyToPermissionSet permission-set", "sso:ProvisionPermissionSet permission-set").
			onlyIf(openIdentityCenter),
	}
	awsRoot = awsOwn("sts:AssumeRoot", 2, "It gives a short session of the root user of a member account, for a few tasks.", "",
		"Deny it in a service control policy, or allow it with a condition on sts:TaskPolicyArn.", "sts:AssumeRoot").
		onlyIf("root access is managed centrally, and the task policy of the session is enough")
	awsGuardSteps = awsSteps("organizations:DetachPolicy | organizations:UpdatePolicy | organizations:DisablePolicyType")
)

const openIdentityCenter = "IAM Identity Center manages the access to the accounts, and the caller has a user in it"

// awsPublicIssuers are issuers of tokens that serve everybody, so that only a trust policy tells
// one customer from another: by the subject, or for some also by the claim that is given here.
var awsPublicIssuers = map[string]string{
	"token.actions.githubusercontent.com": "", "gitlab.com": "", "app.terraform.io": "", "agent.buildkite.com": "", "api.bitbucket.org": "", "oidc.vercel.com": "",
	"accounts.google.com": "aud", "cognito-identity.amazonaws.com": "aud", "www.amazon.com": "app_id", "graph.facebook.com": "app_id",
}

var (
	exposedAWSTrust = exposure{title: "Roles whose trust policy admits everybody, or everybody but a few",
		fix: "Name the principals in the trust policy, or demand at least the own organization with a condition on aws:PrincipalOrgID."}
	exposedAWSToken = exposure{title: "Roles that accept tokens of a public issuer without a firm limit to one customer or project",
		fix: "Demand the exact audience and the exact subject, such as one repository with its branch or environment."}
	exposedAWSThird = exposure{title: "Roles that an account which is not in the exports may assume without an external ID",
		fix: "Demand sts:ExternalId in the trust policy, or remove the trust when the partner does not need it any more."}
	exposedAWSStale = exposure{title: "Trust policies that name a deleted identity",
		fix: "Remove the entry that starts with AIDA or AROA. It matches nobody."}
	exposedAWSPass = exposure{title: "Identities that may pass every role to every service",
		fix: fixAWSPass}
	exposedAWSMetadata = exposure{title: "Instances whose role leads to administrator rights and whose metadata service answers without a session token or to containers",
		fix: "Set HttpTokens to required and the hop limit to 1, and give the instance a role with fewer rights."}
	exposedAWSGuards = exposure{title: "Identities of the management account that can weaken the policies of the organization",
		fix: fixAWSOrg}
)

// What was not assessed.
const (
	noteAWSUnreadable = "AWS: a policy document in the exports is damaged. What it says is missing in the result."
	noteAWSDocument   = "AWS: some attached policies have no document in the exports. The rights that they give or deny are missing in the result."
	noteAWSGuards     = "AWS: the exports have no service control policies. They can block ways that are shown here."
	noteAWSLevels     = "AWS: the list of organization policies is not complete for every level above the accounts. Only the denies that are known were used."
	noteAWSSessions   = "AWS: session policies, VPC endpoint policies and policies of single resources are in none of the exports that are read."
	noteAWSRoles      = "AWS: some resources name a role or an instance profile that is not in the exports."
)
