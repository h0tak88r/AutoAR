package cloudgraph

import (
	"slices"
	"strings"
)

// Permissions that more than one rule asks for. A permission is written here as in an allow
// policy and without the name of a service in front, see gcpPlain.
const (
	gcpActAs      = "iam.serviceAccounts.actAs"
	gcpToken      = "iam.serviceAccounts.getAccessToken"
	gcpSignJwt    = "iam.serviceAccounts.signJwt"
	gcpSignBlob   = "iam.serviceAccounts.signBlob"
	gcpNewKey     = "iam.serviceAccountKeys.create"
	gcpShare      = "iam.serviceAccounts.setIamPolicy"
	gcpEnable     = "iam.serviceAccounts.enable"
	gcpDelegation = "iam.serviceAccounts.implicitDelegation"
	gcpSetProject = "resourcemanager.projects.setIamPolicy"
	gcpSetFolder  = "resourcemanager.folders.setIamPolicy"
	gcpSetOrg     = "resourcemanager.organizations.setIamPolicy"
	gcpRoleUpdate = "iam.roles.update"
	gcpDenyUpdate = "iam.denypolicies.update"
	gcpDenyDelete = "iam.denypolicies.delete"
)

// Groups of permissions that several roles share.
const (
	gcpVMRights = " compute.instances.create compute.instances.setServiceAccount compute.instances.setMetadata compute.instanceTemplates.create" +
		" compute.instanceGroupManagers.create compute.instanceGroupManagers.update"
	gcpRunRights    = " run.services.create run.services.update run.jobs.create run.jobs.update"
	gcpFuncRights   = " cloudfunctions.functions.create cloudfunctions.functions.update"
	gcpDeployRights = gcpVMRights + gcpRunRights + gcpFuncRights +
		" compute.projects.setCommonInstanceMetadata run.jobs.run cloudbuild.builds.create composer.environments.create dataflow.jobs.create" +
		" deploymentmanager.deployments.create deploymentmanager.deployments.update dataproc.clusters.create cloudscheduler.jobs.create" +
		" aiplatform.customJobs.create notebooks.instances.create batch.jobs.create appengine.versions.create" + gcpFlowRights
	gcpFlowRights = " workflows.workflows.create workflows.workflows.update workflows.executions.create"
	gcpPodRights  = " container.pods.create container.pods.exec container.secrets.get" + gcpMakeRights
	// What makes pods, and what changes it.
	gcpMakeRights = " container.deployments.create container.statefulSets.create container.daemonSets.create container.replicaSets.create" +
		" container.replicationControllers.create container.jobs.create container.cronJobs.create" +
		" container.deployments.update container.statefulSets.update container.daemonSets.update container.replicaSets.update" +
		" container.replicationControllers.update container.jobs.update container.cronJobs.update"
	gcpIssueRights   = " container.serviceAccounts.createToken"
	gcpClusterRights = " container.clusters.update container.clusterRoleBindings.create container.roleBindings.create container.clusterRoles.bind" +
		" container.clusterRoles.escalate container.clusterRoles.update" + gcpIssueRights
	gcpOwnerRights = gcpActAs + " " + gcpShare + " " + gcpEnable + " " + gcpNewKey + " " + gcpRoleUpdate + " " + gcpSetProject + gcpDeployRights + gcpPodRights +
		gcpClusterRights + gcpLoginRights + gcpBindRights
	gcpEditorRights = gcpActAs + " " + gcpNewKey + " " + gcpEnable + gcpDeployRights + gcpPodRights + " container.clusters.update" + gcpLoginRights + gcpBindRights
	gcpLoginRights  = " compute.instances.osLogin compute.instances.osAdminLogin"
	gcpBindRights   = " iam.serviceAccountApiKeyBindings.create"
	gcpAllVMRights  = gcpVMRights + gcpLoginRights + " compute.projects.setCommonInstanceMetadata"
	gcpPoolRights   = "iam.workloadIdentityPoolProviders.create iam.workloadIdentityPoolProviders.update"
)

// gcpRoles has the permissions of predefined roles that a rule here asks for, because a policy
// has only the name of the role. A role with an empty text has none of them. The data is of
// 2026-12-24; an export of the role itself counts more.
var gcpRoles = map[string]string{
	"roles/owner":  gcpOwnerRights,
	"roles/editor": gcpEditorRights,
	"roles/viewer": "",
	"roles/admin":  gcpOwnerRights + " " + gcpSetFolder + " " + gcpSetOrg,
	"roles/writer": gcpEditorRights,
	"roles/reader": "",

	"roles/iam.serviceAccountTokenCreator":       gcpToken + " " + gcpDelegation + " " + gcpSignBlob + " " + gcpSignJwt,
	"roles/iam.serviceAccountUser":               gcpActAs,
	"roles/iam.serviceAccountAdmin":              gcpShare + " " + gcpEnable + " iam.serviceAccountApiKeyBindings.create",
	"roles/iam.serviceAccountKeyAdmin":           gcpNewKey,
	"roles/iam.serviceAccountCreator":            "",
	"roles/iam.serviceAccountOpenIdTokenCreator": "",
	"roles/iam.workloadIdentityUser":             gcpToken,
	"roles/iam.workloadIdentityPoolAdmin":        gcpPoolRights,
	"roles/iam.securityAdmin":                    gcpSetProject + " " + gcpSetFolder + " " + gcpSetOrg + " " + gcpShare,
	"roles/iam.securityReviewer":                 "",
	"roles/iam.roleAdmin":                        gcpRoleUpdate,
	"roles/iam.organizationRoleAdmin":            gcpRoleUpdate,
	"roles/iam.denyAdmin":                        gcpDenyUpdate + " " + gcpDenyDelete,
	"roles/iam.admin":                            gcpActAs + " " + gcpShare + " " + gcpEnable + " " + gcpNewKey + " " + gcpRoleUpdate + gcpBindRights,
	"roles/iam.editor":                           gcpActAs + " " + gcpEnable + " " + gcpNewKey + gcpBindRights,
	"roles/iam.devOps":                           gcpActAs + " " + gcpShare + " " + gcpEnable + gcpBindRights + gcpRunRights + gcpFuncRights + gcpLoginRights + " run.jobs.run cloudbuild.builds.create",
	"roles/iam.dataScientist":                    gcpActAs + gcpRunRights + gcpFuncRights + " run.jobs.run aiplatform.customJobs.create",
	"roles/iam.databasesAdmin":                   gcpActAs,
	"roles/iam.infrastructureAdmin":              gcpAllVMRights + gcpPodRights + gcpClusterRights,
	"roles/iam.networkAdmin":                     gcpAllVMRights,
	"roles/iam.siteReliabilityEngineer":          gcpAllVMRights,
	"roles/iam.mlEngineer":                       gcpRunRights + gcpPodRights + gcpIssueRights + " run.jobs.run dataproc.clusters.create aiplatform.customJobs.create",
	"roles/iam.serviceAccountApiKeyBindingAdmin": gcpBindRights,

	"roles/resourcemanager.projectIamAdmin":   gcpSetProject,
	"roles/resourcemanager.folderIamAdmin":    gcpSetFolder,
	"roles/resourcemanager.folderAdmin":       gcpSetFolder + " " + gcpSetProject,
	"roles/resourcemanager.organizationAdmin": gcpSetOrg + " " + gcpSetFolder + " " + gcpSetProject,
	"roles/resourcemanager.projectCreator":    "",
	"roles/resourcemanager.projectMover":      "",
	"roles/orgpolicy.policyAdmin":             "",

	"roles/compute.admin":                             gcpAllVMRights,
	"roles/compute.instanceAdmin.v1":                  gcpAllVMRights,
	"roles/compute.instanceAdmin":                     gcpVMRights + gcpLoginRights,
	"roles/compute.editor":                            gcpAllVMRights,
	"roles/compute.osLogin":                           "compute.instances.osLogin",
	"roles/compute.osAdminLogin":                      gcpLoginRights,
	"roles/cloudfunctions.admin":                      gcpFuncRights + gcpRunRights + " run.jobs.run",
	"roles/cloudfunctions.developer":                  gcpFuncRights + gcpRunRights + " run.jobs.run",
	"roles/cloudfunctions.editor":                     gcpFuncRights + gcpRunRights + " run.jobs.run",
	"roles/firebase.admin":                            gcpFuncRights + gcpRunRights + " run.jobs.run",
	"roles/firebase.developAdmin":                     gcpFuncRights + gcpRunRights + " run.jobs.run",
	"roles/run.admin":                                 gcpRunRights + " run.jobs.run",
	"roles/run.developer":                             gcpRunRights + " run.jobs.run",
	"roles/run.editor":                                gcpRunRights + " run.jobs.run",
	"roles/run.sourceDeveloper":                       gcpRunRights + " run.jobs.run cloudbuild.builds.create",
	"roles/run.invoker":                               "run.jobs.run",
	"roles/cloudbuild.admin":                          "cloudbuild.builds.create",
	"roles/cloudbuild.editor":                         "cloudbuild.builds.create",
	"roles/cloudbuild.builds.editor":                  "cloudbuild.builds.create",
	"roles/cloudbuild.builds.builder":                 "cloudbuild.builds.create",
	"roles/cloudbuild.serviceAgent":                   gcpToken + " cloudbuild.builds.create",
	"roles/aiplatform.admin":                          "aiplatform.customJobs.create",
	"roles/aiplatform.editor":                         "aiplatform.customJobs.create",
	"roles/aiplatform.user":                           "aiplatform.customJobs.create",
	"roles/notebooks.admin":                           "notebooks.instances.create",
	"roles/notebooks.editor":                          "notebooks.instances.create",
	"roles/notebooks.runner":                          "notebooks.instances.create",
	"roles/batch.admin":                               "batch.jobs.create",
	"roles/batch.jobsAdmin":                           "batch.jobs.create",
	"roles/batch.jobsEditor":                          "batch.jobs.create",
	"roles/workflows.admin":                           gcpFlowRights,
	"roles/workflows.editor":                          gcpFlowRights,
	"roles/workflows.invoker":                         "workflows.executions.create",
	"roles/appengine.admin":                           "appengine.versions.create",
	"roles/appengine.appAdmin":                        "appengine.versions.create",
	"roles/appengine.deployer":                        "appengine.versions.create",
	"roles/appengine.editor":                          "appengine.versions.create",
	"roles/cloudscheduler.admin":                      "cloudscheduler.jobs.create",
	"roles/composer.admin":                            "composer.environments.create",
	"roles/composer.editor":                           "composer.environments.create",
	"roles/composer.environmentAndStorageObjectAdmin": "composer.environments.create",
	"roles/composer.worker":                           "cloudbuild.builds.create" + gcpPodRights + gcpClusterRights,
	"roles/dataflow.admin":                            "dataflow.jobs.create cloudbuild.builds.create",
	"roles/dataflow.developer":                        "dataflow.jobs.create cloudbuild.builds.create",
	"roles/dataproc.admin":                            "dataproc.clusters.create",
	"roles/dataproc.editor":                           "dataproc.clusters.create",
	"roles/deploymentmanager.editor":                  "deploymentmanager.deployments.create deploymentmanager.deployments.update",
	"roles/deploymentmanager.admin":                   "deploymentmanager.deployments.create deploymentmanager.deployments.update",
	"roles/container.admin":                           gcpPodRights + gcpClusterRights,
	"roles/container.editor":                          gcpPodRights + " container.clusters.update",
	"roles/container.clusterAdmin":                    "container.clusters.update",
	"roles/container.developer":                       gcpPodRights + gcpIssueRights,
	"roles/secretmanager.admin":                       "",
	"roles/secretmanager.secretAccessor":              "",
	"roles/backupdr.computeEngineOperator":            gcpActAs + " compute.instances.create compute.instances.setServiceAccount compute.instances.setMetadata",
	"roles/dataproc.hubAgent":                         gcpActAs + " dataproc.clusters.create compute.instances.setMetadata",
	"roles/earthengine.appsPublisher":                 gcpShare + " " + gcpEnable,
	"roles/assuredoss.admin":                          gcpNewKey,
	"roles/securitycenter.admin":                      gcpNewKey,
	"roles/cloudmigration.inframanager":               "compute.instances.create compute.instances.setServiceAccount compute.instances.setMetadata",
	"roles/metastore.migrationAdmin":                  "compute.instances.create compute.instances.setMetadata compute.instanceTemplates.create compute.instanceGroupManagers.create",
	"roles/notebooks.legacyAdmin":                     gcpAllVMRights + " notebooks.instances.create",
}

// gcpAsked has every permission that a rule asks for. All others are not kept.
var gcpAsked = func() map[string]bool {
	out := map[string]bool{}
	for _, rights := range gcpRoles {
		for _, perm := range strings.Fields(rights) {
			out[perm] = true
		}
	}
	return out
}()

// gcpPlain writes a permission as allow policies do. Deny policies put the full name of the
// service in front, and so do allow policies for a few.
func gcpPlain(perm string) string {
	service, rest, ok := strings.Cut(perm, "/")
	if !ok {
		return perm
	}
	service = strings.TrimSuffix(service, ".googleapis.com")
	if service == "cloudresourcemanager" {
		service = "resourcemanager"
	}
	return service + "." + rest
}

// Classes: what a grant on a project, a folder or an organization reaches below it.
const (
	gcpAccounts      = "accounts"
	gcpDisabled      = "disabled"
	gcpProjects      = "projects"
	gcpFolders       = "folders"
	gcpOrganizations = "organizations"
	gcpInstances     = "instances"
	gcpWorkloads     = "workloads"
	gcpIdentities    = "identities"
	gcpPods          = "pods"
	gcpBuilders      = "builders"
	gcpAgents        = "agents"
)

var gcpClassNames = map[string]string{
	gcpAccounts:   "every service account of ",
	gcpDisabled:   "every disabled service account of ",
	gcpProjects:   "every project of ",
	gcpFolders:    "every folder of ",
	gcpInstances:  "every virtual machine of ",
	gcpWorkloads:  "every workload of ",
	gcpIdentities: "every identity of the workload identity pools of ",
	gcpPods:       "every pod identity of the clusters of ",
	gcpBuilders:   "the accounts that builds use by default in ",
	gcpAgents:     "the Google APIs service agents of ",
}

func gcpKind(name string, weight uint8, allows, needs, fix string) *kind {
	return &kind{name: name, provider: GCP, weight: weight, allows: allows, needs: needs, fix: fix}
}

const (
	gcpFixAttach = "Grant Service Account User on the single accounts that are needed instead of the project, and give each workload an account of its own with few rights."
	gcpFixVM     = "Limit who administers virtual machines, and give each machine an account of its own with few rights."
)

// Kinds that follow from the structure and not from a permission.
var (
	gcpWithin   = gcpKind("resource hierarchy", 0, "Control of a resource includes what is below it.", "", "Limit who controls the resource above.")
	gcpStands   = gcpKind("each of them", 0, "The right holds for all of them alike.", "", "Grant the right on single resources instead.")
	gcpBelongs  = gcpKind("member", 0, "A member has every right that its group or set has.", "", "Remove the member, or the rights of the group.")
	gcpRunsWith = gcpKind("attached service account", 0, "Code in the workload gets tokens of the service account from the metadata server.", "",
		"Attach an account that has only the rights that the workload needs.")
	gcpReenable = gcpKind("iam.serviceAccounts.enable", 4, "Enable a disabled service account again and then use it.", "", "Delete service accounts that are not needed any more.")
	gcpWidened  = gcpKind("iam.roles.update", 2, "Add permissions to a custom role that the same principal has.", "The permission is one that custom roles can have.",
		"Separate those who change custom roles from those who have them.")
)

// gcpEditors are the basic roles that give the control of a project without the right to change
// its policy.
var gcpEditors = []string{"roles/editor", "roles/writer"}

// gcpRule is a permission that is enough by itself.
type gcpRule struct {
	perm    string
	kind    *kind
	to      string   // the class that it reaches
	open    string   // what the exports leave open each time
	only    []string // counts only as part of one of these roles
	with    []string // one of these is needed as well, from this role or another one
	instead []string // with one of these in the role, the rule adds nothing
}

var gcpRules = slices.Concat([]gcpRule{
	{perm: gcpSetProject, to: gcpProjects, kind: gcpKind(gcpSetProject, 2, "Change who has which role in the project, with every role for oneself.", "",
		"Replace it by narrower roles, or limit with a condition which roles may be granted.")},
	{perm: gcpSetFolder, to: gcpFolders, kind: gcpKind(gcpSetFolder, 2, "Change who has which role in the folder and all projects below it.", "",
		"Replace it by narrower roles, or limit with a condition which roles may be granted.")},
	{perm: gcpSetOrg, to: gcpOrganizations, kind: gcpKind(gcpSetOrg, 2, "Change who has which role in the whole organization.", "",
		"Keep it with few administrators who use separate accounts for it.")},
	{perm: gcpActAs, to: gcpProjects, only: gcpEditors, kind: gcpKind("roles/editor", 2,
		"Change almost every resource of the project and act as all its service accounts.", "", "Replace the basic role by roles for the services that are needed.")},
	{perm: gcpToken, to: gcpAccounts, kind: gcpKind(gcpToken, 1, "Get access tokens of the service account.", "",
		"Grant Service Account Token Creator or Workload Identity User only on single service accounts and to few principals.")},
	{perm: gcpSignJwt, to: gcpAccounts, instead: []string{gcpToken}, kind: gcpKind(gcpSignJwt, 1, "Sign tokens as the service account.", "",
		"Use a custom role without signing, or grant it only on single service accounts.")},
	{perm: gcpSignBlob, to: gcpAccounts, instead: []string{gcpToken, gcpSignJwt}, kind: gcpKind(gcpSignBlob, 1, "Sign data as the service account, which includes tokens.", "",
		"Use a custom role without signing, or grant it only on single service accounts.")},
	{perm: gcpNewKey, to: gcpAccounts, kind: gcpKind(gcpNewKey, 2, "Create a key of the service account that stays valid.", "No organization policy forbids keys of service accounts.",
		"Remove the right to create keys, and forbid keys of service accounts with an organization policy.")},
	{perm: gcpShare, to: gcpAccounts, kind: gcpKind(gcpShare, 2, "Change who may use the service account, also for oneself.", "",
		"Keep Service Account Admin with a small group of administrators.")},
	{perm: "iam.serviceAccountApiKeyBindings.create", to: gcpAccounts, instead: []string{gcpShare}, open: "check whether an API key that is bound to the service account can act as it",
		kind: gcpKind("iam.serviceAccountApiKeyBindings.create", 2, "Bind an API key to the service account.", "", "Restrict it like the creation of keys.")},
	{perm: gcpEnable, to: gcpDisabled, with: []string{gcpToken, gcpNewKey, gcpShare}, kind: gcpReenable},
	{perm: "iam.workloadIdentityPoolProviders.create", to: gcpIdentities, kind: gcpKind("iam.googleapis.com/workloadIdentityPoolProviders.create", 2,
		"Let a pool trust another token issuer, whose tokens then count as its identities.", "", "Keep pools in a project of their own with few administrators.")},
	{perm: "iam.workloadIdentityPoolProviders.update", to: gcpIdentities, instead: []string{"iam.workloadIdentityPoolProviders.create"},
		kind: gcpKind("iam.googleapis.com/workloadIdentityPoolProviders.update", 2, "Change which token issuer a pool trusts and how it reads the tokens.", "",
			"Keep pools in a project of their own with few administrators.")},
	{perm: "container.pods.create", to: gcpPods, kind: gcpKind("container.pods.create", 3, "Run pods in the clusters of the project with any of their service accounts.",
		"A cluster of the project uses its workload identity pool.", "Give rights in single namespaces with Kubernetes roles instead of a role on the project.")},
	{perm: "container.pods.exec", to: gcpPods, instead: []string{"container.pods.create"}, open: "check whether a pod runs with this identity",
		kind: gcpKind("container.pods.exec", 1, "Run code in the pods of the clusters of the project.", "",
			"Give rights in single namespaces with Kubernetes roles instead of a role on the project.")},
	{perm: "cloudbuild.builds.create", to: gcpBuilders, open: "check which account builds of the project use by default, and whether Service Account User on it is asked for",
		kind: gcpKind("cloudbuild.builds.create", 3, "Run builds, which work with a service account of the project.", "", "Let builds use an account of their own with few rights.")},
	{perm: "deploymentmanager.deployments.create", to: gcpAgents, open: "check whether Deployment Manager is still in use in the project", kind: gcpKind("deploymentmanager.deployments.create", 3,
		"Let Deployment Manager create resources with the rights of the Google APIs service agent.", "", "Switch the API of Deployment Manager off, and take the Editor role from the agent.")},
	{perm: "deploymentmanager.deployments.update", to: gcpAgents, instead: []string{"deploymentmanager.deployments.create"}, open: "check whether Deployment Manager is still in use in the project",
		kind: gcpKind("deploymentmanager.deployments.update", 3, "Let Deployment Manager change resources with the rights of the Google APIs service agent.", "",
			"Switch the API of Deployment Manager off, and take the Editor role from the agent.")},
	{perm: "compute.instances.setMetadata", to: gcpInstances, open: gcpOpenMetadata, kind: gcpMetadata},
	{perm: "compute.projects.setCommonInstanceMetadata", to: gcpInstances, instead: []string{"compute.instances.setMetadata"}, open: gcpOpenMetadata, kind: gcpCommon},
	{perm: "container.serviceAccounts.createToken", to: gcpPods, instead: []string{"container.pods.create"}, kind: gcpKind("container.serviceAccounts.createToken", 1,
		"Issue tokens of the service accounts in the clusters of the project, also for the workload identity pool.", "", "Give rights in single namespaces with Kubernetes roles instead of a role on the project.")},
	{perm: "container.clusterRoleBindings.create", with: []string{"container.clusterRoles.bind"}, to: gcpPods, instead: []string{"container.pods.create"},
		kind: gcpKind("container.clusterRoleBindings.create", 2, "Bind any cluster role in the clusters of the project, also the one of an administrator.", "", "Leave the bindings to few administrators.")},
}, gcpMakes())

// gcpCompanions are the rules that ask for a second permission.
var gcpCompanions = func() []*gcpRule {
	var out []*gcpRule
	for i := range gcpRules {
		if gcpRules[i].with != nil {
			out = append(out, &gcpRules[i])
		}
	}
	return out
}()

// gcpReached has the classes that a rule reaches.
var gcpReached = func() []string {
	var out []string
	for _, rule := range gcpRules {
		if !slices.Contains(out, rule.to) {
			out = append(out, rule.to)
		}
	}
	return out
}()

// gcpMakes has a rule for each permission of gcpMakeRights.
func gcpMakes() []gcpRule {
	var rules []gcpRule
	for _, perm := range strings.Fields(gcpMakeRights) {
		r := gcpRule{perm: perm, to: gcpPods, instead: []string{"container.pods.create"}, kind: gcpKind(perm, 3, "Run pods in the clusters of the project with any of their service accounts.",
			"A cluster of the project uses its workload identity pool.", "Give rights in single namespaces with Kubernetes roles instead of a role on the project.")}
		if made, ok := strings.CutSuffix(perm, ".update"); ok {
			r.open, r.instead = gkeOpenChange, append(r.instead, made+".create")
		}
		rules = append(rules, r)
	}
	return rules
}

const gkeOpenChange = "check whether an object of this kind exists that can be changed"

const gcpOpenMetadata = "check whether a change of the metadata asks for Service Account User on the attached account"

var (
	gcpMetadata = gcpKind("compute.instances.setMetadata", 3, "Change the metadata of a virtual machine, which decides who can log in and what runs at the start.", "", gcpFixVM)
	gcpCommon   = gcpKind("compute.projects.setCommonInstanceMetadata", 3, "Change the metadata that all virtual machines of the project share.", "", gcpFixVM)
)

// gcpAttach is a set of permissions that gives an identity only together with
// iam.serviceAccounts.actAs on it. Of each element one permission is needed.
type gcpAttach struct {
	perms [][]string
	to    string // accounts: any that may be attached; instances: those that exist
	open  string
	kind  *kind
}

func gcpAttaching(name, allows string, perms ...[]string) gcpAttach {
	return gcpAttach{perms: perms, to: gcpAccounts, kind: gcpKind(gcpActAs+" + "+name, 3, allows, "The API of the service is enabled in the project.", gcpFixAttach)}
}

func gcpAttachingIf(open string, a gcpAttach) gcpAttach {
	a.open = open
	return a
}

var gcpAttaches = []gcpAttach{
	gcpAttaching("compute.instances.create", "Create a virtual machine that runs with the service account.", []string{"compute.instances.create"}),
	gcpAttaching("compute.instances.setServiceAccount", "Give a virtual machine another service account.", []string{"compute.instances.setServiceAccount"}),
	gcpAttaching("compute.instanceTemplates.create", "Create a group of virtual machines that run with the service account.",
		[]string{"compute.instanceTemplates.create"}, []string{"compute.instanceGroupManagers.create", "compute.instanceGroupManagers.update"}),
	gcpAttaching("cloudfunctions.functions.create", "Deploy a function that runs with the service account.",
		[]string{"cloudfunctions.functions.create", "cloudfunctions.functions.update"}),
	gcpAttaching("run.services.create", "Deploy a Cloud Run service that runs with the service account.", []string{"run.services.create", "run.services.update"}),
	gcpAttaching("run.jobs.create", "Create and start a Cloud Run job that runs with the service account.", []string{"run.jobs.create", "run.jobs.update"}, []string{"run.jobs.run"}),
	gcpAttaching("cloudbuild.builds.create", "Run a build with the service account.", []string{"cloudbuild.builds.create"}),
	gcpAttaching("composer.environments.create", "Create a Composer environment that runs with the service account.", []string{"composer.environments.create"}),
	gcpAttaching("dataflow.jobs.create", "Start a Dataflow job whose workers run with the service account.", []string{"dataflow.jobs.create"}),
	gcpAttaching("dataproc.clusters.create", "Create a Dataproc cluster that runs with the service account.", []string{"dataproc.clusters.create"}),
	gcpAttaching("cloudscheduler.jobs.create", "Create a scheduled job that calls services as the service account.", []string{"cloudscheduler.jobs.create"}),
	gcpAttaching("aiplatform.customJobs.create", "Start a Vertex AI training job that runs with the service account.", []string{"aiplatform.customJobs.create"}),
	gcpAttaching("notebooks.instances.create", "Create a Workbench instance that runs with the service account.", []string{"notebooks.instances.create"}),
	gcpAttaching("workflows.workflows.create", "Deploy and start a workflow that calls services as the service account.",
		[]string{"workflows.workflows.create", "workflows.workflows.update"}, []string{"workflows.executions.create"}),
	gcpAttachingIf("check whether the service account has the role Batch Agent Reporter, without which no job runs with it",
		gcpAttaching("batch.jobs.create", "Start a Batch job that runs with the service account.", []string{"batch.jobs.create"})),
	gcpAttachingIf("check whether the project has an App Engine application, and whether the principal may build and store a version for it",
		gcpAttaching("appengine.versions.create", "Deploy a version of an App Engine application that runs with the service account.", []string{"appengine.versions.create"})),
	{perms: [][]string{{"compute.instances.setMetadata"}}, to: gcpInstances, kind: gcpMetadata},
	{perms: [][]string{{"compute.projects.setCommonInstanceMetadata"}}, to: gcpInstances, kind: gcpCommon},
	{perms: [][]string{{"compute.instances.osLogin", "compute.instances.osAdminLogin"}}, to: gcpInstances, open: "check whether OS Login is on for the virtual machine",
		kind: gcpKind("compute.instances.osLogin", 1, "Log in to a virtual machine and use its service account there.", "The virtual machine can be reached over the network.", gcpFixVM)},
}

var (
	gcpPublic = &exposure{"A role on a project, a folder, an organization or a service account that everyone has, or everyone with a Google account",
		"Remove allUsers and allAuthenticatedUsers from the policy and name the principals that need the role."}
	gcpWide = &exposure{"One grant that gives the use of all service accounts of a project, a folder or an organization",
		"Grant the role on the single service accounts that are needed."}
	gcpStrongDefault = &exposure{"A default service account with a basic role",
		"Give each workload an account of its own, take the basic role away, and enforce the organization policy that stops automatic grants to default service accounts."}
	gcpOpenIssuer = &exposure{"A workload identity provider that trusts an issuer shared by many tenants and has no attribute condition",
		"Add an attribute condition that names the own organization or repository, and bind single subjects."}
	gcpUnknownRole = &exposure{"A custom role whose permissions are not in the exports, so it is not evaluated",
		"Export the role with its permissions and read it too."}
	gcpAgentRole = &exposure{"A role that is meant for service agents of Google and that another principal has",
		"Replace it by a role that has only the permissions that are needed."}
	gcpDeletedMember = &exposure{"A binding for a principal that is deleted", "Remove the member from the policy."}
	gcpLegacyABAC    = &exposure{"A GKE cluster with legacy authorization, which gives broad rights inside the cluster",
		"Switch legacy authorization off and use Kubernetes roles."}
)

// What was not assessed.
const (
	gcpNoteOrg      = "Google Cloud: organization policies, principal access boundaries and tags are not evaluated"
	gcpNoteNoDeny   = "Google Cloud: the exports have no deny policies, so none are considered"
	gcpNoteUnread   = "Google Cloud: there are deny policies whose rules are not in the exports, so they are not evaluated"
	gcpNoteGroups   = "Google Cloud: the members of some groups are not in the exports; a policy analysis that expands groups has them"
	gcpNoteAbove    = "Google Cloud: the folders and the organization above some projects, or their policies, are not in the exports, so what is inherited from there is missing"
	gcpNotePartial  = "Google Cloud: some policies come from a search and may not be complete"
	gcpNoteRoles    = "Google Cloud: some predefined roles are not known here and count as roles without rights over identities; an export of the role with its permissions is read"
	gcpNoteAccounts = "Google Cloud: the service accounts of some projects are not in the exports, so only those that a policy or a workload names are known"
	gcpNoteDefault  = "Google Cloud: some workloads run with the default service account of a project whose number is not in the exports"
	gcpNoteNumber   = "Google Cloud: the number of some projects is not in the exports, so what the right to run builds or deployments gives there is missing; a list of the projects has the numbers"
	gcpNoteUID      = "Google Cloud: some policies name a service account only by its unique ID, so they are not linked with its address; a list of the service accounts has both"
)

// gcpSharedIssuers give tokens to many tenants, so that the issuer alone says nothing about
// who comes.
var gcpSharedIssuers = map[string]bool{
	"token.actions.githubusercontent.com": true,
	"gitlab.com":                          true,
	"app.terraform.io":                    true,
	"agent.buildkite.com":                 true,
	"accounts.google.com":                 true,
}
