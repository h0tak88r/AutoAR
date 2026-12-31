package cloudgraph

import (
	"slices"
	"strings"
	"testing"
)

// gcpEstate is what the administrator of a small organization exports: two projects in one
// folder, each file as its tool writes it.
var gcpEstate = []export{
	{Origin{Name: "projects.json"}, `[
 {"projectId":"demo-app","projectNumber":"111122223333","name":"Demo App","lifecycleState":"ACTIVE","parent":{"type":"folder","id":"444455556666"}},
 {"projectId":"data-app","projectNumber":"222233334444","name":"Data","lifecycleState":"ACTIVE","parent":{"type":"folder","id":"444455556666"}}]`},
	{Origin{Name: "folders.json"}, `[{"name":"folders/444455556666","displayName":"Apps","parent":"organizations/777788889999","state":"ACTIVE"}]`},
	{Origin{Name: "organizations.json"}, `[{"name":"organizations/777788889999","displayName":"corp.example","directoryCustomerId":"C00000000","state":"ACTIVE"}]`},

	// The policy of one project from its own tool. It does not say which project that is.
	{Origin{Name: "policy-demo-app.json", Subject: "projects/demo-app"}, `{"version":3,"etag":"BwXAAAAAAAA=","bindings":[
 {"role":"roles/run.developer","members":["group:platform@corp.example","user:bo@corp.example"]},
 {"role":"roles/compute.instanceAdmin.v1","members":["serviceAccount:builder@demo-app.iam.gserviceaccount.com"]},
 {"role":"roles/container.developer","members":["user:dan@corp.example"]},
 {"role":"roles/editor","members":["serviceAccount:111122223333-compute@developer.gserviceaccount.com"]},
 {"role":"projects/demo-app/roles/releaser","members":["user:rita@corp.example"]},
 {"role":"projects/demo-app/roles/lost","members":["user:bo@corp.example"]},
 {"role":"roles/viewer","members":["deleted:user:old@corp.example?uid=123456789012345678901"]},
 {"role":"roles/iam.serviceAccountTokenCreator","members":["user:cy@corp.example"],"condition":{"title":"only-web","expression":"resource.name.endsWith('/web')"}},
 {"role":"roles/iam.serviceAccountTokenCreator","members":["user:past@corp.example"],"condition":{"title":"until-2020","expression":"request.time < timestamp(\"2020-01-01T00:00:00Z\")"}},
 {"role":"roles/resourcemanager.projectIamAdmin","members":["user:lead@corp.example"],
  "condition":{"title":"only-viewer","expression":"api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/viewer'])"}}]}`},

	// All others from an asset export, one on each line, with numbers instead of IDs.
	{Origin{Name: "assets.ndjson"}, `{"name":"//cloudresourcemanager.googleapis.com/organizations/777788889999","asset_type":"cloudresourcemanager.googleapis.com/Organization","iam_policy":{"etag":"A","bindings":[{"role":"roles/resourcemanager.organizationAdmin","members":["group:admins@corp.example"]}]},"ancestors":["organizations/777788889999"]}
{"name":"//cloudresourcemanager.googleapis.com/folders/444455556666","asset_type":"cloudresourcemanager.googleapis.com/Folder","iam_policy":{"etag":"A","bindings":[{"role":"roles/resourcemanager.folderAdmin","members":["serviceAccount:release@data-app.iam.gserviceaccount.com"]}]},"ancestors":["folders/444455556666","organizations/777788889999"]}
{"name":"//cloudresourcemanager.googleapis.com/projects/222233334444","asset_type":"cloudresourcemanager.googleapis.com/Project","iam_policy":{"etag":"A","bindings":[{"role":"roles/iam.serviceAccountKeyAdmin","members":["serviceAccount:deploy@demo-app.iam.gserviceaccount.com"]},{"role":"roles/iam.serviceAccountTokenCreator","members":["user:eve@corp.example","user:lead@corp.example"]}],"audit_configs":[{"service":"allServices","audit_log_configs":[{"log_type":1}]}]},"ancestors":["projects/222233334444","folders/444455556666","organizations/777788889999"]}
{"name":"//iam.googleapis.com/projects/demo-app/serviceAccounts/100000000000000000001","asset_type":"iam.googleapis.com/ServiceAccount","iam_policy":{"etag":"A","bindings":[{"role":"roles/iam.serviceAccountUser","members":["group:platform@corp.example"]},{"role":"roles/iam.workloadIdentityUser","members":["serviceAccount:demo-app.svc.id.goog[web/frontend]"]}]},"ancestors":["projects/111122223333","folders/444455556666","organizations/777788889999"]}
{"name":"//storage.googleapis.com/demo-app-assets","asset_type":"storage.googleapis.com/Bucket","iam_policy":{"etag":"CAE=","bindings":[{"role":"roles/storage.legacyBucketOwner","members":["projectOwner:demo-app","projectEditor:demo-app"]}]},"ancestors":["projects/111122223333","folders/444455556666","organizations/777788889999"]}`},
	{Origin{Name: "policy-builder.json", Subject: "builder@demo-app.iam.gserviceaccount.com"}, `{"version":1,"etag":"BwXBBBBBBBB=","bindings":[{"role":"roles/iam.workloadIdentityUser","members":["principalSet://iam.googleapis.com/projects/111122223333/locations/global/workloadIdentityPools/ci-pool/*"]}]}`},

	{Origin{Name: "accounts-demo-app.json"}, `[
 {"name":"projects/demo-app/serviceAccounts/deploy@demo-app.iam.gserviceaccount.com","projectId":"demo-app","uniqueId":"100000000000000000001","email":"deploy@demo-app.iam.gserviceaccount.com"},
 {"name":"projects/demo-app/serviceAccounts/builder@demo-app.iam.gserviceaccount.com","projectId":"demo-app","uniqueId":"100000000000000000002","email":"builder@demo-app.iam.gserviceaccount.com"},
 {"name":"projects/demo-app/serviceAccounts/111122223333-compute@developer.gserviceaccount.com","projectId":"demo-app","uniqueId":"100000000000000000003","email":"111122223333-compute@developer.gserviceaccount.com"}]`},
	{Origin{Name: "accounts-data-app.json"}, `[
 {"name":"projects/data-app/serviceAccounts/release@data-app.iam.gserviceaccount.com","projectId":"data-app","uniqueId":"200000000000000000001","email":"release@data-app.iam.gserviceaccount.com"},
 {"name":"projects/data-app/serviceAccounts/old@data-app.iam.gserviceaccount.com","projectId":"data-app","uniqueId":"200000000000000000002","email":"old@data-app.iam.gserviceaccount.com","disabled":true}]`},
	{Origin{Name: "role-releaser.json"}, `{"name":"projects/demo-app/roles/releaser","title":"Releaser","stage":"GA","etag":"BwXCCCCCCCC=","includedPermissions":["iam.serviceAccounts.list","iam.roles.update"]}`},
	{Origin{Name: "deny-data-app.json"}, `{"name":"policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fdata-app/denypolicies/no-tokens","uid":"00000000-0000-4000-8000-000000000001","kind":"DenyPolicy","rules":[{"denyRule":{
 "deniedPrincipals":["principalSet://goog/public:all"],"exceptionPrincipals":["principal://goog/subject/lead@corp.example"],"deniedPermissions":["iam.googleapis.com/serviceAccounts.getAccessToken","iam.googleapis.com/serviceAccounts.sign*","iam.googleapis.com/serviceAccounts.implicitDelegation"]}}]}`},
	{Origin{Name: "groups.json"}, `{"fullyExplored":true,"mainAnalysis":{"fullyExplored":true,"analysisResults":[{"attachedResourceFullName":"//cloudresourcemanager.googleapis.com/projects/demo-app","fullyExplored":true,"iamBinding":{"role":"roles/run.developer","members":["group:platform@corp.example"]},
 "identityList":{"identities":[{"name":"user:ana@corp.example"}],"groupEdges":[{"sourceNode":"group:platform@corp.example","targetNode":"user:ana@corp.example"}]}}]}}`},

	{Origin{Name: "instances.json"}, `[{"kind":"compute#instance","id":"1000000000000000001","name":"build-1","status":"RUNNING","zone":"https://www.googleapis.com/compute/v1/projects/demo-app/zones/europe-west1-b","selfLink":"https://www.googleapis.com/compute/v1/projects/demo-app/zones/europe-west1-b/instances/build-1","serviceAccounts":[{"email":"deploy@demo-app.iam.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform"]}],"metadata":{"items":[{"key":"startup-script","value":"FAKE-SECRET-MARKER"}]}},
 {"kind":"compute#instance","id":"1000000000000000002","name":"no-identity","status":"TERMINATED","zone":"https://www.googleapis.com/compute/v1/projects/demo-app/zones/europe-west1-b"}]`},
	{Origin{Name: "services.json"}, `[{"apiVersion":"serving.knative.dev/v1","kind":"Service","metadata":{"name":"api","namespace":"111122223333","labels":{"cloud.googleapis.com/location":"europe-west1"}},"spec":{"template":{"spec":{"containers":[{"env":[{"name":"PLAIN","value":"FAKE-SECRET-MARKER"}]}]}}}}]`},
	{Origin{Name: "functions.json"}, `[{"name":"projects/data-app/locations/europe-west1/functions/load","environment":"GEN_2","state":"ACTIVE","serviceConfig":{"serviceAccountEmail":"release@data-app.iam.gserviceaccount.com","environmentVariables":{"DB_PASS":"FAKE-SECRET-MARKER"}}}]`},
	{Origin{Name: "pools.json"}, `[{"name":"projects/111122223333/locations/global/workloadIdentityPools/ci-pool","state":"ACTIVE","displayName":"CI"}]`},
	{Origin{Name: "providers.json"}, `[{"name":"projects/111122223333/locations/global/workloadIdentityPools/ci-pool/providers/ci","state":"ACTIVE","attributeMapping":{"google.subject":"assertion.sub"},"oidc":{"issuerUri":"https://token.actions.githubusercontent.com"}}]`},
	{Origin{Name: "clusters.json"}, `[{"name":"prod","location":"europe-west1","selfLink":"https://container.googleapis.com/v1/projects/demo-app/locations/europe-west1/clusters/prod","workloadIdentityConfig":{"workloadPool":"demo-app.svc.id.goog"},"masterAuth":{"clientKey":"FAKE-SECRET-MARKER"},
 "nodePools":[{"name":"default-pool","config":{"serviceAccount":"default","oauthScopes":["https://www.googleapis.com/auth/cloud-platform"],"workloadMetadataConfig":{"mode":"GCE_METADATA"}}}]}]`},
}

const (
	gcpEstateDeploy  = "gcp:serviceAccount:deploy@demo-app.iam.gserviceaccount.com"
	gcpEstateBuilder = "gcp:serviceAccount:builder@demo-app.iam.gserviceaccount.com"
	gcpEstateRelease = "gcp:serviceAccount:release@data-app.iam.gserviceaccount.com"
	gcpEstateCompute = "gcp:serviceAccount:111122223333-compute@developer.gserviceaccount.com"
	gcpEstateCI      = "gcp:principalSet://iam.googleapis.com/projects/demo-app/locations/global/workloadIdentityPools/ci-pool/*"
	gcpEstateDemo    = "gcp:control:projects/demo-app"
	gcpEstateFolder  = "gcp:control:folders/444455556666"
)

// Ways through the exports of a whole organization, edge by edge with what each rests on.
func TestGCPEstate(t *testing.T) {
	g := graphOf(t, collect(t, gcpEstate...))
	edges := edgeList(g)
	for _, way := range []struct {
		name  string
		edges []string
	}{
		{"a developer gets the folder over a deployment and a key", []string{
			"gcp:user:ana@corp.example [member] gcp:group:platform@corp.example (static_snapshot): belongs to group:platform@corp.example",
			"gcp:group:platform@corp.example [iam.serviceAccounts.actAs + run.services.create] " + gcpEstateDeploy +
				" (static_snapshot): policy of serviceAccounts/deploy@demo-app.iam.gserviceaccount.com: roles/iam.serviceAccountUser; policy of projects/demo-app: roles/run.developer",
			gcpEstateDeploy + " [iam.serviceAccountKeys.create] gcp:accounts:projects/data-app (static_snapshot): policy of projects/data-app: roles/iam.serviceAccountKeyAdmin",
			"gcp:accounts:projects/data-app [each of them] " + gcpEstateRelease + " (static_snapshot): ",
			gcpEstateRelease + " [resourcemanager.folders.setIamPolicy] " + gcpEstateFolder + " (static_snapshot): policy of folders/444455556666: roles/resourcemanager.folderAdmin",
			gcpEstateFolder + " [resource hierarchy] " + gcpEstateDemo + " (static_snapshot): projects/demo-app is in folders/444455556666",
		}},
		{"everyone with a token of the issuer gets a virtual machine, if its metadata is enough", []string{
			gcpEstateCI + " [iam.serviceAccounts.getAccessToken] " + gcpEstateBuilder + " (static_snapshot): policy of serviceAccounts/builder@demo-app.iam.gserviceaccount.com: roles/iam.workloadIdentityUser",
			gcpEstateBuilder + " [compute.instances.setMetadata] gcp:instances:projects/demo-app (conditional): " + gcpOpenMetadata + "; policy of projects/demo-app: roles/compute.instanceAdmin.v1",
			"gcp:instances:projects/demo-app [each of them] gcp:projects/demo-app/zones/europe-west1-b/instances/build-1 (static_snapshot): ",
			"gcp:projects/demo-app/zones/europe-west1-b/instances/build-1 [attached service account] " + gcpEstateDeploy +
				" (static_snapshot): compute instance projects/demo-app/zones/europe-west1-b/instances/build-1 runs with deploy@demo-app.iam.gserviceaccount.com",
		}},
		{"who may run pods gets what the pods may use", []string{
			"gcp:user:dan@corp.example [container.pods.create] gcp:pods:projects/demo-app (static_snapshot): policy of projects/demo-app: roles/container.developer",
			"gcp:pods:projects/demo-app [each of them] gcp:serviceAccount:demo-app.svc.id.goog[web/frontend] (static_snapshot): ",
			"gcp:serviceAccount:demo-app.svc.id.goog[web/frontend] [iam.serviceAccounts.getAccessToken] " + gcpEstateDeploy +
				" (static_snapshot): policy of serviceAccounts/deploy@demo-app.iam.gserviceaccount.com: roles/iam.workloadIdentityUser",
		}},
		{"a condition on the name of the resource stays open", []string{
			"gcp:user:cy@corp.example [iam.serviceAccounts.getAccessToken] gcp:accounts:projects/demo-app (conditional): " +
				"policy of projects/demo-app: roles/iam.serviceAccountTokenCreator, only if resource.name.endsWith('/web')",
		}},
		{"the exception of the deny policy", []string{
			"gcp:user:lead@corp.example [iam.serviceAccounts.getAccessToken] gcp:accounts:projects/data-app (static_snapshot): policy of projects/data-app: roles/iam.serviceAccountTokenCreator",
		}},
		{"a role that its holder can change", []string{
			"gcp:user:rita@corp.example [iam.roles.update] " + gcpEstateDemo + " (static_snapshot): policy of projects/demo-app: projects/demo-app/roles/releaser",
		}},
		{"nodes and a service without an account of their own", []string{
			"gcp:projects/demo-app/locations/europe-west1/clusters/prod/nodePools/default-pool [attached service account] " + gcpEstateCompute +
				" (static_snapshot): node pool projects/demo-app/locations/europe-west1/clusters/prod/nodePools/default-pool runs with 111122223333-compute@developer.gserviceaccount.com",
			"gcp:projects/demo-app/locations/europe-west1/services/api [attached service account] " + gcpEstateCompute +
				" (conditional): run service projects/demo-app/locations/europe-west1/services/api runs with 111122223333-compute@developer.gserviceaccount.com; the export names no service account for it: check whether it runs with the default one",
			gcpEstateCompute + " [roles/editor] " + gcpEstateDemo + " (static_snapshot): policy of projects/demo-app: roles/editor",
		}},
	} {
		for _, edge := range way.edges {
			if !slices.Contains(edges, edge) {
				from, _, _ := strings.Cut(edge, " [")
				t.Errorf("%s: missing\n%s\nthere is\n%s", way.name, edge, strings.Join(slices.DeleteFunc(slices.Clone(edges), func(s string) bool { return !strings.HasPrefix(s, from+" [") }), "\n"))
			}
		}
	}
	if !reaches(g, "gcp:user:ana@corp.example", gcpEstateDemo) {
		t.Error("the edges do not make one way")
	}

	const eve, lead = "gcp:user:eve@corp.example", "gcp:user:lead@corp.example"
	if got := blockedBy(g, eve, gcpToken, "gcp:accounts:projects/data-app"); got != "deny policy no-tokens on projects/data-app" {
		t.Errorf("eve is stopped by %q", got)
	}
	if got := blockedBy(g, lead, gcpSetProject, gcpEstateDemo); got != "policy of projects/demo-app: roles/resourcemanager.projectIamAdmin, limited to grants of roles that reach no identity" {
		t.Errorf("lead is stopped by %q", got)
	}
	// A denied right, half a right, a grant that expired, a role that nobody exported, a deleted
	// member and a machine without an identity.
	for _, id := range []string{eve, "gcp:user:bo@corp.example", "gcp:user:past@corp.example", "gcp:projects/demo-app/zones/europe-west1-b/instances/no-identity"} {
		if i, ok := g.index[id]; !ok || g.out[i] != g.out[i+1] {
			t.Errorf("%s: there %v, and nothing may start there", id, ok)
		}
	}
	for _, n := range g.nodes {
		if strings.Contains(n.id, "old@corp.example") {
			t.Errorf("a deleted member has the node %s", n.id)
		}
	}
	if admins := g.nodes[g.index["gcp:group:admins@corp.example"]]; !admins.target || g.nodes[g.index[gcpEstateCI]].start != startPublic {
		t.Error("the administrators are no target, or the pool is not open to everyone")
	}

	got := map[string][]string{}
	for _, x := range g.exposed {
		got[x.title] = x.names
	}
	for e, want := range map[*exposure]string{
		gcpOpenIssuer:    "projects/demo-app/locations/global/workloadIdentityPools/ci-pool/providers/ci",
		gcpStrongDefault: "roles/editor on projects/demo-app for serviceAccount:111122223333-compute@developer.gserviceaccount.com",
		gcpUnknownRole:   "projects/demo-app/roles/lost",
		gcpDeletedMember: "roles/viewer on projects/demo-app",
	} {
		if !slices.Equal(got[e.title], []string{want}) {
			t.Errorf("%s: %q, want %q", e.title, got[e.title], want)
		}
	}
	for _, name := range []string{
		"roles/editor on projects/demo-app for serviceAccount:111122223333-compute@developer.gserviceaccount.com",
		"roles/iam.serviceAccountKeyAdmin on projects/data-app for serviceAccount:deploy@demo-app.iam.gserviceaccount.com",
	} {
		if !slices.Contains(got[gcpWide.title], name) {
			t.Errorf("not shown: %s in %q", name, got[gcpWide.title])
		}
	}
	if want := []string{gcpNoteOrg, gcpNoteGroups}; !slices.Equal(g.notes, want) {
		t.Errorf("notes %q, want %q", g.notes, want)
	}
}

// The order of the exports does not change what they mean.
func TestGCPEstateOrder(t *testing.T) {
	want := edgeList(graphOf(t, collect(t, gcpEstate...)))
	back := slices.Clone(gcpEstate)
	slices.Reverse(back)
	if got := edgeList(graphOf(t, collect(t, back...))); !slices.Equal(got, want) {
		t.Errorf("backwards there are %d edges and not %d", len(got), len(want))
	}
}
