package cloudgraph

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// gcpDemo is the policy of a project, which does not name the project.
const gcpDemo = `{"version":3,"etag":"BwXAAAAAAAA=","bindings":[
 {"role":"roles/iam.serviceAccountUser","members":["user:dev@corp.example"]},
 {"role":"roles/viewer","members":["deleted:user:old@corp.example?uid=123456789012345678901"]},
 {"role":"roles/resourcemanager.projectIamAdmin","members":["user:lead@corp.example"],
  "condition":{"title":"FAKE-SECRET-MARKER","description":"FAKE-SECRET-MARKER","expression":"api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/viewer'])"}}],
 "auditConfigs":[{"service":"FAKE-SECRET-MARKER"}]}`

const gcpDenied = `{"name":"policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fdemo-app/denypolicies/no-tokens","kind":"DenyPolicy","displayName":"FAKE-SECRET-MARKER","annotations":{"a":"FAKE-SECRET-MARKER"},
 "rules":[{"description":"FAKE-SECRET-MARKER","denyRule":{"deniedPrincipals":["principalSet://goog/public:all"],"exceptionPrincipals":["principal://goog/subject/lead@corp.example"],
  "deniedPermissions":["iam.googleapis.com/serviceAccounts.*"],"exceptionPermissions":["iam.googleapis.com/serviceAccounts.get"],
  "denialCondition":{"title":"FAKE-SECRET-MARKER","expression":"resource.matchTag('env', 'prod')"}}}]}`

const gcpCIPool = `projects/111122223333/locations/global/workloadIdentityPools/ci-pool`

// gcpCases are exports of every kind and everything that has to be kept of them, one line for
// each entry.
var gcpCases = []struct {
	name, kind string
	export     export
	want       []string
}{
	{"policy of a project", "gcp iam policy", export{Origin{Subject: "projects/demo-app"}, gcpDemo}, []string{
		`gcp.policy projects/demo-app {"bindings":[{"role":"roles/iam.serviceAccountUser","members":["user:dev@corp.example"]},` +
			`{"role":"roles/viewer","members":["deleted:user:old@corp.example?uid=123456789012345678901"]},` +
			`{"role":"roles/resourcemanager.projectIamAdmin","members":["user:lead@corp.example"],"condition":"api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/viewer'])"}]}`,
	}},
	{"empty policy", "gcp iam policy", export{Origin{Subject: "folders/444455556666"}, `{"etag":"ACAB"}`}, []string{
		`gcp.policy folders/444455556666 {}`,
	}},
	{"policy of a service account", "gcp iam policy", export{Origin{Subject: "Deploy@demo-app.iam.gserviceaccount.com"},
		`{"version":1,"etag":"BwXBBBBBBBB=","bindings":[{"role":"roles/iam.workloadIdentityUser","members":["serviceAccount:demo-app.svc.id.goog[web/frontend]","principalSet://iam.googleapis.com/` + gcpCIPool + `/*"]}]}`}, []string{
		`gcp.policy serviceAccounts/deploy@demo-app.iam.gserviceaccount.com {"bindings":[{"role":"roles/iam.workloadIdentityUser","members":["serviceAccount:demo-app.svc.id.goog[web/frontend]","principalSet://iam.googleapis.com/` + gcpCIPool + `/*"]}]}`,
	}},
	{"condition that the export lost", "gcp iam policy", export{Origin{Subject: "organizations/777788889999"},
		`{"etag":"A","bindings":[{"role":"roles/editor_withcond_0123456789abcdef0123","members":["group:ops@corp.example"]},
		 {"role":"roles/owner","members":["group:ops@corp.example"],"condition":{"title":"FAKE-SECRET-MARKER"}},
		 {"role":"roles/viewer","members":"group:ops@corp.example","condition":null}]}`}, []string{
		`gcp.policy organizations/777788889999 {"bindings":[{"role":"roles/editor","members":["group:ops@corp.example"],"condition":"a condition holds that is not in the export"},` +
			`{"role":"roles/owner","members":["group:ops@corp.example"],"condition":"a condition holds that is not in the export"},` +
			`{"role":"roles/viewer","members":["group:ops@corp.example"]}]}`,
	}},
	{"policies of the ancestors", "gcp ancestor policy", export{data: `[{"id":"demo-app","type":"project","policy":{"etag":"ACAB"}},
		{"id":"demo-app","type":"project","policy":` + gcpDenied + `},
		{"id":"444455556666","type":"folder","policy":{"etag":"ACAB","bindings":[{"role":"roles/editor","members":["group:platform@corp.example"]}]}},
		{"id":777788889999,"type":"organization","policy":null},
		{"id":"other-app","type":"project","policy":{"etag":"ACAB"}},
		{"id":"888899990000","type":"organization","policy":{"etag":"ACAB"}}]`}, []string{
		`gcp.deny policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fdemo-app/denypolicies/no-tokens ` + gcpDeniedKept,
		`gcp.policy folders/444455556666 {"bindings":[{"role":"roles/editor","members":["group:platform@corp.example"]}]}`,
		`gcp.policy organizations/888899990000 {}`,
		`gcp.policy projects/demo-app {}`,
		`gcp.policy projects/other-app {}`,
		`gcp.resource folders/444455556666 {"parent":"organizations/777788889999"}`,
		`gcp.resource organizations/777788889999 {}`,
		`gcp.resource organizations/888899990000 {}`,
		`gcp.resource projects/demo-app {"parent":"folders/444455556666"}`,
		`gcp.resource projects/other-app {"parent":"organizations/888899990000"}`,
	}},
	{"service accounts", "gcp service account", export{data: `[{"name":"projects/demo-app/serviceAccounts/deploy@demo-app.iam.gserviceaccount.com","projectId":"demo-app","uniqueId":"100000000000000000001","email":"Deploy@demo-app.iam.gserviceaccount.com","displayName":"FAKE-SECRET-MARKER","description":"FAKE-SECRET-MARKER","oauth2ClientId":"1"},
		{"name":"projects/demo-app/serviceAccounts/old@demo-app.iam.gserviceaccount.com","uniqueId":100000000000000000002,"email":"old@demo-app.iam.gserviceaccount.com","disabled":true}]`}, []string{
		`gcp.account deploy@demo-app.iam.gserviceaccount.com {"project":"demo-app","unique_id":"100000000000000000001"}`,
		`gcp.account old@demo-app.iam.gserviceaccount.com {"project":"demo-app","unique_id":"100000000000000000002","disabled":true}`,
	}},
	{"role", "gcp role", export{data: `{"name":"projects/demo-app/roles/releaser","title":"Releaser","description":"FAKE-SECRET-MARKER","stage":"GA","etag":"A","includedPermissions":["iam.serviceAccounts.actAs","iam.googleapis.com/workloadIdentityPoolProviders.create"]}`}, []string{
		`gcp.role projects/demo-app/roles/releaser {"permissions":["iam.serviceAccounts.actAs","iam.googleapis.com/workloadIdentityPoolProviders.create"],"listed":true}`,
	}},
	{"list of roles", "gcp role", export{data: `[{"name":"roles/owner","title":"Owner","stage":"GA"},
		{"name":"organizations/777788889999/roles/a","deleted":true},{"name":"projects/demo-app/roles/b","stage":"DISABLED","includedPermissions":[]}]`}, []string{
		`gcp.role organizations/777788889999/roles/a {"disabled":true}`,
		`gcp.role projects/demo-app/roles/b {"listed":true,"disabled":true}`,
		`gcp.role roles/owner {}`,
	}},
	{"policy search", "gcp policy search", export{data: `[{"resource":"//cloudresourcemanager.googleapis.com/projects/demo-app","assetType":"cloudresourcemanager.googleapis.com/Project","project":"projects/111122223333","folders":["folders/444455556666"],"organization":"organizations/777788889999","policy":{"bindings":[{"role":"roles/editor","members":["serviceAccount:111122223333-compute@developer.gserviceaccount.com"]}]}},
		{"resource":"//cloudresourcemanager.googleapis.com/folders/123412341234","folders":["folders/123412341234","folders/444455556666"],"organization":"organizations/777788889999","policy":{"bindings":[{"role":"roles/viewer","members":["domain:corp.example"]}]}},
		{"resource":"//cloudresourcemanager.googleapis.com/projects/flat-app","project":"projects/999900001111","organization":"organizations/777788889999","policy":{}}]`}, []string{
		`gcp.policy folders/123412341234 {"bindings":[{"role":"roles/viewer","members":["domain:corp.example"]}],"partial":true}`,
		`gcp.policy projects/demo-app {"bindings":[{"role":"roles/editor","members":["serviceAccount:111122223333-compute@developer.gserviceaccount.com"]}],"partial":true}`,
		`gcp.policy projects/flat-app {"partial":true}`,
		`gcp.resource folders/444455556666 {"parent":"organizations/777788889999"}`,
		`gcp.resource organizations/777788889999 {}`,
		`gcp.resource projects/demo-app {"number":"111122223333","parent":"folders/444455556666"}`,
		`gcp.resource projects/flat-app {"number":"999900001111","parent":"organizations/777788889999"}`,
	}},
	{"policy analysis", "gcp policy analysis", export{data: `{"fullyExplored":true,"mainAnalysis":{"fullyExplored":true,"analysisResults":[
		{"attachedResourceFullName":"//cloudresourcemanager.googleapis.com/projects/demo-app","iamBinding":{"role":"roles/editor","members":["group:platform@corp.example"]},
		 "identityList":{"identities":[{"name":"user:ana@corp.example"}],"groupEdges":[{"sourceNode":"group:Platform@corp.example","targetNode":"user:ana@corp.example"},{"sourceNode":"group:platform@corp.example","targetNode":"group:core@corp.example"},{"sourceNode":"group:platform@corp.example","targetNode":"user:ana@corp.example"}]}},
		{"attachedResourceFullName":"//cloudresourcemanager.googleapis.com/projects/demo-app","iamBinding":{"role":"roles/viewer","members":["user:bo@corp.example"]}},
		{"attachedResourceFullName":"//cloudresourcemanager.googleapis.com/projects/demo-app","iamBinding":{"role":"roles/viewer","members":["user:bo@corp.example"]}}]},
		"serviceAccountImpersonationAnalysis":[{"analysisResults":[{"attachedResourceFullName":"//iam.googleapis.com/projects/demo-app/serviceAccounts/deploy@demo-app.iam.gserviceaccount.com","iamBinding":{"role":"roles/iam.serviceAccountTokenCreator","members":["user:ana@corp.example"]},
		 "identityList":{"groupEdges":[{"sourceNode":"group:core@corp.example","targetNode":"user:cy@corp.example"}]}}]}],"nonCriticalErrors":[{"message":"FAKE-SECRET-MARKER"}]}`}, []string{
		`gcp.group core@corp.example {"members":["user:cy@corp.example"]}`,
		`gcp.group platform@corp.example {"members":["group:core@corp.example","user:ana@corp.example"]}`,
		`gcp.policy projects/demo-app {"bindings":[{"role":"roles/editor","members":["group:platform@corp.example"]},{"role":"roles/viewer","members":["user:bo@corp.example"]}],"partial":true}`,
		`gcp.policy serviceAccounts/deploy@demo-app.iam.gserviceaccount.com {"bindings":[{"role":"roles/iam.serviceAccountTokenCreator","members":["user:ana@corp.example"]}],"partial":true}`,
	}},
	{"policy analysis in the shorter form", "gcp policy analysis", export{data: `[
		{"ACLs":[{"identities":[{"name":"user:ana@corp.example"}]}],"policy":{"attachedResource":"//cloudresourcemanager.googleapis.com/folders/444455556666","binding":{"role":"roles/owner","members":["user:ana@corp.example"]}}},
		{"ACLs":[],"policy":{"attachedResource":"//cloudresourcemanager.googleapis.com/folders/444455556666","binding":{"role":"roles/viewer","members":["user:bo@corp.example"]}}}]`}, []string{
		`gcp.policy folders/444455556666 {"bindings":[{"role":"roles/owner","members":["user:ana@corp.example"]},{"role":"roles/viewer","members":["user:bo@corp.example"]}],"partial":true}`,
	}},
	{"asset export", "gcp asset", export{data: `{"name":"//cloudresourcemanager.googleapis.com/projects/demo-app","asset_type":"cloudresourcemanager.googleapis.com/Project","iam_policy":{"version":1,"etag":"A","bindings":[{"role":"roles/owner","members":["user:lead@corp.example"]}],"audit_configs":[{"service":"FAKE-SECRET-MARKER","audit_log_configs":[{"log_type":1}]}]},"ancestors":["projects/111122223333","folders/444455556666","organizations/777788889999"]}
{"name":"//storage.googleapis.com/demo-app-assets","asset_type":"storage.googleapis.com/Bucket","iam_policy":{"etag":"CAE=","bindings":[{"role":"roles/storage.legacyBucketOwner","members":["projectOwner:demo-app"]}]},"ancestors":["projects/999900001111","organizations/777788889999"],"resource":{"data":{"a":"FAKE-SECRET-MARKER"}}}
{"name":"//iam.googleapis.com/projects/other-app/serviceAccounts/100000000000000000003","asset_type":"iam.googleapis.com/ServiceAccount","iam_policy":{},"ancestors":["projects/222233334444"]}
{"name":"//iam.googleapis.com/` + gcpCIPool + `","asset_type":"iam.googleapis.com/WorkloadIdentityPool","iam_policy":{}}`}, []string{
		`gcp.policy //storage.googleapis.com/demo-app-assets {"bindings":[{"role":"roles/storage.legacyBucketOwner","members":["projectOwner:demo-app"]}]}`,
		`gcp.policy projects/111122223333/locations/global/workloadIdentityPools/ci-pool {}`,
		`gcp.policy projects/demo-app {"bindings":[{"role":"roles/owner","members":["user:lead@corp.example"]}]}`,
		`gcp.policy serviceAccounts/100000000000000000003 {}`,
		`gcp.resource folders/444455556666 {"parent":"organizations/777788889999"}`,
		`gcp.resource organizations/777788889999 {}`,
		`gcp.resource projects/999900001111 {"parent":"organizations/777788889999"}`,
		`gcp.resource projects/demo-app {"number":"111122223333","parent":"folders/444455556666"}`,
		`gcp.resource projects/other-app {"number":"222233334444"}`,
	}},
	{"asset list", "gcp asset", export{data: `{"readTime":"2026-01-01T00:00:00Z","assets":[{"name":"//cloudresourcemanager.googleapis.com/projects/111122223333","assetType":"cloudresourcemanager.googleapis.com/Project","iamPolicy":{"bindings":[{"role":"roles/owner","members":["user:lead@corp.example"]}]},"ancestors":["projects/111122223333","organizations/777788889999"]}]}`}, []string{
		`gcp.policy projects/111122223333 {"bindings":[{"role":"roles/owner","members":["user:lead@corp.example"]}]}`,
		`gcp.resource organizations/777788889999 {}`,
		`gcp.resource projects/111122223333 {"parent":"organizations/777788889999"}`,
	}},
	{"instances", "gcp compute instance", export{data: `[{"kind":"compute#instance","id":"1","name":"build-1","status":"RUNNING","description":"FAKE-SECRET-MARKER","zone":"https://www.googleapis.com/compute/v1/projects/demo-app/zones/europe-west1-b","selfLink":"https://www.googleapis.com/compute/v1/projects/demo-app/zones/europe-west1-b/instances/build-1","serviceAccounts":[{"email":"deploy@demo-app.iam.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform"]}],
		"labels":{"a":"FAKE-SECRET-MARKER"},"metadata":{"items":[{"key":"startup-script","value":"FAKE-SECRET-MARKER"}]}},
		{"kind":"compute#instance","name":"no-identity","status":"TERMINATED","zone":"https://www.googleapis.com/compute/v1/projects/demo-app/zones/europe-west1-b"}]`}, []string{
		`gcp.workload projects/demo-app/zones/europe-west1-b/instances/build-1 {"kind":"compute instance","name":"build-1","account":"deploy@demo-app.iam.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform"],"state":"running"}`,
		`gcp.workload projects/demo-app/zones/europe-west1-b/instances/no-identity {"kind":"compute instance","name":"no-identity","state":"terminated"}`,
	}},
	{"functions of both generations", "gcp function", export{data: `[{"name":"projects/demo-app/locations/europe-west1/functions/new-fn","environment":"GEN_2","state":"ACTIVE","buildConfig":{"serviceAccount":"projects/demo-app/serviceAccounts/builder@demo-app.iam.gserviceaccount.com","environmentVariables":{"NPM":"FAKE-SECRET-MARKER"},"sourceToken":"FAKE-SECRET-MARKER"},"serviceConfig":{"serviceAccountEmail":"deploy@demo-app.iam.gserviceaccount.com","environmentVariables":{"DB_PASS":"FAKE-SECRET-MARKER"}}},
		{"name":"projects/demo-app/locations/europe-west1/functions/new-default","serviceConfig":{}},
		{"name":"projects/demo-app/locations/europe-west1/functions/old-fn","status":"ACTIVE","serviceAccountEmail":"run@demo-app.iam.gserviceaccount.com","environmentVariables":{"API_KEY":"FAKE-SECRET-MARKER"},"sourceUploadUrl":"https://example.invalid/upload?sig=FAKE-SECRET-MARKER"},
		{"name":"projects/demo-app/locations/europe-west1/functions/old-default","environment":"GEN_1","serviceConfig":{}}]`}, []string{
		`gcp.workload projects/demo-app/locations/europe-west1/functions/new-default {"kind":"function","name":"new-default","account":"default"}`,
		`gcp.workload projects/demo-app/locations/europe-west1/functions/new-fn {"kind":"function","name":"new-fn","account":"deploy@demo-app.iam.gserviceaccount.com","state":"active"}`,
		`gcp.workload projects/demo-app/locations/europe-west1/functions/old-default {"kind":"function","name":"old-default","account":"demo-app@appspot.gserviceaccount.com"}`,
		`gcp.workload projects/demo-app/locations/europe-west1/functions/old-fn {"kind":"function","name":"old-fn","account":"run@demo-app.iam.gserviceaccount.com","state":"active"}`,
	}},
	{"run services", "gcp run service", export{data: `[{"apiVersion":"serving.knative.dev/v1","kind":"Service","metadata":{"name":"api","namespace":"111122223333","annotations":{"a":"FAKE-SECRET-MARKER"},"labels":{"cloud.googleapis.com/location":"europe-west1"}},"spec":{"template":{"spec":{"serviceAccountName":"deploy@demo-app.iam.gserviceaccount.com","containers":[{"args":["FAKE-SECRET-MARKER"],"env":[{"name":"PLAIN","value":"FAKE-SECRET-MARKER"}]}]}}}},
		{"apiVersion":"serving.knative.dev/v1","kind":"Service","metadata":{"name":"plain","namespace":"111122223333","labels":{"cloud.googleapis.com/location":"europe-west1"}},"spec":{}},
		{"name":"projects/demo-app/locations/europe-west1/services/web","template":{"serviceAccount":"web@demo-app.iam.gserviceaccount.com","containers":[{"env":[{"name":"A","value":"FAKE-SECRET-MARKER"}]}]}}]`}, []string{
		`gcp.workload projects/111122223333/locations/europe-west1/services/api {"kind":"run service","name":"api","account":"deploy@demo-app.iam.gserviceaccount.com"}`,
		`gcp.workload projects/111122223333/locations/europe-west1/services/plain {"kind":"run service","name":"plain","account":"111122223333-compute@developer.gserviceaccount.com","assumed":true}`,
		`gcp.workload projects/demo-app/locations/europe-west1/services/web {"kind":"run service","name":"web","account":"web@demo-app.iam.gserviceaccount.com"}`,
	}},
	{"pools", "gcp workload identity pool", export{data: `[{"name":"` + gcpCIPool + `","state":"ACTIVE","displayName":"FAKE-SECRET-MARKER"},
		{"name":"` + gcpCIPool + `-2","state":"DELETED"},{"name":"` + gcpCIPool + `-3","disabled":true}]`}, []string{
		`gcp.pool ` + gcpCIPool + ` {}`, `gcp.pool ` + gcpCIPool + `-2 {"disabled":true}`, `gcp.pool ` + gcpCIPool + `-3 {"disabled":true}`,
	}},
	{"providers", "gcp workload identity provider", export{data: `[{"name":"` + gcpCIPool + `/providers/ci","state":"ACTIVE","description":"FAKE-SECRET-MARKER","attributeMapping":{"google.subject":"assertion.sub","attribute.repository":"assertion.repository"},"attributeCondition":"assertion.owner == 'corp'","oidc":{"issuerUri":"https://ci.example.invalid/Path","allowedAudiences":["corp"],"jwksJson":"FAKE-SECRET-MARKER"}},
		{"name":"` + gcpCIPool + `/providers/cloud","disabled":true,"aws":{"accountId":"111122223333"}},
		{"name":"` + gcpCIPool + `/providers/idp","attributeCondition":{},"saml":{"idpMetadataXml":"FAKE-SECRET-MARKER"}}]`}, []string{
		`gcp.provider ` + gcpCIPool + `/providers/ci {"issuer":"ci.example.invalid/Path","audiences":["corp"],"mapping":{"attribute.repository":"assertion.repository","google.subject":"assertion.sub"},"condition":"assertion.owner == 'corp'"}`,
		`gcp.provider ` + gcpCIPool + `/providers/cloud {"issuer":"aws:111122223333","disabled":true}`,
		`gcp.provider ` + gcpCIPool + `/providers/idp {"condition":"a condition holds that is not in the export"}`,
	}},
	{"clusters", "gcp cluster", export{data: `[{"name":"prod","location":"europe-west1","selfLink":"https://container.googleapis.com/v1/projects/demo-app/locations/europe-west1/clusters/prod","legacyAbac":{"enabled":true},"workloadIdentityConfig":{"workloadPool":"demo-app.svc.id.goog"},"masterAuth":{"password":"FAKE-SECRET-MARKER","clientKey":"FAKE-SECRET-MARKER"},
		"nodePools":[{"name":"default-pool","status":"RUNNING","config":{"serviceAccount":"default","oauthScopes":["https://www.googleapis.com/auth/cloud-platform"],"workloadMetadataConfig":{"mode":"GCE_METADATA"},"metadata":{"note":"FAKE-SECRET-MARKER"}}},{"name":"safe-pool","config":{"serviceAccount":"nodes@demo-app.iam.gserviceaccount.com","workloadMetadataConfig":{"mode":"GKE_METADATA"}}},{"name":"bare-pool"}]},
		{"name":"zonal","currentMasterVersion":"1.34","selfLink":"https://container.googleapis.com/v1/projects/demo-app/zones/europe-west1-b/clusters/zonal","legacyAbac":{}},
		{"name":"auto","currentMasterVersion":"1.34","autopilot":{"enabled":true},"selfLink":"https://container.googleapis.com/v1/projects/demo-app/locations/europe-west1/clusters/auto"}]`}, []string{
		`gcp.cluster projects/demo-app/locations/europe-west1-b/clusters/zonal {"name":"zonal","project":"demo-app"}`,
		`gcp.cluster projects/demo-app/locations/europe-west1/clusters/auto {"name":"auto","project":"demo-app","pool":"demo-app.svc.id.goog"}`,
		`gcp.cluster projects/demo-app/locations/europe-west1/clusters/prod {"name":"prod","project":"demo-app","pool":"demo-app.svc.id.goog","abac":true}`,
		`gcp.workload projects/demo-app/locations/europe-west1/clusters/prod/nodePools/bare-pool {"kind":"node pool","name":"prod/bare-pool","account":"default","assumed":true,"cluster":"projects/demo-app/locations/europe-west1/clusters/prod"}`,
		`gcp.workload projects/demo-app/locations/europe-west1/clusters/prod/nodePools/default-pool {"kind":"node pool","name":"prod/default-pool","account":"default","scopes":["https://www.googleapis.com/auth/cloud-platform"],"state":"running","cluster":"projects/demo-app/locations/europe-west1/clusters/prod","metadata":"gce_metadata"}`,
		`gcp.workload projects/demo-app/locations/europe-west1/clusters/prod/nodePools/safe-pool {"kind":"node pool","name":"prod/safe-pool","account":"nodes@demo-app.iam.gserviceaccount.com","cluster":"projects/demo-app/locations/europe-west1/clusters/prod","metadata":"gke_metadata"}`,
	}},
	{"deny policy", "gcp deny policy", export{data: gcpDenied}, []string{
		`gcp.deny policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fdemo-app/denypolicies/no-tokens ` + gcpDeniedKept,
	}},
	{"list of deny policies", "gcp deny policy", export{data: `[{"name":"policies/cloudresourcemanager.googleapis.com%2Forganizations%2F777788889999/denypolicies/a","kind":"DenyPolicy"},
		{"name":"policies/cloudresourcemanager.googleapis.com%2Ffolders%2F444455556666/denypolicies/b","deleteTime":"2026-01-01T00:00:00Z"}]`}, []string{
		`gcp.deny policies/cloudresourcemanager.googleapis.com%2Ffolders%2F444455556666/denypolicies/b {"resource":"folders/444455556666"}`,
		`gcp.deny policies/cloudresourcemanager.googleapis.com%2Forganizations%2F777788889999/denypolicies/a {"resource":"organizations/777788889999","unread":true}`,
	}},
	{"projects", "gcp project", export{data: `[{"projectId":"demo-app","projectNumber":"111122223333","name":"Demo App","labels":{"a":"FAKE-SECRET-MARKER"},"parent":{"type":"folder","id":"444455556666"}},
		{"projectId":"new-app","name":"projects/222233334444","displayName":"New App","parent":"organizations/777788889999"}]`}, []string{
		`gcp.resource projects/demo-app {"name":"Demo App","number":"111122223333","parent":"folders/444455556666"}`,
		`gcp.resource projects/new-app {"name":"New App","number":"222233334444","parent":"organizations/777788889999"}`,
	}},
	{"folders and organizations", "gcp folder or organization", export{data: `[{"name":"folders/444455556666","displayName":"Apps","parent":"organizations/777788889999"},{"name":"organizations/777788889999","displayName":"corp.example"}]`}, []string{
		`gcp.resource folders/444455556666 {"name":"Apps","parent":"organizations/777788889999"}`,
		`gcp.resource organizations/777788889999 {"name":"corp.example"}`,
	}},
}

const gcpDeniedKept = `{"resource":"projects/demo-app","rules":[{"principals":["principalSet://goog/public:all"],"except_principals":["principal://goog/subject/lead@corp.example"],` +
	`"permissions":["iam.googleapis.com/serviceAccounts.*"],"except_permissions":["iam.googleapis.com/serviceAccounts.get"],"condition":"resource.matchTag('env', 'prod')"}]}`

// gcpEntries writes every entry as one line, in order.
func gcpEntries(c *Collector) []string {
	var out []string
	for e, raw := range c.entries {
		out = append(out, e.kind+" "+e.key+" "+string(raw))
	}
	slices.Sort(out)
	return out
}

func gcpRead(t testing.TB, c *Collector, e export) (Source, error) {
	t.Helper()
	return c.Read(context.Background(), e.Origin, strings.NewReader(e.data))
}

func TestGCPExports(t *testing.T) {
	for _, tc := range gcpCases {
		t.Run(tc.name, func(t *testing.T) {
			c := collect(t, tc.export)
			if got := gcpEntries(c); !slices.Equal(got, tc.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
			if s := c.Sources[0]; !slices.Equal(s.Kinds, []string{tc.kind}) || s.Skipped != 0 || s.Partial || s.Hint != "" {
				t.Errorf("source: %+v", s)
			}
			for reason, n := range c.left {
				if reason != leftFolders {
					t.Errorf("%d %s", n, reason)
				}
			}
			// The same export once more changes nothing.
			if _, err := gcpRead(t, c, tc.export); err != nil || !slices.Equal(gcpEntries(c), tc.want) {
				t.Errorf("read twice: %v\n%s", err, strings.Join(gcpEntries(c), "\n"))
			}
		})
	}
}

func TestGCPPolicySubject(t *testing.T) {
	for subject, want := range map[string]string{
		"projects/demo-app": "projects/demo-app",
		"//cloudresourcemanager.googleapis.com/organizations/777788889999":                        "organizations/777788889999",
		"serviceAccount:a@demo-app.iam.gserviceaccount.com":                                       "serviceAccounts/a@demo-app.iam.gserviceaccount.com",
		"serviceAccounts/A@demo-app.iam.gserviceaccount.com":                                      "serviceAccounts/a@demo-app.iam.gserviceaccount.com",
		"projects/demo-app/serviceAccounts/a@demo-app.iam.gserviceaccount.com":                    "serviceAccounts/a@demo-app.iam.gserviceaccount.com",
		"//iam.googleapis.com/projects/p/serviceAccounts/1-compute@developer.gserviceaccount.com": "serviceAccounts/1-compute@developer.gserviceaccount.com",
		" " + gcpCIPool: gcpCIPool,
		"//run.googleapis.com/projects/demo-app/locations/l/services/s": "//run.googleapis.com/projects/demo-app/locations/l/services/s",
	} {
		c := collect(t, export{Origin{Subject: subject}, `{"etag":"ACAB"}`})
		if got := gcpEntries(c); len(got) != 1 || got[0] != "gcp.policy "+want+" {}" {
			t.Errorf("%s: %v", subject, got)
		}
	}
	// Without a usable subject the policy belongs to nothing: it is not guessed.
	for _, subject := range []string{"", "demo-app", "444455556666", "projects/", "projects/a/b", "user:dev@corp.example"} {
		c := NewCollector(Limits{})
		src, err := gcpRead(t, c, export{Origin{Subject: subject}, gcpDemo})
		if err != nil || src.Hint != gcpPolicyHint || src.Records != 0 || len(c.entries) != 0 {
			t.Errorf("%q: %+v %v %v", subject, src, err, gcpEntries(c))
		}
	}
}

// A later export completes an earlier one and does not hide what that knew.
func TestGCPExportsComplete(t *testing.T) {
	project := Origin{Subject: "projects/demo-app"}
	full := export{project, `{"etag":"A","bindings":[{"role":"roles/owner","members":["user:a@corp.example"]}]}`}
	search := func(role string) export {
		return export{data: `[{"resource":"//cloudresourcemanager.googleapis.com/projects/demo-app","policy":{"bindings":[{"role":"` + role + `","members":["user:b@corp.example"]}]}}]`}
	}
	const (
		releaser = "projects/demo-app/roles/releaser"
		denied   = "policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fdemo-app/denypolicies/no-tokens"
		fullKept = `{"bindings":[{"role":"roles/owner","members":["user:a@corp.example"]}]}`
	)
	described := export{data: `{"name":"` + releaser + `","title":"Old","includedPermissions":["run.services.update"]}`}
	listed := export{data: `[{"name":"` + releaser + `","title":"New"}]`}
	groups := func(member string, complete bool, query string) export {
		return export{data: fmt.Sprintf(`{"fullyExplored":%v,"mainAnalysis":{%s"analysisResults":[{"identityList":{"groupEdges":[{"sourceNode":"group:ops@corp.example","targetNode":"%s"}]}}]}}`, complete, query, member)}
	}
	denyList := export{data: `[{"name":"` + denied + `","kind":"DenyPolicy"}]`}
	for _, tc := range []struct {
		name    string
		exports []export
		want    []string
	}{
		{"search behind the policy", []export{full, search("roles/viewer")}, []string{"gcp.policy projects/demo-app " + fullKept}},
		{"policy behind the search", []export{search("roles/viewer"), full}, []string{"gcp.policy projects/demo-app " + fullKept}},
		{"two searches", []export{search("roles/viewer"), search("roles/editor")}, []string{
			`gcp.policy projects/demo-app {"bindings":[{"role":"roles/viewer","members":["user:b@corp.example"]},{"role":"roles/editor","members":["user:b@corp.example"]}],"partial":true}`,
		}},
		{"list behind the role", []export{described, listed}, []string{`gcp.role ` + releaser + ` {"permissions":["run.services.update"],"listed":true}`}},
		{"role behind the list", []export{listed, described}, []string{`gcp.role ` + releaser + ` {"permissions":["run.services.update"],"listed":true}`}},
		{"list behind the deny policy", []export{{data: gcpDenied}, denyList}, []string{"gcp.deny " + denied + " " + gcpDeniedKept}},
		{"deny policy behind the list", []export{denyList, {data: gcpDenied}}, []string{"gcp.deny " + denied + " " + gcpDeniedKept}},
		{"deleted deny policy", []export{{data: gcpDenied}, {data: `{"name":"` + denied + `","kind":"DenyPolicy","deleteTime":"2026-01-01T00:00:00Z"}`}}, []string{
			"gcp.deny " + denied + ` {"resource":"projects/demo-app"}`,
		}},
		{"group in two analyses", []export{groups("user:a@corp.example", true, ""), groups("user:b@corp.example", false, "")}, []string{
			`gcp.group ops@corp.example {"members":["user:a@corp.example","user:b@corp.example"]}`,
		}},
		{"group that is known in part", []export{groups("user:a@corp.example", false, "")}, []string{`gcp.group ops@corp.example {"members":["user:a@corp.example"],"partial":true}`}},
		{"group of the one that was asked about", []export{groups("user:a@corp.example", true, `"analysisQuery":{"identitySelector":{"identity":"user:a@corp.example"}},`)}, []string{
			`gcp.group ops@corp.example {"members":["user:a@corp.example"],"partial":true}`,
		}},
		{"complete group behind a part of it", []export{groups("user:a@corp.example", false, ""), groups("user:a@corp.example", true, "")}, []string{`gcp.group ops@corp.example {"members":["user:a@corp.example"]}`}},
		{"project of three exports", []export{
			{data: `[{"projectId":"demo-app","projectNumber":"111122223333","name":"Demo App"}]`},
			{data: `[{"id":"demo-app","type":"project"  ,"policy":null},{"id":"444455556666","type":"folder","policy":null}]`},
			{data: `[{"name":"folders/444455556666","displayName":"Apps"}]`},
		}, []string{
			`gcp.resource folders/444455556666 {"name":"Apps"}`,
			`gcp.resource projects/demo-app {"name":"Demo App","number":"111122223333","parent":"folders/444455556666"}`,
		}},
		// The levels of one list have nothing to do with those of another.
		{"two lists of ancestors", []export{
			{data: `[{"id":"demo-app","type":"project","policy":null}]`}, {data: `[{"id":"444455556666","type":"folder","policy":null}]`},
		}, []string{`gcp.resource folders/444455556666 {}`, `gcp.resource projects/demo-app {}`}},
		{"several of them in one", []export{
			{data: `[{"id":"a-app","type":"project","policy":null},{"id":"b-app","type":"project","policy":null},{"id":"1","type":"organization","policy":null},{"id":"2","type":"folder","policy":null}]`},
		}, []string{`gcp.resource folders/2 {}`, `gcp.resource organizations/1 {}`, `gcp.resource projects/a-app {}`, `gcp.resource projects/b-app {"parent":"organizations/1"}`}},
	} {
		if got := gcpEntries(collect(t, tc.exports...)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got\n%s\nwant\n%s", tc.name, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
		}
	}
}

// What cannot be used says so, and does not repeat the input.
func TestGCPUnusable(t *testing.T) {
	for _, tc := range []struct{ name, data, hint, err string }{
		{"key file", `{"type":"service_account","private_key":"FAKE-SECRET-MARKER","client_email":"a@demo-app.iam.gserviceaccount.com"}`, "", gcpKeyRefusal},
		{"login", `{"type":"authorized_user","refresh_token":"FAKE-SECRET-MARKER"}`, "", gcpKeyRefusal},
		{"boundary", `{"name":"organizations/777788889999/locations/global/principalAccessBoundaryPolicies/p","details":{}}`, gcpBoundaryHint, ""},
		{"boundary binding", `{"name":"organizations/777788889999/locations/global/policyBindings/p","policyKind":"PRINCIPAL_ACCESS_BOUNDARY"}`, gcpBoundaryHint, ""},
		{"assets without policies", `{"name":"//storage.googleapis.com/b","asset_type":"storage.googleapis.com/Bucket","resource":{"data":"FAKE-SECRET-MARKER"}}`, gcpAssetHint, ""},
		// Records that look alike and belong to somebody else.
		{"service of a cluster", `{"apiVersion":"v1","kind":"Service","metadata":{"name":"a","labels":{"cloud.googleapis.com/location":"x"}}}`, "", string(unknownExport)},
		{"Knative in a cluster", `{"apiVersion":"serving.knative.dev/v1","kind":"Service","metadata":{"name":"a","namespace":"web"},"spec":{}}`, "", string(unknownExport)},
		{"etag of something else", `{"etag":"A","id":"/subscriptions/x"}`, "", string(unknownExport)},
		{"no policy at all", `{"version":1}`, "", string(unknownExport)},
		{"named otherwise", `[{"name":"projects/a/locations/b/jobs/c"},{"name":"projects/demo-app"},{"name":"a","type":"x","id":"y","policy":{}}]`, "", string(unknownExport)},
		// Records without a name to keep them under.
		{"instance without a zone", `{"kind":"compute#instance","name":"a","status":"RUNNING"}`, hintNothing, ""},
		{"cluster without a link", `{"name":"a","nodePools":[]}`, hintNothing, ""},
		{"deny policy of nothing", `{"kind":"DenyPolicy","name":"policies/%zz/denypolicies/a","rules":[]}`, hintNothing, ""},
		{"deny policy of a bucket", `{"kind":"DenyPolicy","name":"policies/storage.googleapis.com%2Fb/denypolicies/a","rules":[]}`, hintNothing, ""},
		{"search without a policy", `[{"resource":"//storage.googleapis.com/b","policy":null}]`, hintNothing, ""},
		{"analysis without a role", `[{"ACLs":[],"policy":{"attachedResource":"//storage.googleapis.com/b","binding":{}}}]`, hintNothing, ""},
	} {
		c := NewCollector(Limits{})
		src, err := gcpRead(t, c, export{data: tc.data})
		if got := fmt.Sprint(err); src.Hint != tc.hint || tc.err != "" && got != tc.err || tc.err == "" && err != nil || src.Records != 0 {
			t.Errorf("%s: %+v, %v", tc.name, src, err)
		}
		if len(c.entries) != 0 {
			t.Errorf("%s: kept %v", tc.name, gcpEntries(c))
		}
	}
	if c := NewCollector(Limits{}); true {
		src, err := gcpRead(t, c, export{data: `{"mainAnalysis":{"analysisResults":[{"attachedResourceFullName":"//storage.googleapis.com/b","iamBinding":{"role":"roles/owner"}}]}}`})
		if err != nil || !src.Partial {
			t.Errorf("an analysis that does not say that it is complete: %+v %v", src, err)
		}
	}
	// An unknown level ends the chain: what is above it is not above the project.
	c := NewCollector(Limits{})
	src, err := gcpRead(t, c, export{data: `{"name":"//storage.googleapis.com/projects/_/buckets/b","asset_type":"x","ancestors":["projects/1","rooms/2","organizations/3"]}`})
	if got := gcpEntries(c); err != nil || src.Hint != gcpAssetHint || !slices.Equal(got, []string{"gcp.resource projects/1 {}"}) {
		t.Errorf("unknown ancestor: %+v %v %v", src, err, got)
	}
}

// No hierarchy has that many levels, and an analysis that lists so many members may have left some out.
func TestGCPLongLists(t *testing.T) {
	var above, edges []string
	for i := range maxGCPMembers {
		above = append(above, fmt.Sprintf(`"folders/%d"`, i+1))
		edges = append(edges, fmt.Sprintf(`{"sourceNode":"group:a@corp.example","targetNode":"user:u%d@corp.example"}`, i))
	}
	c := collect(t, export{data: `{"name":"//cloudresourcemanager.googleapis.com/projects/demo-app","asset_type":"x","iam_policy":{},"ancestors":["projects/1",` + strings.Join(above, ",") + `]}`})
	if n := len(load[gcpResource](c, kindGCPResource)); n != maxGCPLevels {
		t.Errorf("%d levels were kept", n)
	}
	for n, want := range map[int]bool{maxGCPMembers: true, maxGCPMembers - 1: false} {
		result := `{"identityList":{"groupEdges":[` + strings.Join(edges[:n], ",") + `]}}`
		c := collect(t, export{data: `{"fullyExplored":true,"mainAnalysis":{"analysisResults":[` + result + "," + result + `]}}`})
		if g := kept[gcpGroup](t, c, kindGCPGroup, "a@corp.example"); len(g.Members) != n || g.Partial != want {
			t.Errorf("%d of %d members, partial %v", len(g.Members), n, g.Partial)
		}
	}
}

func TestGCPYAML(t *testing.T) {
	c := collect(t, export{data: "---\nid: demo-app\ntype: project\npolicy:\n  bindings:\n  - members:\n    - user:dev@corp.example\n    role: roles/owner\n  etag: ACAB\n---\nid: '444455556666'\ntype: folder\npolicy:\n  etag: ACAB\n"})
	want := []string{
		`gcp.policy folders/444455556666 {}`,
		`gcp.policy projects/demo-app {"bindings":[{"role":"roles/owner","members":["user:dev@corp.example"]}]}`,
		`gcp.resource folders/444455556666 {}`,
		`gcp.resource projects/demo-app {"parent":"folders/444455556666"}`,
	}
	if got := gcpEntries(c); !slices.Equal(got, want) {
		t.Errorf("got %s", strings.Join(got, "\n"))
	}
}

// gcpVary calls each with the value once for every place in it that is replaced.
func gcpVary(v any, by any, each func()) {
	switch v := v.(type) {
	case map[string]any:
		for key, old := range v {
			v[key] = by
			each()
			v[key] = old
			gcpVary(old, by, each)
		}
	case []any:
		for i, old := range v {
			v[i] = by
			each()
			v[i] = old
			gcpVary(old, by, each)
		}
	}
}

// Every value of every export can be missing or have another type.
func TestGCPOtherTypes(t *testing.T) {
	for _, tc := range gcpCases {
		dec := json.NewDecoder(strings.NewReader(tc.export.data))
		var docs []any
		for dec.More() {
			var doc any
			if err := dec.Decode(&doc); err != nil {
				t.Fatal(err)
			}
			docs = append(docs, doc)
		}
		for _, by := range []any{nil, "", "x", 7, true, []any{}, []any{nil, 7, []any{}}, map[string]any{}, map[string]any{"name": []any{}}} {
			gcpVary(docs, by, func() {
				var b bytes.Buffer
				for _, doc := range docs {
					if err := json.NewEncoder(&b).Encode(doc); err != nil {
						t.Fatal(err)
					}
				}
				c := NewCollector(Limits{})
				_, _ = gcpRead(t, c, export{tc.export.Origin, b.String()}) // an error is fine
				if text := strings.Join(gcpEntries(c), "\n"); strings.Contains(text, marker) {
					t.Fatalf("%s with %v: a secret was kept: %s", tc.name, by, text)
				}
			})
		}
	}
}

// An unreadable value must not look like a setting that is off, and null is as good as absent.
func TestGCPUnknownValues(t *testing.T) {
	c := collect(t,
		export{data: `{"name":"roles/a","includedPermissions":null}`},
		export{data: `{"name":"roles/b","includedPermissions":"x"}`},
		export{data: `{"name":"policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fa/denypolicies/a","rules":null}`},
		export{data: `{"name":"policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fb/denypolicies/b","rules":[{"denyRule":{"denialCondition":7}}]}`},
		export{Origin{Subject: "projects/a"}, `{"etag":"A","bindings":[null,{"role":7,"members":[null,"user:a@corp.example",{}],"condition":"x"}]}`},
		export{data: `{"name":"projects/demo-app/locations/l/functions/f","serviceAccountEmail":null}`},
		export{data: `{"kind":"compute#instance","name":"i","selfLink":"https://www.googleapis.com/compute/v1/projects/p/zones/z/instances/i","serviceAccounts":null}`},
		export{data: `{"name":"` + gcpCIPool + `/providers/p","oidc":7,"attributeMapping":"x"}`},
	)
	want := []string{
		`gcp.deny policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fa/denypolicies/a {"resource":"projects/a","unread":true}`,
		`gcp.deny policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fb/denypolicies/b {"resource":"projects/b","rules":[{"condition":"a condition holds that is not in the export"}]}`,
		`gcp.policy projects/a {"bindings":[{"role":"7","members":["user:a@corp.example"],"condition":"a condition holds that is not in the export"}]}`,
		`gcp.provider ` + gcpCIPool + `/providers/p {}`,
		`gcp.role roles/a {}`,
		`gcp.role roles/b {}`,
		`gcp.workload projects/demo-app/locations/l/functions/f {"kind":"function","name":"f","account":"demo-app@appspot.gserviceaccount.com"}`,
		`gcp.workload projects/p/zones/z/instances/i {"kind":"compute instance","name":"i"}`,
	}
	if got := gcpEntries(c); !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if c.left[leftType] == 0 || c.left[leftName] == 0 {
		t.Errorf("not counted: %v", c.left)
	}
}

// Many small additions to one large record must not take time without end.
func TestGCPRepeatedAdditions(t *testing.T) {
	const deny = `{"kind":"DenyPolicy","name":"policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fa/denypolicies/a"`
	analysis := func(edges string) string {
		return `{"fullyExplored":true,"mainAnalysis":{"analysisResults":[{"attachedResourceFullName":"//storage.googleapis.com/b","iamBinding":{"role":"roles/r"},"identityList":{"groupEdges":[` + edges + `]}}]}}`
	}
	var edges strings.Builder
	for i := range 10_000 {
		fmt.Fprintf(&edges, `{"sourceNode":"group:a@corp.example","targetNode":"user:someone-%d@corp.example"},`, i)
	}
	many := strings.Repeat(`"user:someone@corp.example",`, 12_000) + `"user:a@corp.example"`
	for _, tc := range []struct{ name, large, small string }{
		{"policy", `{"resource":"//storage.googleapis.com/b","policy":{"bindings":[{"role":"roles/owner","members":[` + many + `]}]}}`,
			`{"resource":"//storage.googleapis.com/b","policy":{"bindings":[{"role":"roles/r#"}]}}`},
		{"group", analysis(edges.String() + `{}`), analysis(`{"sourceNode":"group:a@corp.example","targetNode":"user:#@corp.example"}`)},
		{"role", `{"name":"roles/a","includedPermissions":[` + many + `]}`, `{"name":"roles/a","title":"#"}`},
		{"deny policy", deny + `,"rules":[{"denyRule":{"deniedPrincipals":[` + many + `]}}]}`, deny + `,"uid":"#"}`},
	} {
		var b strings.Builder
		b.WriteString(tc.large)
		for i := range 2_000 {
			b.WriteString("\n" + strings.Replace(tc.small, "#", strconv.Itoa(i), 1))
		}
		started := time.Now()
		c := NewCollector(Limits{KeptBytes: 1 << 20})
		if src, err := gcpRead(t, c, export{data: b.String()}); err != nil || src.Records == 0 {
			t.Fatalf("%s: %+v %v", tc.name, src, err)
		}
		checkKept(t, c)
		left := c.left[leftPieces]
		if took := time.Since(started); left == 0 || took > 30*time.Second {
			t.Errorf("%s: %d were left out, it took %v", tc.name, left, took)
		}
		// The next export starts anew.
		if src, err := gcpRead(t, c, export{data: tc.small}); err != nil || src.Records != 1 || c.left[leftPieces] != left {
			t.Errorf("%s: the next export: %+v %v %v", tc.name, src, err, c.left)
		}
	}
}

func BenchmarkGCPAssets(b *testing.B) {
	var data strings.Builder
	for i := range 50_000 {
		fmt.Fprintf(&data, `{"name":"//cloudresourcemanager.googleapis.com/projects/app-%d","asset_type":"cloudresourcemanager.googleapis.com/Project","iam_policy":{"bindings":[{"role":"roles/owner","members":["user:u%d@corp.example","group:ops@corp.example"]},{"role":"roles/viewer","members":["domain:corp.example"]}]},"ancestors":["projects/%d","folders/%d","organizations/777788889999"]}`+"\n", i, i, 100000000000+i, i%100)
	}
	b.SetBytes(int64(data.Len()))
	b.ReportAllocs()
	for b.Loop() {
		c := NewCollector(Limits{})
		if src, err := gcpRead(b, c, export{data: data.String()}); err != nil || src.Records != 50_000 {
			b.Fatal(src, err)
		}
	}
}

func FuzzGCPRead(f *testing.F) {
	for _, tc := range gcpCases {
		f.Add(tc.export.Subject, tc.export.data)
	}
	for _, e := range gcpEstate {
		f.Add(e.Subject, e.data)
	}
	f.Fuzz(func(t *testing.T, subject, data string) {
		c := NewCollector(Limits{FileBytes: 1 << 20, YAMLValues: 10_000})
		src, err := gcpRead(t, c, export{Origin{Subject: strings.ToValidUTF8(subject, "")}, data}) // the subject is no hostile input
		if strings.Contains(src.Hint+fmt.Sprint(err), marker) {
			t.Error("a message repeats the input")
		}
		text := saved(t, c)
		again := NewCollector(Limits{})
		if err := again.Restore(context.Background(), strings.NewReader(text)); err != nil {
			t.Fatalf("the snapshot is refused: %v\n%s", err, text)
		}
		if _, err := again.Graph(context.Background()); err != nil {
			t.Error(err)
		}
		if saved(t, again) != text {
			t.Errorf("the snapshot changes when it is read again: subject %q, %q, %s", subject, data, text)
		}
	})
}
