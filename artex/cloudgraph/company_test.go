package cloudgraph

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// allCompanies has the exports of all three clouds and of a cluster in each.
func allCompanies() []export {
	out := slices.Concat(eksCompany, gkeCompany, aksCompany)
	out[len(out)-1].Cluster = "azure-prod" // the one on EKS is prod already
	return out
}

// everyLink has all three clouds and every step between them and their clusters.
func everyLink(t *testing.T) *Collector {
	const (
		gke, provider = "gke_demo-app_europe-west1_prod", "projects/111122223333/locations/global/workloadIdentityPools/ci-pool/providers/cluster"
		data          = "Microsoft.ContainerService/managedClusters/"
	)
	exports, bound := allCompanies(), ""
	for i := range gkeRights {
		bound += fmt.Sprintf(`{"role":"projects/demo-app/roles/right%d","members":["user:right%d@corp.example"]},`, i, i)
	}
	for _, c := range []change{
		{"instances.json", `"required"`, `"optional"`}, gkeOpenPods, aksOpenPods, {"cluster.json", `"authenticationMode":"API"`, `"authenticationMode":"API_AND_CONFIG_MAP"`},
		{"aks.json", `"nodeResourceGroup"`, `"aadProfile":{"managed":true,"enableAzureRbac":true},"nodeResourceGroup"`},
		{"policy.json", `{"role":"roles/container.admin"`, `{"role":"roles/container.clusterAdmin","members":["user:ana@corp.example","group:ops@corp.example"]},{"role":"roles/container.developer","members":["user:ben@corp.example"]},
 ` + bound + `{"role":"roles/container.admin"`},
		{"policy-deployer.json", `[ci/deployer]"`, `[ci/deployer]","serviceAccount:demo-app.svc.id.goog[ci/gone]","principalSet://iam.googleapis.com/projects/111122223333/locations/global/workloadIdentityPools/ci-pool/*"`},
	} {
		exports = c.in(t, exports)
	}
	c := collect(t, append(exports, export{Origin{Name: "provider.json"}, `[{"name":"` + provider + `","state":"ACTIVE","attributeMapping":{"google.subject":"assertion.sub"},
 "oidc":{"issuerUri":"https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"}}]`})...)
	put := func(kind, cluster string, v any, key ...string) {
		if !c.put(kind, join(append([]string{cluster}, key...)...), v) {
			t.Fatalf("%s %v was not kept", kind, key)
		}
	}
	for i, r := range gkeRights {
		c.put(kindGCPRole, fmt.Sprint("projects/demo-app/roles/right", i), gcpRole{Listed: true, Permissions: append(strings.Fields(r.with), r.perm)})
	}
	awsWorld{"role/pods": awsAdmin(eksTestPods), "role/old": awsRoleOf(awsDoc(awsTrustHome)), "role/own": awsRoleOf(nil, "Allow eks:AssociateAccessPolicy on *")}.in(t, awsHome, c)
	awsKeep(t, c, kindAWSEntry, map[string]awsEntry{"prod own": {Cluster: "prod", Principal: awsARN("role/own")}})
	awsKeep(t, c, kindAWSPodRole, map[string]awsPodRole{"arn:aws:eks:eu-west-1:111122223333:podidentityassociation/prod/a-1": {Cluster: "prod", Namespace: "shop", Account: "agent", Role: awsARN("role/pods")}})
	about := kept[kubeCluster](t, c, kindKubeCluster, "prod")
	about.Mappings = []kubeMapped{{Principal: awsARN("role/old"), User: "old", Groups: []string{"corp:old"}}}
	put(kindKubeCluster, "prod", about)
	put(kindKubeWorkload, "prod", kubeWorkload{Kind: "Pod", Name: "pool", Account: "agent", Live: true, Tokens: []string{"//iam.googleapis.com/" + provider}}, "shop", "Pod", "pool")
	put(kindKubeWorkload, "prod", kubeWorkload{Kind: "Deployment", Name: "later", Account: "agent"}, "shop", "Deployment", "later") // on any node
	put(kindKubeAccount, "outside", kubeAccount{Identity: map[string]string{askGCP: "deployer@demo-app.iam.gserviceaccount.com"}}, "ci", "deployer")

	z := &azureTest{Collector: c}
	z.group(aksTestTeam)
	z.subject(aksTestPerson, azureUser, func(s *azureSubject) { s.Name = "eve@corp.example" })
	cluster := azApp + "/providers/" + azureAKS + "/prod"
	for name, actions := range map[string][]string{
		"binds": {"rbac.authorization.k8s.io/rolebindings/write", "rbac.authorization.k8s.io/clusterroles/bind/action"}, "starts": {"pods/write"}, "opens": {"pods/exec/action"}, "reads": {"secrets/read"},
	} {
		for i := range actions {
			actions[i] = data + actions[i]
		}
		z.role(name, azureBlock{DataActions: actions}).subject(name+"-user", azureUser)
		c.put(kindAzureGrant, name, azureGrant{Scope: cluster + "/namespaces/shop", Role: name, Principal: name + "-user"})
	}
	for name, who := range map[string][]kubeSubject{
		"azure-prod": {kubeWho("Group:" + aksTestTeam), kubeWho("User:eve@corp.example")},
		gke:          {kubeWho("User:kim@corp.example"), kubeWho("Group:ops@corp.example"), kubeWho(kubeEverybod)},
	} {
		put(kindKubeRole, name, kubeRole{Rules: []kubeRule{kubeRules("get", "", "secrets")}}, "", "reader")
		put(kindKubeBinding, name, kubeBinding{Role: "reader", Subjects: who}, "", "readers")
	}
	return c
}

// kindsOf gives every kind of step that the tables of the providers have.
func kindsOf() (out []*kind) {
	for _, list := range [][]*awsWay{awsPassWays, awsUserWays, awsGroupWays, awsRoleWays, awsSelfUser, awsSelfRole, awsSelfGroup, awsDropUser[:], awsDropRole[:], awsDropGroup[:], awsNew, awsRunWays, awsOrgWays,
		{awsSAMLWay, awsSelfPolicy, awsOlder, awsLiftUser, awsLiftRole, awsLiftPolicy, awsLeaveGroup, awsRaiseUser, awsRaiseTrust, awsRaiseRole, awsRaisePassed, awsRaiseGroup, awsRaisePolicy, awsRoot}} {
		for _, w := range list {
			out = append(out, &w.kind)
		}
	}
	for _, r := range gcpRules {
		out = append(out, r.kind)
	}
	for _, r := range gcpAttaches {
		out = append(out, r.kind)
	}
	for _, list := range inOrder(azureWays) {
		for _, w := range list {
			out = append(out, &w.kind)
		}
	}
	for _, w := range azureControls {
		out = append(out, &w.kind)
	}
	for _, list := range []map[string]*azurePower{azureRoles, azurePermissions} {
		for _, w := range inOrder(list) {
			out = append(out, &w.kind)
		}
	}
	for i := range azureActions {
		out = append(out, &azureActions[i].kind)
	}
	for _, r := range kubeRows {
		out = append(out, r.kind)
	}
	for _, r := range kubeMakers {
		out = append(out, r.kind)
	}
	for i := range gkeRights {
		out = append(out, &gkeRights[i].kind)
	}
	for _, r := range aksRights {
		out = append(out, &r.way.kind)
	}
	return append(out, &awsLiteral, &awsHolds, &awsOneOf, &awsBelongs, &awsRuns, &awsAssume, &awsToken, &awsSAML, &awsOrgHolds,
		gcpWithin, gcpStands, gcpBelongs, gcpRunsWith, gcpReenable, gcpWidened, gcpMetadata, gcpCommon, gcpDelegated,
		&azureMember, &azureContains, &azureRunsAs, &azureNodeRole, &azureAdminList, &azureGroupOwn, &azureAppOwn, &azureFederated, &azureElevate, &azureDefine.kind,
		&kubeMember, &kubePart, &kubeAll, &kubeEverything, &kubeFillSecret, &kubeActUser, &kubeActGroup, &kubeVolumePath, &kubeRelabel, &kubeEscalate, &kubeBind, &kubeCertificate,
		&kubeMutate, &kubeValidate, &kubeMutatePolicy, &kubeMapPrincipals, &kubeOneOf, &kubePodToken, &kubePodAudience, &kubeTokenSecret, &kubeStartAccount, &kubeStartSecret, &kubeStartHost,
		&kubeStartVolume, &kubePrivileged, &kubeHostProcess, &kubeCapability, &kubeHostPathKind, &kubeDevice, &kubeOnNode, &kubeKubeletToken, &kubeNodeIdentity, &kubeControlPlane,
		&crossRole, &crossFederated, &crossPool, &crossAnnotated, &crossMounted, &crossPart, &crossMachine, &crossNodeOf, &crossNode, &eksRights, &eksOwnEntry, &eksEntry, &eksPolicy, &eksMapped, &eksPodRole, &eksMetadata,
		&gkeProject, &gkeUser, &gkeGroup, &gkeAnyone, &gkePodIdentity, &gkeNewIdentity, &gkePoolOfNodes, &gkePodNode, &aksControl, &aksPodNode, &aksUser, &aksGroup)
}

// An answer gives the text of a step by its name, so one name must not stand for two texts. The
// graph has every provider and every link, the tables have the steps that no export here shows.
func TestEdgeNames(t *testing.T) {
	texts, listed := map[string]EdgeText{}, map[string]bool{}
	check := func(k *kind) {
		if old, ok := texts[k.name]; ok && old != k.text() {
			t.Errorf("%s stands for two texts:\n%+v\n%+v", k.name, old, k.text())
		}
		texts[k.name] = k.text()
	}
	for _, k := range kindsOf() {
		check(k)
		listed[k.name] = true
	}
	g := graphOf(t, everyLink(t))
	met, providers := map[string]bool{}, map[Provider]bool{}
	for _, e := range g.edges {
		check(e.kind)
		met[e.kind.name], providers[e.kind.provider] = true, true
	}
	for _, x := range g.blocked {
		check(x.kind)
		met[x.kind.name] = true
	}
	for name := range inOrder(met) {
		if !listed[name] {
			t.Errorf("%s is in no table of this test", name)
		}
	}
	for _, k := range kindsOf() {
		if k.provider == Cross && !met[k.name] {
			t.Errorf("the graph does not have %s", k.name)
		}
	}
	if len(providers) != 5 {
		t.Errorf("the graph has steps of %v", providers)
	}
}

// Three clouds with a cluster in each: every way between them, as a reviewer would list them,
// and what the summary says next to them.
func TestAllCompanies(t *testing.T) {
	const want = `
pod ci/deploy-1 (azure-prod) service account token + federated credential managed identity deployer (11111111-0000-4000-8000-000000000001) = 1
user kim@corp.example roles/container.admin administrator of gke_demo-app_europe-west1_prod = 1
pod shop/web-1 (prod) service account token + sts:AssumeRoleWithWebIdentity role web (111122223333) = 1
user kube@corp.example Microsoft.ContainerService/managedClusters/runcommand/action group of resources AKS clusters that run commands in resource group app (11111111-0000-4000-8000-000000000001) contains AKS cluster prod (11111111-0000-4000-8000-000000000001) administrator of the AKS cluster administrator of azure-prod = 1
service account ci/deployer (azure-prod) service account token + federated credential managed identity deployer (11111111-0000-4000-8000-000000000001) = 1
scale set pool1 (11111111-0000-4000-8000-000000000001) managed identity managed identity prod-agentpool (11111111-0000-4000-8000-000000000001) * with Microsoft.Authorization/roleAssignments/write subscription 11111111-0000-4000-8000-000000000001 contains group of resources AKS clusters in subscription 11111111-0000-4000-8000-000000000001 contains AKS cluster prod (11111111-0000-4000-8000-000000000001) administrator of the AKS cluster administrator of azure-prod = 1
user dana (111122223333) sts:AssumeRole role ops (111122223333) EKS access policy administrator of prod = 2
service account shop/web (prod) service account token + sts:AssumeRoleWithWebIdentity role web (111122223333) = 1
pod ci/deploy-1 (gke_demo-app_europe-west1_prod) GKE workload identity kubernetes service account demo-app.svc.id.goog[ci/deployer] (demo-app) iam.serviceAccounts.getAccessToken service account deployer@demo-app.iam.gserviceaccount.com = 2
managed identity deployer (11111111-0000-4000-8000-000000000001) * with Microsoft.Authorization/roleAssignments/write subscription 11111111-0000-4000-8000-000000000001 contains group of resources AKS clusters in subscription 11111111-0000-4000-8000-000000000001 contains AKS cluster prod (11111111-0000-4000-8000-000000000001) administrator of the AKS cluster administrator of azure-prod = 1 +1
ec2:instance i-0123456789abcdef0 (111122223333) runs with the role role node (111122223333) administrator policy administrator of account 111122223333 eks:CreateAccessEntry + eks:AssociateAccessPolicy administrator of prod = 2
role web (111122223333) administrator policy administrator of account 111122223333 eks:CreateAccessEntry + eks:AssociateAccessPolicy administrator of prod = 2 +1
node pool prod/main (demo-app) attached service account service account 111122223333-compute@developer.gserviceaccount.com (demo-app) roles/editor projects/demo-app (Demo App) GKE cluster of the project administrator of gke_demo-app_europe-west1_prod = 3 +1
service account ci/deployer (gke_demo-app_europe-west1_prod) GKE workload identity kubernetes service account demo-app.svc.id.goog[ci/deployer] (demo-app) iam.serviceAccounts.getAccessToken service account deployer@demo-app.iam.gserviceaccount.com = 2
kubernetes service account demo-app.svc.id.goog[ci/deployer] (demo-app) iam.serviceAccounts.getAccessToken service account deployer@demo-app.iam.gserviceaccount.com resourcemanager.projects.setIamPolicy projects/demo-app (Demo App) GKE cluster of the project administrator of gke_demo-app_europe-west1_prod = 4
pod shop/agent-1 (azure-prod) privileged container node n1 (azure-prod) identity of the nodes managed identity prod-agentpool (11111111-0000-4000-8000-000000000001) = 5
pod shop/agent-1 (prod) privileged container node n1 (prod) node is a virtual machine ec2:instance i-0123456789abcdef0 (111122223333) runs with the role role node (111122223333) = 5
pod shop/agent-1 (gke_demo-app_europe-west1_prod) privileged container node n1 (gke_demo-app_europe-west1_prod) identity of the nodes service account 111122223333-compute@developer.gserviceaccount.com (demo-app) roles/editor projects/demo-app (Demo App) = 7`
	g := graphOf(t, collect(t, allCompanies()...))
	ctx := context.Background()
	p, err := g.Exposed(ctx, Query{Provider: Cross, Complete: true, Limit: maxPaths})
	if err != nil {
		t.Fatal(err)
	}
	if got := written(p); got != strings.TrimPrefix(want, "\n") {
		t.Errorf("got\n%s", got)
	}
	// The whole ways to the top, and none for the pod that is isolated.
	for _, tt := range []struct{ from, to, want string }{
		{"pod shop/agent-1 (prod)", awsAdminID(awsHome), "administrator policy administrator of account 111122223333 = 5"},
		{"pod shop/agent-1 (gke_demo-app_europe-west1_prod)", gcpControlID("projects/demo-app"), "roles/editor projects/demo-app (Demo App) = 7"},
		{"pod shop/agent-1 (azure-prod)", azureControlID(azSub), "subscription 11111111-0000-4000-8000-000000000001 = 6"},
		{"pod shop/quiet-1 (prod)", awsAdminID(awsHome), ""}, {"pod shop/quiet-1 (gke_demo-app_europe-west1_prod)", gcpControlID("projects/demo-app"), ""}, {"pod shop/quiet-1 (azure-prod)", azureControlID(azSub), ""},
		{"dana", "administrator of prod", "EKS access policy administrator of prod = 2"}, {"kim@corp.example", "administrator of gke_demo-app_europe-west1_prod", "roles/container.admin administrator of gke_demo-app_europe-west1_prod = 1"},
		{"kube@corp.example", "administrator of azure-prod", "administrator of the AKS cluster administrator of azure-prod = 1"},
		// No cloud leads into another one.
		{"dana", gcpControlID("projects/demo-app"), ""}, {"kim@corp.example", azureControlID(azSub), ""}, {"kube@corp.example", awsAdminID(awsHome), ""},
	} {
		p, err := g.Paths(ctx, Query{From: []string{tt.from}, To: tt.to, Limit: 1})
		if got := written(p); err != nil || !strings.HasSuffix(got, tt.want) || (got == "") != (tt.want == "") {
			t.Errorf("%s to %s: %q, %v", tt.from, tt.to, got, err)
		}
	}
	s, err := g.Surface(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.PathsTotal != 0 || s.CrossTotal != p.Total || s.Administrators.Count != 5 || s.Administrators.ByProvider[AWS] != 2 || s.Administrators.ByProvider[GCP] != 1 || s.Administrators.ByProvider[Azure] != 2 {
		t.Errorf("%d ways, %d between providers instead of %d, %+v", s.PathsTotal, s.CrossTotal, p.Total, s.Administrators)
	}
	if got := bridgeExposed(g, &kubeOpenPods); got != "shop/agent-1 of azure-prod | shop/agent-1 of gke_demo-app_europe-west1_prod | shop/agent-1 of prod" {
		t.Errorf("not isolated: %q", got)
	}
	if slices.Contains(g.notes, crossNoteCloud) || slices.Contains(g.notes, crossNoteLink) || slices.Contains(g.notes, crossNoteAlone) {
		t.Errorf("notes %q", g.notes)
	}
	// Every name that an answer can show leads back to what it stands for.
	every := make([]int32, len(g.nodes))
	for i := range every {
		every[i] = int32(i)
	}
	for i, name := range g.names(every) {
		if at, err := g.Find(name); err != nil || at != i {
			t.Errorf("%s leads to %d instead of %d: %v", name, at, i, err)
		}
	}
}

// The order of the files, and of the records in a list, changes nothing.
func TestAllCompaniesInAnyOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	mixed := func(list []json.RawMessage) []json.RawMessage {
		rng.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
		return list
	}
	text := func(exports []export) string {
		g := graphOf(t, collect(t, exports...))
		s, err := g.Surface(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		s.Sources = nil // they stand in the order of the files
		raw, err := json.MarshalIndent(s, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		return string(raw) + "\n" + strings.Join(edgeList(g), "\n")
	}
	want := strings.Split(text(allCompanies()), "\n")
	for round := range 20 {
		exports := allCompanies()
		rng.Shuffle(len(exports), func(i, j int) { exports[i], exports[j] = exports[j], exports[i] })
		for i, e := range exports {
			var list []json.RawMessage
			var items map[string]json.RawMessage
			if json.Unmarshal([]byte(e.data), &list) == nil {
				raw, _ := json.Marshal(mixed(list))
				exports[i].data = string(raw)
			} else if json.Unmarshal([]byte(e.data), &items) == nil && json.Unmarshal(items["items"], &list) == nil {
				items["items"], _ = json.Marshal(mixed(list))
				raw, _ := json.Marshal(items)
				exports[i].data = string(raw)
			}
		}
		for i, line := range strings.Split(text(exports), "\n") {
			if i >= len(want) || line != want[i] {
				t.Fatalf("round %d differs in line %d: %s", round, i, line)
			}
		}
	}
}
