package cloudgraph

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	bridgeEKS    = "arn:aws:eks:eu-test-1:111122223333:cluster/prod"
	bridgeIssuer = "oidc.eks.eu-test-1.example.invalid/id/PROD"
	bridgeOther  = "oidc.eks.eu-test-1.example.invalid/id/OTHER"
	bridgeGKE    = "projects/demo-app/locations/europe-test1/clusters/prod"
	bridgeAKS    = azApp + "/providers/" + azureAKS + "/prod"
	bridgeWeb    = "k8s:prod:account:shop/web"
	bridgeAll    = "k8s:prod:group:system:serviceaccounts"
	bridgeAdmin  = "k8s:prod:administrator"
)

// bridgeToken is a trust policy for tokens of an issuer.
func bridgeToken(issuer string, tests ...string) *awsDocument {
	line := "Allow sts:AssumeRoleWithWebIdentity to Federated:arn:aws:iam::111122223333:oidc-provider/" + issuer
	if len(tests) > 0 {
		line += " if " + strings.ReplaceAll(strings.Join(tests, "; "), "ISSUER", issuer)
	}
	return awsDoc(line)
}

const (
	bridgeOnlyWeb = "StringEquals ISSUER:sub = system:serviceaccount:shop:web"
	bridgeOnlyAWS = "StringEquals ISSUER:aud = sts.amazonaws.com"
)

// bridgeRole is an administrator that trusts tokens.
func bridgeRole(issuer string, tests ...string) awsIdentity {
	role := awsAdmin()
	role.Trust = bridgeToken(issuer, tests...)
	return role
}

// bridgeNew has the cluster prod with the account shop/web, and prod in AWS with this mode.
func bridgeNew(t testing.TB, mode string, w awsWorld) kubeAt {
	t.Helper()
	a := kubeNew(t)
	a.put(kindKubeSpace, kubeSpace{}, "shop")
	awsKeep(t, a.c, kindAWSCluster, map[string]awsCluster{bridgeEKS: {Name: "prod", Issuer: bridgeIssuer, Mode: mode}})
	for _, issuer := range []string{bridgeIssuer, bridgeOther} {
		awsKeep(t, a.c, kindAWSIssuer, map[string]awsIssuer{"arn:aws:iam::111122223333:oidc-provider/" + issuer: {URL: issuer, Audiences: []string{"sts.amazonaws.com", "corp"}}})
	}
	w.in(t, awsHome, a.c)
	return a
}

// asks adds an account that asks for identities.
func (a kubeAt) asks(space, name string, pairs ...string) {
	a.t.Helper()
	v := kubeAccount{Identity: map[string]string{}}
	for i := 0; i < len(pairs); i += 2 {
		v.Identity[pairs[i]] = pairs[i+1]
	}
	a.put(kindKubeAccount, v, space, name)
}

// bridgeCheck compares edges, each written as FROM, NAME, TO and STATUS.
func bridgeCheck(t *testing.T, name string, g *Graph, wants ...[4]string) {
	t.Helper()
	for _, w := range wants {
		if got := related(g, w[0], w[1], w[2]); got != w[3] {
			t.Errorf("%s: %s [%s] %s: got %q, want %q", name, w[0], w[1], w[2], got, w[3])
		}
	}
}

// bridgeInto lists every edge into a node, as FROM (STATUS).
func bridgeInto(g *Graph, to string, provider Provider) []string {
	var out []string
	for _, e := range g.edges {
		if g.nodes[e.to].id == to && e.kind.provider == provider {
			out = append(out, g.nodes[e.from].id+" ("+e.status.String()+")")
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func bridgeExposed(g *Graph, e *exposure) string { return strings.Join(awsExposed(g, e), " | ") }

func bridgeBuilder(t testing.TB, c *Collector) *builder {
	t.Helper()
	b := newBuilder(context.Background(), c)
	b.aws()
	b.gcp()
	b.azure()
	b.kube()
	return b
}

func TestBridgeLinks(t *testing.T) {
	eks := func(account, region, name string) string {
		return "arn:aws:eks:" + region + ":" + account + ":cluster/" + name
	}
	home, other := eks(awsHome, "eu-test-1", "prod"), eks("444455556666", "eu-test-2", "prod")
	single := eks(awsHome, "eu-test-1", "single")
	type cluster struct {
		nodes  []string // provider IDs
		asks   string
		mapped bool
	}
	const (
		inHome  = "aws:///eu-test-1a/i-0000000000000001a"
		inGCP   = "gce://demo-app/europe-test1-b/node-1"
		inAzure = "azure://" + azSub + "/resourceGroups/MC_app_prod/providers/Microsoft.Compute/virtualMachineScaleSets/x/virtualMachines/0"
	)
	for _, tt := range []struct {
		name    string
		managed string
		in      map[string]cluster
		want    string
		alone   int
		note    bool
	}{
		{"the name", home, map[string]cluster{"prod": {}}, "prod=" + home, 0, false},
		{"the ID", home, map[string]cluster{home: {}}, home + "=" + home, 0, false},
		{"another name and nothing else", home, map[string]cluster{"x": {}}, "", 1, true},
		{"the single one, by its nodes", home, map[string]cluster{"x": {nodes: []string{inHome}}}, "x=" + home + "?", 0, false},
		{"the single one, by an annotation", home, map[string]cluster{"x": {asks: askAWS}}, "x=" + home + "?", 0, false},
		{"the single one, by its ConfigMap", home, map[string]cluster{"x": {mapped: true}}, "x=" + home + "?", 0, false},
		{"an annotation for another cloud", home, map[string]cluster{"x": {asks: askGCP}}, "", 1, true},
		{"nodes in another region", other, map[string]cluster{"prod": {nodes: []string{inHome}}}, "", 1, true},
		{"nodes in another cloud", home, map[string]cluster{"prod": {nodes: []string{inGCP}}}, "", 1, true},
		{"two with one name", home + " " + other, map[string]cluster{"prod": {}}, "", 2, true},
		{"two with one name, one of which has such nodes", home + " " + other, map[string]cluster{"prod": {nodes: []string{inHome}}}, "prod=" + home, 1, false},
		{"one name in two clouds", home + " " + bridgeGKE, map[string]cluster{"prod": {}}, "", 2, true},
		{"one name in two clouds, one of which has such nodes", home + " " + bridgeGKE, map[string]cluster{"prod": {nodes: []string{inGCP}}}, "prod=" + bridgeGKE, 1, false},
		{"one name in two clouds, one of which has a ConfigMap", home + " " + bridgeGKE, map[string]cluster{"prod": {mapped: true}}, "prod=" + home, 1, false},
		{"what is left", home + " " + single, map[string]cluster{"prod": {}, "x": {nodes: []string{inHome}}}, "prod=" + home + " x=" + single + "?", 0, false},
		{"two that are left", home + " " + single, map[string]cluster{"x": {nodes: []string{inHome}}}, "", 2, true},
		{"the name of a context", bridgeGKE, map[string]cluster{"gke_demo-app_europe-test1_prod": {}}, "gke_demo-app_europe-test1_prod=" + bridgeGKE, 0, false},
		{"the project of the nodes", bridgeGKE, map[string]cluster{"prod": {nodes: []string{"gce://side/europe-test1-b/node-1"}}}, "", 1, true},
		{"the resource group of the nodes", bridgeAKS, map[string]cluster{"x": {nodes: []string{inAzure}}}, "x=" + bridgeAKS, 0, false},
		{"another resource group", bridgeAKS, map[string]cluster{"prod": {nodes: []string{strings.Replace(inAzure, "MC_app_prod", "mc_app_x", 1)}}}, "", 1, true},
		{"names of Azure have no case", bridgeAKS, map[string]cluster{"PROD": {}}, "PROD=" + bridgeAKS, 0, false},
		{"nodes of no cloud", home, map[string]cluster{"prod": {nodes: []string{"kind://docker/prod/node-1"}}}, "", 1, true},
		{"nodes at home", home, map[string]cluster{"prod": {nodes: []string{"eks-hybrid:///eu-test-1/prod/mi-1"}}}, "prod=" + home, 0, false},
		{"no managed cluster", "", map[string]cluster{"prod": {nodes: []string{inHome}}}, "", 0, false},
		{"the reader made up the name", strings.Replace(home, "prod", kubeUnnamed, 1), map[string]cluster{kubeUnnamed: {}}, "", 1, true},
	} {
		c := NewCollector(Limits{})
		for _, id := range strings.Fields(tt.managed) {
			switch name := lastPart(id); {
			case strings.HasPrefix(id, "arn:"):
				awsKeep(t, c, kindAWSCluster, map[string]awsCluster{id: {Name: name}})
			case id == bridgeGKE:
				c.put(kindGCPCluster, id, gcpCluster{Name: name, Project: "demo-app"})
			default:
				c.put(kindAzureCluster, id, azureCluster{Name: name, NodeGroup: "mc_app_prod"})
			}
		}
		for name, x := range tt.in {
			v := kubeCluster{Seen: []string{"ServiceAccount"}}
			if x.mapped {
				v.Mappings = []kubeMapped{{Principal: awsARN("role/x"), User: "x"}}
			}
			c.put(kindKubeCluster, name, v)
			for i, id := range x.nodes {
				c.put(kindKubeNode, join(name, fmt.Sprint("node-", i)), kubeNode{Provider: id})
			}
			if x.asks != "" {
				c.put(kindKubeAccount, join(name, "shop", "web"), kubeAccount{Identity: map[string]string{x.asks: "someone"}})
			}
		}
		b := bridgeBuilder(t, c)
		links, alone := b.links()
		var got []string
		for name, l := range inOrder(links) {
			text := name + "=" + l.id
			if !l.sure {
				text += "?"
			}
			if b.grounds[l.because].open == l.sure {
				t.Errorf("%s: the ground of %s is %+v", tt.name, name, b.grounds[l.because])
			}
			got = append(got, text)
		}
		if strings.Join(got, " ") != tt.want || len(alone) != tt.alone || b.notes[crossNoteLink] != tt.note {
			t.Errorf("%s: got %q, %d alone, note %t; want %q, %d, %t", tt.name, got, len(alone), b.notes[crossNoteLink], tt.want, tt.alone, tt.note)
		}
	}
}

// Which service accounts get a role by its trust policy, and how sure that is.
func TestBridgeRoleTrusts(t *testing.T) {
	const (
		static, open = " (static_snapshot)", " (conditional)"
		api          = "k8s:prod:account:shop/api"
		shop         = bridgeAll + ":shop"
	)
	for _, tt := range []struct {
		name  string
		trust *awsDocument
		want  []string // edges into the role
		shown string   // broad trusts and accounts that do not exist
	}{
		{"one account", bridgeToken(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS), []string{bridgeWeb + open, bridgeAdmin + static}, ""},
		{"another issuer", bridgeToken(bridgeOther, bridgeOnlyWeb, bridgeOnlyAWS), nil, ""},
		{"another audience", bridgeToken(bridgeIssuer, bridgeOnlyWeb, "StringEquals ISSUER:aud = corp"), []string{bridgeWeb + open, bridgeAdmin + static}, ""},
		{"no account like this", bridgeToken(bridgeIssuer, "StringEquals ISSUER:sub = system:serviceaccount:shop:gone"), []string{bridgeAdmin + static}, "shop/gone of prod: r"},
		{"no namespace like this", bridgeToken(bridgeIssuer, "StringLike ISSUER:sub = system:serviceaccount:gone:*"), []string{bridgeAdmin + static}, "gone/* of prod: r"},
		{"a namespace", bridgeToken(bridgeIssuer, "StringLike ISSUER:sub = system:serviceaccount:shop:*"), []string{shop + open, bridgeAdmin + static}, "shop/* of prod: r"},
		{"names in a namespace", bridgeToken(bridgeIssuer, "StringLike ISSUER:sub = system:serviceaccount:shop:w*"), []string{bridgeWeb + open, bridgeAdmin + static}, ""},
		{"one name in all namespaces", bridgeToken(bridgeIssuer, "StringLike ISSUER:sub = system:serviceaccount:*:api"), []string{api + open, bridgeAdmin + static}, ""},
		{"no subject", bridgeToken(bridgeIssuer, bridgeOnlyAWS), []string{bridgeAll + open, bridgeAdmin + static}, "* of prod: r"},
		{"a list", bridgeToken(bridgeIssuer, bridgeOnlyWeb+",system:serviceaccount:shop:api"), []string{bridgeWeb + open, api + open, bridgeAdmin + static}, ""},
		{"a pattern where none is read", bridgeToken(bridgeIssuer, "StringEquals ISSUER:sub = system:serviceaccount:shop:*"), nil, ""},
		{"someone who is no service account", bridgeToken(bridgeIssuer, "StringEquals ISSUER:sub = somebody"), nil, ""},
		{"all but one", bridgeToken(bridgeIssuer, "StringNotEquals ISSUER:sub = system:serviceaccount:shop:web"), []string{bridgeAll + open, bridgeAdmin + open}, ""},
		{"a tag of the session", bridgeToken(bridgeIssuer, bridgeOnlyWeb, "StringEquals aws:RequestTag/team = shop"), []string{bridgeWeb + open, bridgeAdmin + open}, ""},
	} {
		role := awsAdmin()
		role.Trust = tt.trust
		a := bridgeNew(t, "API", awsWorld{"role/r": role})
		a.account("shop", "web")
		a.account("shop", "api")
		g := graphOf(t, a.c)
		slices.Sort(tt.want)
		if got := bridgeInto(g, awsARN("role/r"), Cross); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
		if got := bridgeExposed(g, &crossEveryone) + bridgeExposed(g, &crossGhost); got != tt.shown {
			t.Errorf("%s: shown %q, want %q", tt.name, got, tt.shown)
		}
	}
}

// An account that asks for a role gets it when the role trusts it, and not otherwise.
func TestBridgeAnnotation(t *testing.T) {
	const role = "role/r"
	name := crossRole.name
	for _, tt := range []struct {
		name        string
		trust       *awsDocument
		asks        string
		audience    string
		alone       bool // no managed cluster is in the exports
		account     string
		pod, script string
	}{
		{"asks", bridgeToken(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS), role, "", false, awsStatic, awsStatic, awsStatic},
		{"asks for another role", bridgeToken(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS), "role/x", "", false, awsConditional, awsStatic, ""},
		{"no trust", bridgeToken(bridgeIssuer, "StringEquals ISSUER:sub = system:serviceaccount:shop:api"), role, "", false, "", "", ""},
		{"another issuer", bridgeToken(bridgeOther, bridgeOnlyWeb), role, "", false, "", "", ""},
		{"a service", awsDoc("Allow sts:AssumeRole to Service:ec2.amazonaws.com"), role, "", false, "", "", ""},
		{"the trust is not exported", nil, role, "", false, awsConditional, awsConditional, awsConditional},
		{"another audience in the pod", bridgeToken(bridgeIssuer, bridgeOnlyWeb, "StringEquals ISSUER:aud = corp"), role, "corp", false, awsStatic, "", awsStatic},
		{"the cluster is not known", bridgeToken(bridgeOther, bridgeOnlyWeb, bridgeOnlyAWS), role, "", true, awsConditional, awsConditional, awsConditional},
		{"nor does the role trust it", bridgeToken(bridgeOther, "StringEquals ISSUER:sub = system:serviceaccount:shop:api"), role, "", true, "", "", ""},
		{"an issuer that serves everybody", bridgeToken("token.actions.githubusercontent.com", bridgeOnlyWeb), role, "", true, "", "", ""},
	} {
		r := awsAdmin()
		r.Trust = tt.trust
		world := awsWorld{role: r, "role/x": awsAdmin("Allow sts:AssumeRole to Service:ec2.amazonaws.com")}
		a := bridgeNew(t, "API", world)
		if tt.alone {
			a = kubeNew(t)
			world.in(t, awsHome, a.c)
		}
		a.asks("shop", "web", askAWS, awsARN(tt.asks), askAudience, tt.audience)
		pod := a.workload(kubeWorkload{Kind: "Pod", Name: "p", Account: "web", Live: true, Tokens: []string{"sts.amazonaws.com"}})
		script := a.workload(kubeWorkload{Kind: "Deployment", Name: "d", Account: "web"})
		g := graphOf(t, a.c)
		bridgeCheck(t, tt.name, g, [4]string{bridgeWeb, name, awsARN(role), tt.account}, [4]string{pod, name, awsARN(role), tt.pod}, [4]string{script, name, awsARN(role), tt.script})
	}
}

// The tokens of a cluster that is known are not those of another one, whose name says nothing.
func TestBridgeKnownIssuer(t *testing.T) {
	for _, known := range []bool{true, false} {
		a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb)})
		if !known {
			a = kubeNew(t)
			awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb)}.in(t, awsHome, a.c)
		}
		z := azureNew()
		z.Collector = a.c
		id := z.identity("bot", "bot")
		z.subject("bot", azureManagedIdentity, func(s *azureSubject) { s.App, s.Resource = "client", id })
		z.put(kindAzureTrust, "trust", azureTrust{Owner: id, Issuer: bridgeIssuer, Subject: kubeRobot + "shop:web"})
		z.put(kindKubeCluster, "x", kubeCluster{Seen: []string{"ServiceAccount"}})
		z.put(kindKubeAccount, join("x", "shop", "web"), kubeAccount{Identity: map[string]string{askAWS: awsARN("role/r"), askAzure: "client"}})
		g, want := graphOf(t, a.c), awsConditional
		if known {
			want = ""
		}
		from := kubeAccountID("x", "shop", "web")
		bridgeCheck(t, fmt.Sprint(known), g, [4]string{from, crossRole.name, awsARN("role/r"), want}, [4]string{from, crossFederated.name, azS("bot"), want})
	}
}

// Whoever only acts as a service account at the API server has no token for a cloud: that
// leads to what the account may do in the cluster, not to its role. Who makes tokens or pods
// has both.
func TestBridgeApart(t *testing.T) {
	role, other := awsARN("role/r"), kubeWorkloadID("prod", "back", "Pod", "db")
	pods := kubeRules("create", "", "pods/exec")
	for _, tt := range []struct {
		name, space, who string
		rule             kubeRule
		role             bool
	}{
		{"impersonation of the account", "shop", kubeAlice, kubeRules("impersonate", "", "serviceaccounts", "web"), false},
		{"impersonation in the namespace", "shop", kubeAlice, kubeRules("impersonate", "", "serviceaccounts"), false},
		{"impersonation everywhere", "", kubeAlice, kubeRules("impersonate", "", "serviceaccounts"), false},
		{"tokens in Secrets", "shop", kubeAlice, kubeRules("get", "", "secrets"), false},
		{"the token in one Secret", "shop", kubeAlice, kubeRules("get", "", "secrets", "web-token"), false},
		{"a change of one Secret", "shop", kubeAlice, kubeRules("patch", "", "secrets", "web-token"), false},
		{"new Secrets for tokens", "shop", kubeAlice, kubeRules("create,get", "", "secrets"), false},
		{"new tokens", "shop", kubeAlice, kubeRules("create", "", "serviceaccounts/token"), true},
		{"new pods", "shop", kubeAlice, kubeRules("create", "", "pods"), true},
		{"a pod with a token for the API server", "shop", kubeAlice, kubeRules("create", "", "pods/exec", "plain"), false},
		{"a pod with both tokens", "shop", kubeAlice, kubeRules("create", "", "pods/exec", "both"), true},
		{"a pod with a token for the address of the API server", "shop", kubeAlice, kubeRules("create", "", "pods/exec", "named"), false},
		{"the account itself", "", "ServiceAccount:shop/web", kubeRule{}, true},
	} {
		a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)})
		a.asks("shop", "web", askAWS, role)
		a.put(kindKubeSpace, kubeSpace{Enforce: "restricted"}, "shop")
		a.put(kindKubeSecret, kubeSecret{Account: "web"}, "shop", "web-token")
		a.workload(kubeWorkload{Kind: "Pod", Name: "plain", Account: "web", Live: true, Tokens: []string{""}})
		a.workload(kubeWorkload{Kind: "Pod", Name: "both", Account: "web", Live: true, Tokens: []string{"", "sts.amazonaws.com"}})
		a.workload(kubeWorkload{Kind: "Pod", Name: "named", Account: "web", Live: true, Tokens: []string{"https://kubernetes.default.svc"}})
		a.put(kindKubeWorkload, kubeWorkload{Kind: "Pod", Name: "db", Account: "default", Live: true}, "back", "Pod", "db")
		a.grant("back", "back", "ServiceAccount:shop/web", pods)
		a.grant(tt.space, "r", tt.who, tt.rule)
		g, from := graphOf(t, a.c), "k8s:prod:user:alice"
		if tt.who != kubeAlice {
			from = bridgeWeb
		}
		if got := reaches(g, from, role); got != tt.role {
			t.Errorf("%s: reaches the role: %t", tt.name, got)
		}
		if !reaches(g, from, other) {
			t.Errorf("%s: does not reach what the account may do", tt.name)
		}
		if at, ok := g.index[kubeOnlyAPI+bridgeWeb]; ok {
			if got := g.nodes[at].label(); got != "service account shop/web at the API server (prod)" {
				t.Errorf("%s: the name is %q", tt.name, got)
			}
			if n, err := g.Find("shop/web"); err != nil || g.nodes[n].id != bridgeWeb {
				t.Errorf("%s: the name of the account is not enough: %v", tt.name, err)
			}
		} else if !tt.role {
			t.Errorf("%s: there is no second node", tt.name)
		}
	}
	for _, k := range []*kind{&crossRole, &crossFederated, &crossPool, &gkePodIdentity} {
		if !strings.Contains(k.needs, "one for the API server is not enough") {
			t.Errorf("%s needs %q", k.name, k.needs)
		}
	}
	// Without an identity in a cloud there is only one node.
	a := kubeNew(t)
	a.account("shop", "web")
	a.grant("shop", "acts", kubeAlice, kubeRules("impersonate", "", "serviceaccounts"))
	if g := graphOf(t, a.c); !reaches(g, "k8s:prod:user:alice", bridgeWeb) || len(g.index) != len(g.nodes) || slices.ContainsFunc(g.nodes, func(n node) bool { return strings.HasPrefix(n.id, kubeOnlyAPI) }) {
		t.Error("a service account without an identity in a cloud is not one node")
	}
}

// A role that trusts every account of a namespace, or all of them, trusts a group. Whoever only
// acts as a member of it has no token for the role either.
func TestBridgeApartGroups(t *testing.T) {
	role, alice := awsARN("role/r"), "k8s:prod:user:alice"
	robots := kubeRobots + ":shop"
	for _, trust := range []string{"system:serviceaccount:shop:*", "system:serviceaccount:*"} {
		for _, tt := range []struct {
			name  string
			space string
			rules []kubeRule
			role  bool
		}{
			{"impersonation of an account", "shop", []kubeRule{kubeRules("impersonate", "", "serviceaccounts", "web")}, false},
			{"impersonation of the group", "", []kubeRule{kubeRules("impersonate", "", "groups", robots), kubeRules("impersonate", "", "users")}, false},
			{"certificates", "", []kubeRule{kubeRules("create", kubeCerts, "certificatesigningrequests"), kubeRules("update", kubeCerts, "certificatesigningrequests/approval"), kubeRules("approve", kubeCerts, "signers")}, false},
			{"new tokens", "shop", []kubeRule{kubeRules("create", "", "serviceaccounts/token")}, true},
		} {
			a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, "StringLike ISSUER:sub = "+trust, bridgeOnlyAWS)})
			a.account("shop", "web")
			a.put(kindKubeSpace, kubeSpace{Enforce: "restricted"}, "shop")
			a.grant(tt.space, "r", kubeAlice, tt.rules...)
			a.grant("back", "back", "Group:"+robots, kubeRules("get", "", "secrets"))
			a.grant("all", "all", "Group:"+kubeRobots, kubeRules("get", "", "secrets"))
			g := graphOf(t, a.c)
			if got := reaches(g, alice, role); got != tt.role {
				t.Errorf("%s, %s: reaches the role: %t", trust, tt.name, got)
			}
			if !reaches(g, alice, kubeClassID(kubeSecrets, "back")) || !reaches(g, alice, kubeClassID(kubeSecrets, "all")) {
				t.Errorf("%s, %s: does not reach what the group may do", trust, tt.name)
			}
			if !reaches(g, bridgeWeb, role) {
				t.Errorf("%s, %s: the account does not reach the role", trust, tt.name)
			}
		}
	}
}

// The ConfigMap aws-auth can give an IAM principal the user name of a service account, which is
// no token of it.
func TestBridgeApartMapped(t *testing.T) {
	role, ci := awsARN("role/r"), awsARN("role/ci")
	a := bridgeNew(t, "CONFIG_MAP", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS), "role/ci": awsRoleOf(awsDoc(awsTrustHome))})
	a.asks("shop", "web", askAWS, role)
	a.put(kindKubeCluster, kubeCluster{Seen: []string{"ServiceAccount"}, Mappings: []kubeMapped{{Principal: ci, User: "system:serviceaccount:shop:web"}}})
	a.grant("back", "back", "ServiceAccount:shop/web", kubeRules("get", "", "secrets"))
	if g := graphOf(t, a.c); reaches(g, ci, role) || !reaches(g, ci, kubeClassID(kubeSecrets, "back")) {
		t.Errorf("%q", edgeList(g))
	}

	// Two groups are between the account and all signed-in users.
	a = bridgeNew(t, "CONFIG_MAP", awsWorld{"role/r": bridgeRole(bridgeIssuer, "StringLike ISSUER:sub = system:serviceaccount:*", bridgeOnlyAWS), "role/ci": awsRoleOf(awsDoc(awsTrustHome))})
	a.put(kindKubeCluster, kubeCluster{Mappings: []kubeMapped{{Principal: ci, User: "system:serviceaccount:shop:web"}}})
	a.grant("back", "back", "Group:"+kubeSignedIn, kubeRules("get", "", "secrets"))
	if g := graphOf(t, a.c); reaches(g, ci, role) || !reaches(g, ci, kubeClassID(kubeSecrets, "back")) {
		t.Errorf("all signed-in users: %q", edgeList(g))
	}
}

// Who acts as a service account controls it, so a question for the ways to the account has an
// answer.
func TestBridgeApartTarget(t *testing.T) {
	a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)})
	a.asks("shop", "web", askAWS, awsARN("role/r"))
	a.grant("shop", "acts", kubeAlice, kubeRules("impersonate", "", "serviceaccounts", "web"))
	p, err := graphOf(t, a.c).Paths(context.Background(), Query{From: []string{"alice"}, To: "shop/web"})
	if err != nil || len(p.Paths) != 1 || p.Paths[0].Status != awsStatic || p.Paths[0].Target != "service account shop/web at the API server (prod)" {
		t.Errorf("%v: %+v", err, p.Paths)
	}
}

// Whoever acts as an account that may issue tokens for itself gets every token of it.
func TestBridgeApartIssuer(t *testing.T) {
	role := awsARN("role/r")
	for _, tt := range []struct {
		name, who string
		rule      kubeRule
		want      bool
	}{
		{"for itself", "ServiceAccount:shop/web", kubeRules("create", "", "serviceaccounts/token", "web"), true},
		{"for all", "ServiceAccount:shop/web", kubeRules("create", "", "serviceaccounts/token"), true},
		{"through its group", "Group:" + kubeRobots + ":shop", kubeRules("create", "", "serviceaccounts/token"), true},
		{"for another", "ServiceAccount:shop/web", kubeRules("create", "", "serviceaccounts/token", "other"), false},
	} {
		a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)})
		a.asks("shop", "web", askAWS, role)
		a.account("shop", "other")
		a.grant("shop", "acts", kubeAlice, kubeRules("impersonate", "", "serviceaccounts", "web"))
		a.grant("shop", "issues", tt.who, tt.rule)
		g := graphOf(t, a.c)
		if got := reaches(g, "k8s:prod:user:alice", role); got != tt.want {
			t.Errorf("%s: reaches the role: %t\n%s", tt.name, got, strings.Join(edgeList(g), "\n"))
		}
		if slices.ContainsFunc(g.edges, func(e edge) bool { return e.from == e.to }) {
			t.Errorf("%s: an edge leads to its start", tt.name)
		}
	}
}

// The view of an account names its second node, whose edges are who acts as it.
func TestBridgeApartInNodeView(t *testing.T) {
	a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)})
	a.asks("shop", "web", askAWS, awsARN("role/r"))
	a.grant("shop", "acts", kubeAlice, kubeRules("impersonate", "", "serviceaccounts", "web"))
	g := graphOf(t, a.c)
	const second = "service account shop/web at the API server (prod)"
	for name, want := range map[string]string{"shop/web": second, second: "", "alice": ""} {
		v, err := g.Node(context.Background(), name, "", "", 0)
		if err != nil || v.AtAPI != want {
			t.Errorf("%s: %v, names %q, want %q", name, err, v.AtAPI, want)
		}
		if name == second && (len(v.In) != 1 || v.In[0].Node != "user alice (prod)") {
			t.Errorf("%+v", v.In)
		}
	}
}

// Whoever gets every token of an account can act as it at the API server too.
func TestBridgeApartSecondTarget(t *testing.T) {
	a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)})
	a.asks("shop", "web", askAWS, awsARN("role/r"))
	a.grant("shop", "acts", "User:bob", kubeRules("impersonate", "", "serviceaccounts", "web"))
	a.grant("shop", "issues", kubeAlice, kubeRules("create", "", "serviceaccounts/token", "web"), kubeRules("impersonate", "", "serviceaccounts", "web"))
	a.put(kindKubeReview, kubeReview{User: "alice", Verb: "impersonate", Resource: "serviceaccounts", Name: "web", Space: "shop"}, "1")
	g := graphOf(t, a.c)
	for _, to := range []string{"shop/web", "service account shop/web at the API server"} {
		p, err := g.Paths(context.Background(), Query{From: []string{"alice"}, To: to})
		if err != nil || len(p.Paths) != 1 || p.Paths[0].Target != "service account shop/web (prod)" || p.BlockedTotal != 0 { // the token does what the denied step would
			t.Errorf("%s: %v, %+v", to, err, p)
		}
	}
}

// What the API server denies an account, it denies whoever acts as it, and an answer says so.
func TestBridgeApartBlockedBehind(t *testing.T) {
	a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)})
	a.asks("shop", "web", askAWS, awsARN("role/r"))
	a.workload(kubeWorkload{Kind: "Pod", Name: "p", Account: "web", Live: true, Tokens: []string{""}})
	a.grant("", "raises", "ServiceAccount:shop/web", kubeRules("escalate,update", kubeRBAC, "clusterroles"))
	a.put(kindKubeReview, kubeReview{User: "system:serviceaccount:shop:web", Verb: "escalate", Group: kubeRBAC, Resource: "clusterroles"}, "1")
	g := graphOf(t, a.c)
	for _, from := range []string{"pod shop/p", "service account shop/web at the API server"} {
		p, err := g.Paths(context.Background(), Query{From: []string{from}, To: bridgeAdmin})
		if err != nil || len(p.Paths) != 0 || p.BlockedTotal != 1 || p.Blocked[0].Edge != kubeEscalate.name {
			t.Errorf("%s: %v, %+v", from, err, p)
		}
	}
	for _, name := range []string{"shop/web", "service account shop/web at the API server"} {
		if v, err := g.Node(context.Background(), name, "", "", 0); err != nil || v.BlockedTotal != len(g.blocked) || len(v.Blocked) != v.BlockedTotal || v.Blocked[0].From != "service account shop/web (prod)" {
			t.Errorf("%s: %v, %+v of %d", name, err, v.Blocked, len(g.blocked))
		}
	}
}

// No name in a binding makes a group the second node of another one.
func TestBridgeApartOtherName(t *testing.T) {
	a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, "StringLike ISSUER:sub = system:serviceaccount:shop:*", bridgeOnlyAWS)})
	a.asks("shop", "web", askAWS, awsARN("role/r"))
	a.grant("shop", "acts", kubeAlice, kubeRules("impersonate", "", "serviceaccounts", "web"))
	const group = "system:serviceaccounts:shop"
	for i, name := range []string{group + ":api", kubeOnlyAPI + group, kubeOnlyAPI + kubeGroupID("prod", group)} {
		a.grant("", fmt.Sprint("all-", i), "Group:"+name, kubeRules("*", "*", "*"))
	}
	p, err := graphOf(t, a.c).Paths(context.Background(), Query{From: []string{"alice"}, To: bridgeAdmin})
	if err != nil || len(p.Paths) != 0 {
		t.Errorf("%v: %+v", err, p.Paths)
	}
}

// A template that mounts a token for the audience of a role leads to it, without a running pod.
func TestBridgeApartTemplate(t *testing.T) {
	role, web := awsARN("role/r"), kubeWorkloadID("prod", "shop", "Deployment", "web")
	for _, subject := range []string{"system:serviceaccount:shop:web", "system:serviceaccount:shop:*", "system:serviceaccount:*"} {
		for _, audience := range []string{"sts.amazonaws.com", "other"} {
			a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, "StringLike ISSUER:sub = "+subject, bridgeOnlyAWS)})
			a.account("shop", "web")
			a.workload(kubeWorkload{Kind: "Deployment", Name: "web", Account: "web", Tokens: []string{"", audience}})
			if g := graphOf(t, a.c); reaches(g, web, role) != (audience != "other") {
				t.Errorf("%s, %s: %q", subject, audience, edgeList(g))
			}
		}
	}
}

// A step that the API server denies would not have led to the role either.
func TestBridgeApartBlocked(t *testing.T) {
	a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)})
	a.asks("shop", "web", askAWS, awsARN("role/r"))
	a.grant("shop", "acts", kubeAlice, kubeRules("impersonate", "", "serviceaccounts", "web"))
	a.put(kindKubeReview, kubeReview{User: "alice", Verb: "impersonate", Resource: "serviceaccounts", Name: "web", Space: "shop"}, "1")
	g := graphOf(t, a.c)
	for to, want := range map[string]int{awsARN("role/r"): 0, bridgeWeb: 1} {
		p, err := g.Paths(context.Background(), Query{From: []string{"alice"}, To: to})
		if err != nil || len(p.Paths) != 0 || p.BlockedTotal != want {
			t.Errorf("%s: %v, %+v", to, err, p)
		}
	}
}

// The snapshot of exports in any order gives the same answers.
func TestBridgeApartRestored(t *testing.T) {
	exports := append(slices.Clone(eksCompany), export{Origin{Cluster: "prod"}, `{"apiVersion":"v1","kind":"List","items":[
 {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"acts","namespace":"shop"},"rules":[{"apiGroups":[""],"resources":["serviceaccounts"],"verbs":["impersonate"]}]},
 {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"acts","namespace":"shop"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"acts"},"subjects":[{"kind":"User","name":"alice"}]}]}`})
	want := ""
	for range 2 {
		c := collect(t, exports...)
		again := NewCollector(Limits{})
		if err := again.Restore(context.Background(), strings.NewReader(saved(t, c))); err != nil {
			t.Fatal(err)
		}
		g, restored := graphOf(t, c), strings.Join(edgeList(graphOf(t, again)), "\n")
		if want == "" {
			want = restored
		}
		if restored != want || strings.Join(edgeList(g), "\n") != want {
			t.Error("the graph depends on the order or on the snapshot")
		}
		if reaches(g, "k8s:prod:user:alice", awsARN("role/web")) || !reaches(g, "k8s:prod:user:alice", kubeOnlyAPI+bridgeWeb) || related(g, bridgeWeb, crossRole.name, awsARN("role/web")) == "" {
			t.Errorf("%q", edgeList(g))
		}
		slices.Reverse(exports)
	}
}

// When the budget ends in the middle, no way is left that the end would have taken away.
func TestBridgeApartBudget(t *testing.T) {
	a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)})
	a.asks("shop", "web", askAWS, awsARN("role/r"))
	a.grant("shop", "acts", kubeAlice, kubeRules("impersonate", "", "serviceaccounts"))
	a.c.put(kindKubeAccount, join("side", "x", "y"), kubeAccount{}) // a second cluster, which comes later
	linked := 0
	for work := 0; work < 5000; work += 50 {
		b := bridgeBuilder(t, a.c)
		b.work = work
		b.bridges()
		g := b.finish()
		if related(g, bridgeWeb, crossRole.name, awsARN("role/r")) != "" && slices.Contains(g.full, fullWork) {
			linked++
		}
		if reaches(g, "k8s:prod:user:alice", awsARN("role/r")) {
			t.Errorf("a budget of %d leaves a way", work)
		}
	}
	if linked == 0 {
		t.Error("no budget ended after the link to the role")
	}
}

// Without room for the second nodes nothing leads to the role through them.
func TestBridgeApartLimits(t *testing.T) {
	a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)})
	a.asks("shop", "web", askAWS, awsARN("role/r"))
	a.grant("shop", "acts", kubeAlice, kubeRules("impersonate", "", "serviceaccounts"))
	a.grant("back", "back", "ServiceAccount:shop/web", kubeRules("create", "", "pods"))
	full := a.c.lim
	b := bridgeBuilder(t, a.c)
	b.bridges()
	nodes, edges := len(b.nodes), len(b.edges)
	for _, tt := range []struct {
		objects, edges int
		cut            []string
	}{{(nodes - 1) / 2, edges, []string{fullObjects}}, {nodes, edges - 1, []string{fullEdges}}, {nodes, edges, nil}} {
		a.c.lim = full
		b := bridgeBuilder(t, a.c)
		b.lim.Objects, b.lim.Edges = tt.objects, tt.edges
		b.bridges()
		g := b.finish()
		if !slices.Equal(g.full, tt.cut) || reaches(g, "k8s:prod:user:alice", awsARN("role/r")) || len(g.edges) > tt.edges {
			t.Errorf("%+v: cut %q", tt, g.full)
		}
	}
}

// What a running pod mounts decides, not what its account asks for.
func TestBridgePods(t *testing.T) {
	name := crossRole.name
	for _, tt := range []struct {
		name string
		w    kubeWorkload
		want string
	}{
		{"the token", kubeWorkload{Live: true, Account: "web", Tokens: []string{"sts.amazonaws.com"}}, awsStatic},
		{"both tokens", kubeWorkload{Live: true, Account: "web", Tokens: []string{"", "sts.amazonaws.com"}}, awsStatic},
		{"a token for the API server", kubeWorkload{Live: true, Account: "web", Tokens: []string{""}}, ""},
		{"no token", kubeWorkload{Live: true, Account: "web"}, ""},
		{"a token for others", kubeWorkload{Live: true, Account: "web", Tokens: []string{"vault"}}, ""},
		{"another account", kubeWorkload{Live: true, Account: "api", Tokens: []string{"sts.amazonaws.com"}}, ""},
	} {
		a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)})
		a.asks("shop", "web", askAWS, awsARN("role/r"))
		a.account("shop", "api")
		tt.w.Kind, tt.w.Name = "Pod", "p"
		pod := a.workload(tt.w)
		g := graphOf(t, a.c)
		bridgeCheck(t, tt.name, g, [4]string{pod, name, awsARN("role/r"), tt.want})
		if reaches(g, pod, awsARN("role/r")) != (tt.want != "") {
			t.Errorf("%s: the pod reaches the role another way", tt.name)
		}
	}
}

// A role that trusts a whole namespace gets no edge from each pod: they share one node.
func TestBridgeWideTrustOfPods(t *testing.T) {
	a := bridgeNew(t, "API", awsWorld{
		"role/shop": awsRoleOf(bridgeToken(bridgeIssuer, "StringLike ISSUER:sub = system:serviceaccount:shop:*", bridgeOnlyAWS)),
		"role/all":  awsRoleOf(bridgeToken(bridgeIssuer, bridgeOnlyAWS)),
	})
	a.put(kindKubeSpace, kubeSpace{}, "back")
	one := a.workload(kubeWorkload{Kind: "Pod", Name: "one", Account: "web", Live: true, Tokens: []string{"sts.amazonaws.com"}})
	two := a.workload(kubeWorkload{Kind: "Pod", Name: "two", Account: "web", Live: true, Tokens: []string{"vault"}})
	a.put(kindKubeWorkload, kubeWorkload{Kind: "Pod", Name: "three", Account: "web", Live: true, Tokens: []string{"sts.amazonaws.com"}}, "back", "Pod", "three")
	three := kubeWorkloadID("prod", "back", "Pod", "three")
	g := graphOf(t, a.c)
	for _, w := range []struct {
		pod, role string
		want      bool
	}{{one, "shop", true}, {one, "all", true}, {two, "shop", false}, {two, "all", false}, {three, "shop", false}, {three, "all", true}} {
		if reaches(g, w.pod, awsARN("role/"+w.role)) != w.want {
			t.Errorf("%s reaches %s: want %t", w.pod, w.role, w.want)
		}
		if related(g, w.pod, crossRole.name, awsARN("role/"+w.role)) != "" {
			t.Errorf("%s has an edge of its own", w.pod)
		}
	}
}

// Nobody outside holds the tokens of a cluster that is known, but those of others.
func TestBridgeOutside(t *testing.T) {
	trust := bridgeRole(bridgeIssuer, bridgeOnlyWeb)
	other := bridgeRole(bridgeOther, bridgeOnlyWeb)
	a := kubeNew(t)
	awsWorld{"role/r": trust, "role/o": other}.in(t, awsHome, a.c)
	// This time the issuer belongs to a cluster of Google Cloud with the same name.
	const issuer = "container.googleapis.com/v1/" + bridgeGKE
	a.c.put(kindGCPCluster, bridgeGKE, gcpCluster{Name: "prod", Project: "demo-app"})
	awsWorld{"role/g": bridgeRole(issuer, bridgeOnlyWeb)}.in(t, awsHome, a.c)
	a.account("shop", "web")
	g := graphOf(t, a.c)
	begin := func(id string) start {
		i, ok := g.index[id]
		if !ok {
			t.Fatalf("there is no %s", id)
		}
		return g.nodes[i].start
	}
	const subject = ":system:serviceaccount:shop:web"
	if begin("aws:token:"+issuer+subject) != startNone || begin("aws:token:"+bridgeOther+subject) != startOutside {
		t.Error("only the tokens of the cluster are inside")
	}
	bridgeCheck(t, "a role that trusts GKE", g, [4]string{bridgeWeb, crossRole.name, awsARN("role/g"), awsConditional}, [4]string{bridgeWeb, crossRole.name, awsARN("role/o"), ""})
}

func TestBridgeAzure(t *testing.T) {
	const issuer = "aks.example.invalid/tenant/prod/"
	web, api := azureTrust{Issuer: issuer, Subject: kubeRobot + "shop:web"}, azureTrust{Issuer: issuer, Subject: kubeRobot + "shop:api"}
	change := func(t azureTrust, f func(t *azureTrust)) azureTrust { f(&t); return t }
	for _, tt := range []struct {
		name    string
		trust   azureTrust
		alone   bool
		from    string
		want    string
		pod     string
		control string
	}{
		{"asks", web, false, bridgeWeb, awsStatic, awsStatic, ""},
		{"does not ask", api, false, "k8s:prod:account:shop/api", awsConditional, "", awsStatic},
		{"no such account", change(web, func(t *azureTrust) { t.Subject = kubeRobot + "shop:gone" }), false, bridgeWeb, "", "", awsStatic},
		{"no service account", change(web, func(t *azureTrust) { t.Subject = "somebody" }), false, bridgeWeb, "", "", ""},
		{"another issuer", change(web, func(t *azureTrust) { t.Issuer = "aks.example.invalid/tenant/other/" }), false, bridgeWeb, "", "", ""},
		{"the slash", change(web, func(t *azureTrust) { t.Issuer = strings.TrimSuffix(issuer, "/") }), false, bridgeWeb, awsConditional, awsConditional, ""},
		{"another audience", change(web, func(t *azureTrust) { t.Audiences = []string{"corp"} }), false, bridgeWeb, awsStatic, "", ""},
		{"an expression", change(web, func(t *azureTrust) {
			t.Subject, t.Matching = "", "claims['sub'] matches 'system:serviceaccount:shop:*'"
		}), false, bridgeAll, awsConditional, "", awsConditional},
		{"the cluster is not known", web, true, bridgeWeb, awsConditional, awsConditional, ""},
		{"nor does the account ask", api, true, "k8s:prod:account:shop/api", "", "", ""},
	} {
		a, z := kubeNew(t), azureNew()
		z.Collector = a.c
		id := z.identity("bot", "bot")
		z.subject("bot", azureManagedIdentity, func(s *azureSubject) { s.App, s.Resource = "0000-client", id })
		if !tt.alone {
			z.put(kindAzureCluster, bridgeAKS, azureCluster{Name: "prod", Issuer: issuer})
		}
		tt.trust.Owner = id
		z.put(kindAzureTrust, "trust", tt.trust)
		a.asks("shop", "web", askAzure, "0000-CLIENT")
		a.account("shop", "api")
		pod := a.workload(kubeWorkload{Kind: "Pod", Name: "p", Account: "web", Live: true, Tokens: []string{azureAudience}})
		script := a.workload(kubeWorkload{Kind: "Deployment", Name: "d", Account: "web"})
		g := graphOf(t, a.c)
		name := crossFederated.name
		bridgeCheck(t, tt.name, g, [4]string{tt.from, name, azS("bot"), tt.want}, [4]string{pod, name, azS("bot"), tt.pod}, [4]string{bridgeAdmin, name, azS("bot"), tt.control})
		// Without a pod nobody sees whether it has the label for the token.
		if got := related(g, script, name, azS("bot")); got == awsStatic || (got == "") != (tt.want == "" || tt.from != bridgeWeb) {
			t.Errorf("%s: the deployment has %q", tt.name, got)
		}
	}
}

func TestBridgeGCP(t *testing.T) {
	pool := strings.TrimPrefix(gcpTestPool, "iam.googleapis.com/")
	set, one := "principalSet://"+gcpTestPool+"/*", "principal://"+gcpTestPool+"/subject/system:serviceaccount:shop:web"
	id := func(m string) string { return "gcp:" + strings.Replace(m, "111122223333", "demo-app", 1) }
	const issuer = "container.googleapis.com/v1/" + bridgeGKE
	exact := map[string]string{"google.subject": "assertion.sub"}
	for _, tt := range []struct {
		name       string
		p          gcpProvider
		more       string // the issuer of a second provider of the pool
		all, web   string
		start      start
		everybody  bool
		ofThePodIn string
	}{
		{"the cluster", gcpProvider{Issuer: issuer, Mapping: exact}, "", awsConditional, awsConditional, startNone, true, "//" + gcpTestPool + "/providers/ci"},
		{"another cluster", gcpProvider{Issuer: issuer + "x", Mapping: exact}, "", "", "", startOutside, false, ""},
		{"switched off", gcpProvider{Issuer: issuer, Mapping: exact, Disabled: true}, "", "", "", startOutside, false, ""},
		{"other subjects", gcpProvider{Issuer: issuer, Mapping: map[string]string{"google.subject": "assertion.jti"}}, "", awsConditional, "", startNone, true, ""},
		{"a condition", gcpProvider{Issuer: issuer, Mapping: exact, Condition: "assertion.sub != ''"}, "", awsConditional, awsConditional, startNone, false, ""},
		{"others too", gcpProvider{Issuer: issuer, Mapping: exact}, "ci.example.invalid", awsConditional, awsConditional, startOutside, true, ""},
		{"an audience", gcpProvider{Issuer: issuer, Mapping: exact, Audiences: []string{"corp"}}, "", awsConditional, awsConditional, startNone, true, "corp"},
	} {
		a := kubeNew(t)
		a.c = gcpWith(t, map[string]gcpPolicy{gcpTestSA: gcpAccess([]string{"roles/iam.workloadIdentityUser", set}, []string{"roles/iam.workloadIdentityUser", one})})
		a.put(kindKubeCluster, kubeCluster{Seen: []string{"ServiceAccount", "Namespace"}})
		a.c.put(kindGCPCluster, bridgeGKE, gcpCluster{Name: "prod", Project: "demo-app"})
		a.c.put(kindGCPPool, pool, gcpPool{})
		a.c.put(kindGCPProvider, pool+"/providers/ci", tt.p)
		if tt.more != "" {
			a.c.put(kindGCPProvider, pool+"/providers/other", gcpProvider{Issuer: tt.more, Mapping: exact})
		}
		a.account("shop", "web")
		pod := a.workload(kubeWorkload{Kind: "Pod", Name: "p", Account: "web", Live: true, Tokens: []string{tt.ofThePodIn}})
		g := graphOf(t, a.c)
		name := crossPool.name
		bridgeCheck(t, tt.name, g, [4]string{bridgeAll, name, id(set), tt.all}, [4]string{bridgeWeb, name, id(one), tt.web})
		if got := g.nodes[g.index[id(set)]].start; got != tt.start {
			t.Errorf("%s: the pool starts as %v, want %v", tt.name, got, tt.start)
		}
		if got := bridgeExposed(g, &crossEveryone) != ""; got != tt.everybody {
			t.Errorf("%s: shown: %t", tt.name, got)
		}
		if got := reaches(g, pod, id(set)); tt.ofThePodIn != "" && !got {
			t.Errorf("%s: a pod with a token for the pool does not reach it: %q", tt.name, edgeList(g))
		}
	}
}

// Two providers of a pool make one principal of an account, each for its own audience and with its
// own condition.
func TestBridgeTwoProviders(t *testing.T) {
	pool := strings.TrimPrefix(gcpTestPool, "iam.googleapis.com/")
	const issuer = "container.googleapis.com/v1/" + bridgeGKE
	set, one := "principalSet://"+gcpTestPool+"/*", "principal://"+gcpTestPool+"/subject/system:serviceaccount:shop:web"
	id := func(m string) string { return "gcp:" + strings.Replace(m, "111122223333", "demo-app", 1) }
	for _, tt := range []struct {
		name            string
		first, second   string // audiences
		limit           string // a condition of the first
		corp, other     string // what a pod with a token for corp and one for first gets
		account, admins string
	}{
		{"the same audience", "corp", "corp", "", awsStatic, "", awsConditional, awsStatic},
		{"different audiences", "first", "corp", "", awsStatic, awsStatic, awsConditional, awsStatic},
		{"different audiences, the other way round", "corp", "first", "", awsStatic, awsStatic, awsConditional, awsStatic},
		{"a condition for one", "corp", "corp", "assertion.sub != ''", awsStatic, "", awsConditional, awsStatic},
		{"a condition for one audience", "first", "corp", "assertion.sub != ''", awsStatic, awsConditional, awsConditional, awsStatic},
	} {
		for _, member := range []string{set, one} {
			a := kubeNew(t)
			a.c = gcpWith(t, map[string]gcpPolicy{gcpTestSA: gcpAccess([]string{"roles/iam.workloadIdentityUser", member})})
			a.put(kindKubeCluster, kubeCluster{Seen: []string{"ServiceAccount", "Namespace"}})
			a.c.put(kindGCPCluster, bridgeGKE, gcpCluster{Name: "prod", Project: "demo-app"})
			a.c.put(kindGCPPool, pool, gcpPool{})
			mapping := map[string]string{"google.subject": "assertion.sub"}
			a.c.put(kindGCPProvider, pool+"/providers/a", gcpProvider{Issuer: issuer, Mapping: mapping, Audiences: []string{tt.first}, Condition: tt.limit})
			a.c.put(kindGCPProvider, pool+"/providers/b", gcpProvider{Issuer: issuer, Mapping: mapping, Audiences: []string{tt.second}})
			a.account("shop", "web")
			corp := a.workload(kubeWorkload{Kind: "Pod", Name: "corp", Account: "web", Live: true, Tokens: []string{"corp"}})
			first := a.workload(kubeWorkload{Kind: "Pod", Name: "first", Account: "web", Live: true, Tokens: []string{"first"}})
			g, name, from := graphOf(t, a.c), crossPool.name, bridgeWeb
			if member == one {
				bridgeCheck(t, tt.name, g, [4]string{corp, name, id(one), tt.corp}, [4]string{first, name, id(one), tt.other})
			} else { // a class of pods leads there
				from = bridgeAll
				token := func(audience string) string { return "k8s:prod:token::" + audience }
				bridgeCheck(t, tt.name, g, [4]string{token("corp"), name, id(set), tt.corp}, [4]string{token("first"), name, id(set), tt.other})
				if got := bridgeExposed(g, &crossEveryone); strings.Contains(got, "|") || got == "" {
					t.Errorf("%s: shown %q", tt.name, got)
				}
			}
			bridgeCheck(t, tt.name, g, [4]string{from, name, id(member), tt.account}, [4]string{bridgeAdmin, name, id(member), tt.admins})
			if reaches(g, corp, id(member)) != (tt.corp != "") || reaches(g, first, id(member)) != (tt.other != "") {
				t.Errorf("%s, %s: %q", tt.name, member, edgeList(g))
			}
		}
	}
}

// A role can accept a token for each of several audiences. Every one has its own reasons.
func TestBridgeAudiencesOfARole(t *testing.T) {
	const (
		sts, corp = awsAudience, "corp"
		only      = "StringEquals ISSUER:aud = "
		shop      = "StringLike ISSUER:sub = system:serviceaccount:shop:*"
		tag       = "StringEquals aws:RequestTag/team = shop"
	)
	role := awsARN("role/r")
	trust := func(statements ...[]string) *awsDocument {
		out := &awsDocument{}
		for _, tests := range statements {
			out.Statements = append(out.Statements, bridgeToken(bridgeIssuer, tests...).Statements...)
		}
		return out
	}
	for _, tt := range []struct {
		name      string
		trust     *awsDocument
		asks      bool
		sts, corp string // the pods with a token for this audience, through a class or not
		account   string
		admins    string // an account that asks leads there already
		through   bool   // the namespace does
	}{
		{"both", trust([]string{bridgeOnlyWeb, only + sts + "," + corp}), false, awsStatic, awsStatic, awsConditional, awsStatic, false},
		{"no test of the audience", trust([]string{bridgeOnlyWeb}), false, awsStatic, awsStatic, awsConditional, awsStatic, false},
		{"a pattern", trust([]string{bridgeOnlyWeb, "StringLike ISSUER:aud = co*"}), false, "", awsStatic, awsConditional, awsStatic, false},
		{"one", trust([]string{bridgeOnlyWeb, only + corp}), false, "", awsStatic, awsConditional, awsStatic, false},
		{"one that the provider does not list", trust([]string{bridgeOnlyWeb, only + sts + ",vault"}), false, awsStatic, "", awsConditional, awsStatic, false},
		{"one of them with a condition", trust([]string{bridgeOnlyWeb, only + sts, tag}, []string{bridgeOnlyWeb, only + corp}), false, awsConditional, awsStatic, awsConditional, awsStatic, false},
		{"the other one with a condition", trust([]string{bridgeOnlyWeb, only + sts}, []string{bridgeOnlyWeb, only + corp, tag}), false, awsStatic, awsConditional, awsConditional, awsStatic, false},
		{"both, and the account asks", trust([]string{bridgeOnlyWeb, only + sts + "," + corp}), true, awsStatic, awsStatic, awsStatic, "", false},
		{"it asks for one with a condition", trust([]string{bridgeOnlyWeb, only + sts, tag}, []string{bridgeOnlyWeb, only + corp}), true, awsConditional, awsStatic, awsConditional, awsStatic, false},
		{"both for the namespace", trust([]string{shop, only + sts + "," + corp}), false, awsStatic, awsStatic, "", awsStatic, true},
		{"one for the namespace, one for the account", trust([]string{shop, only + sts}, []string{bridgeOnlyWeb, only + corp}), false, "", awsStatic, awsConditional, awsStatic, true},
		{"the namespace with a condition, the account without", trust([]string{shop, only + sts, tag}, []string{bridgeOnlyWeb, only + sts}), false, awsStatic, "", awsConditional, awsStatic, true},
		{"the namespace with a condition, some names without", trust([]string{shop, only + sts, tag}, []string{"StringLike ISSUER:sub = system:serviceaccount:shop:w*", only + sts}), false, awsStatic, "", awsConditional, awsStatic, true},
		{"the namespace and the account with a condition", trust([]string{shop, only + sts, tag}, []string{bridgeOnlyWeb, only + sts, tag}), false, awsConditional, "", "", awsConditional, true},
		{"the namespace without one account, the other one by name", trust([]string{shop, only + sts, "StringNotEquals ISSUER:sub = system:serviceaccount:shop:api"}, []string{bridgeOnlyWeb, only + sts}), false, awsStatic, "", awsConditional, awsStatic, true},
		{"no capital letters needed", trust([]string{bridgeOnlyWeb, "StringEqualsIgnoreCase ISSUER:aud = CORP"}), false, "", awsStatic, awsConditional, awsStatic, false},
		{"all with a condition, the account without", trust([]string{only + sts, tag}, []string{bridgeOnlyWeb, only + sts}), false, awsStatic, "", awsConditional, awsStatic, false},
	} {
		r := awsAdmin()
		r.Trust = tt.trust
		a := bridgeNew(t, "API", awsWorld{"role/r": r})
		a.account("shop", "web")
		if tt.asks {
			a.asks("shop", "web", askAWS, role)
		}
		pods := map[string]string{}
		for name, audience := range map[string]string{"s": sts, "c": corp} {
			pods[audience] = a.workload(kubeWorkload{Kind: "Pod", Name: name, Account: "web", Live: true, Tokens: []string{audience}})
		}
		g, name := graphOf(t, a.c), crossRole.name
		for audience, want := range map[string]string{sts: tt.sts, corp: tt.corp} {
			from := pods[audience]
			if tt.through && related(g, from, name, role) == "" {
				if from = "k8s:prod:token:shop:" + audience; !reaches(g, pods[audience], from) && want != "" {
					t.Errorf("%s: a pod does not lead to its token for %s", tt.name, audience)
				}
			}
			if tt.through && want == "" { // the other one is for all accounts
				continue
			}
			bridgeCheck(t, tt.name+", "+audience, g, [4]string{from, name, role, want})
		}
		bridgeCheck(t, tt.name, g, [4]string{bridgeWeb, name, role, tt.account}, [4]string{bridgeAdmin, name, role, tt.admins})
		if shown := bridgeExposed(g, &crossEveryone); strings.Contains(shown, "|") {
			t.Errorf("%s: shown %q", tt.name, shown)
		}
	}
	// What is open names the usual audience, not the first one by name.
	a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb)})
	a.account("shop", "web")
	if got := bridgeGrounds(graphOf(t, a.c), bridgeWeb, crossRole.name, role); !strings.Contains(got, "no pod gets one for "+awsAudience) {
		t.Errorf("open: %s", got)
	}
	// Only the provider for this issuer in the account of the role says what is accepted. Here it
	// lists nothing.
	a = bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb, only+sts)})
	a.account("shop", "web")
	awsKeep(t, a.c, kindAWSIssuer, map[string]awsIssuer{
		awsARN("oidc-provider/" + bridgeIssuer): {URL: bridgeIssuer}, awsARN("oidc-provider/" + bridgeOther): {URL: bridgeOther, Audiences: []string{"vault"}},
		"arn:aws:iam::444455556666:oidc-provider/" + bridgeIssuer: {URL: bridgeIssuer, Audiences: []string{"vault"}},
	})
	bridgeCheck(t, "no list", graphOf(t, a.c), [4]string{bridgeWeb, crossRole.name, role, awsConditional})
	// An account that does not exist is shown once, not for each audience.
	gone := bridgeRole(bridgeIssuer, "StringEquals ISSUER:sub = system:serviceaccount:shop:gone,system:serviceaccount:shop:lost")
	a = bridgeNew(t, "API", awsWorld{"role/q": gone, "role/r": gone})
	if got := bridgeExposed(graphOf(t, a.c), &crossGhost); got != "shop/gone of prod: q | shop/lost of prod: q | shop/gone of prod: r | shop/lost of prod: r" {
		t.Errorf("shown %q", got)
	}
}

// Accounts that a pattern already covers are not asked about one by one.
func TestBridgePatternsAreAskedOnce(t *testing.T) {
	for _, subject := range []string{"*", kubeRobot + "*", kubeRobot + "shop:*"} {
		w := awsWorld{}
		for i := range 20 {
			w[fmt.Sprint("role/r", i)] = bridgeRole(bridgeIssuer, "StringLike ISSUER:sub = "+subject, "StringEquals ISSUER:aud = "+awsAudience+",vault", "StringEquals aws:RequestTag/team = shop")
		}
		a := bridgeNew(t, "API", w)
		for i := range 500 {
			a.account("shop", fmt.Sprint("a", i))
			a.account(fmt.Sprint("n", i), "a")
		}
		a.c.lim.Work = 400_000 // asking about all of them takes more than 640,000
		if g := graphOf(t, a.c); len(g.full) > 0 {
			t.Errorf("%s: cut: %q", subject, g.full)
		}
	}
}

// When the exports do not have the audiences of the identity provider, those that the pods have a
// token for are asked about, and that the provider takes them stays open.
func TestBridgeAudiencesOfPods(t *testing.T) {
	const aud, shop = "ISSUER:aud = ", "StringLike ISSUER:sub = system:serviceaccount:shop:*"
	role := awsARN("role/r")
	for _, tt := range []struct {
		tests                 []string
		sts, corp, cork, cafe string // what a pod with a token for this audience gets
		account, admins       string
		named                 string // the audience that the open point of the account names
	}{
		{[]string{bridgeOnlyWeb}, awsConditional, awsConditional, awsConditional, awsConditional, awsConditional, awsConditional, awsAudience},
		{[]string{bridgeOnlyWeb, "StringLike " + aud + "cor*"}, "", awsConditional, awsConditional, "", awsConditional, awsConditional, "cor*"},
		{[]string{bridgeOnlyWeb, "StringLike " + aud + "vault*"}, "", "", "", "", awsConditional, awsConditional, "vault*"},
		{[]string{bridgeOnlyWeb, "StringEquals " + aud + "corp"}, "", awsStatic, "", "", awsConditional, awsStatic, "corp"},
		{[]string{bridgeOnlyWeb, "StringLike " + aud + "corp,ca*"}, "", awsStatic, "", awsConditional, awsConditional, awsStatic, "corp"},
		{[]string{shop, "StringLike " + aud + "cor*"}, "", awsConditional, awsConditional, "", "", awsConditional, ""},
	} {
		a := bridgeNew(t, "API", awsWorld{"role/r": bridgeRole(bridgeIssuer, tt.tests...)})
		awsKeep(t, a.c, kindAWSIssuer, map[string]awsIssuer{awsARN("oidc-provider/" + bridgeIssuer): {URL: bridgeIssuer}})
		a.account("shop", "web")
		pods := map[string]string{awsAudience: tt.sts, "corp": tt.corp, "cork": tt.cork, "cafe": tt.cafe}
		for audience := range pods {
			a.workload(kubeWorkload{Kind: "Pod", Name: audience, Account: "web", Live: true, Tokens: []string{audience}})
		}
		g, name := graphOf(t, a.c), fmt.Sprint(tt.tests)
		for audience, want := range pods {
			from := kubeWorkloadID("prod", "shop", "Pod", audience)
			if tt.account == "" && want != "" { // the namespace has it
				from = "k8s:prod:token:shop:" + audience
			}
			bridgeCheck(t, name, g, [4]string{from, crossRole.name, role, want})
			if reaches(g, kubeWorkloadID("prod", "shop", "Pod", audience), role) != (want != "") {
				t.Errorf("%s: %s", name, audience)
			}
		}
		bridgeCheck(t, name, g, [4]string{bridgeWeb, crossRole.name, role, tt.account}, [4]string{bridgeAdmin, crossRole.name, role, tt.admins})
		if got := bridgeGrounds(g, bridgeWeb, crossRole.name, role); tt.named != "" && !strings.Contains(got, "no pod gets one for "+tt.named+" by itself") {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// A deny for everybody but one account, or for every audience but one, names whom the role is for.
func TestBridgeDenyOfAllOthers(t *testing.T) {
	const sub, aud = "ISSUER:sub = system:serviceaccount:shop:", "ISSUER:aud = "
	role := awsARN("role/r")
	build := func(deny string, tests ...string) kubeAt {
		r := bridgeRole(bridgeIssuer, tests...)
		for _, one := range bridgeToken(bridgeIssuer, deny).Statements {
			one.Deny = true
			r.Trust.Statements = append(r.Trust.Statements, one)
		}
		a := bridgeNew(t, "API", awsWorld{"role/r": r})
		a.account("shop", "web")
		a.account("shop", "api")
		return a
	}
	for _, deny := range []string{"StringNotEquals " + sub + "web", "StringNotLike " + sub + "w*"} {
		bridgeCheck(t, deny, graphOf(t, build(deny).c), [4]string{bridgeWeb, crossRole.name, role, awsConditional},
			[4]string{kubeAccountID("prod", "shop", "api"), crossRole.name, role, ""}, [4]string{bridgeAdmin, crossRole.name, role, awsStatic})
	}
	// Without a list of the provider, only the policy names the audience.
	for _, tt := range [][2]string{{"StringNotEquals " + aud + "corp", "corp"}, {"StringNotLike " + aud + "cor*", "cor*"}} {
		a := build(tt[0], bridgeOnlyWeb)
		awsKeep(t, a.c, kindAWSIssuer, map[string]awsIssuer{awsARN("oidc-provider/" + bridgeIssuer): {URL: bridgeIssuer}})
		got := bridgeGrounds(graphOf(t, a.c), bridgeWeb, crossRole.name, role)
		if !strings.Contains(got, "no pod gets one for "+tt[1]+" by itself") || strings.Contains(got, "lists the audience") != (tt[1] == "cor*") {
			t.Errorf("%s: %q", tt[0], got)
		}
	}
}

// Many roles that trust one account, each for several audiences, are not compared with each other.
func TestBridgeManyRolesOfAnAccount(t *testing.T) {
	w := awsWorld{}
	for i := range 1000 {
		w[fmt.Sprint("role/r", i)] = bridgeRole(bridgeIssuer, bridgeOnlyWeb)
	}
	a := bridgeNew(t, "API", w)
	awsKeep(t, a.c, kindAWSIssuer, map[string]awsIssuer{awsARN("oidc-provider/" + bridgeIssuer): {URL: bridgeIssuer, Audiences: []string{awsAudience, "a", "b", "c", "d"}}})
	a.account("shop", "web")
	a.c.lim.Work = 5_000_000 // comparing them takes more than 12,000,000
	if g := graphOf(t, a.c); len(g.full) > 0 {
		t.Errorf("cut: %q", g.full)
	}
}

// Two federated credentials for one account and one identity, of which only one is certain.
func TestBridgeTwoCredentials(t *testing.T) {
	const issuer = "aks.example.invalid/tenant/prod/"
	for _, swapped := range []bool{false, true} {
		a, z := kubeNew(t), azureNew()
		z.Collector = a.c
		id := z.identity("bot", "bot")
		z.put(kindAzureCluster, bridgeAKS, azureCluster{Name: "prod", Issuer: issuer})
		slash, corp := "a", "b"
		if swapped {
			slash, corp = corp, slash
		}
		z.put(kindAzureTrust, slash, azureTrust{Owner: id, Name: slash, Issuer: strings.TrimSuffix(issuer, "/"), Subject: kubeRobot + "shop:web"})
		z.put(kindAzureTrust, corp, azureTrust{Owner: id, Name: corp, Issuer: issuer, Subject: kubeRobot + "shop:web", Audiences: []string{"corp"}})
		a.account("shop", "web")
		usual := a.workload(kubeWorkload{Kind: "Pod", Name: "usual", Account: "web", Live: true, Tokens: []string{azureAudience}})
		other := a.workload(kubeWorkload{Kind: "Pod", Name: "other", Account: "web", Live: true, Tokens: []string{"corp"}})
		name := crossFederated.name
		bridgeCheck(t, fmt.Sprint(swapped), graphOf(t, a.c), [4]string{usual, name, azS("bot"), awsConditional}, [4]string{other, name, azS("bot"), awsStatic}, [4]string{bridgeAdmin, name, azS("bot"), awsStatic})
	}
}

// Without the exports of the GKE cluster, the trust of a Google service account names its project.
func TestBridgeGCPAnnotation(t *testing.T) {
	const member = "serviceAccount:demo-app.svc.id.goog[shop/web]"
	for _, tt := range []struct{ name, role, member, asks, want string }{
		{"asks", "roles/iam.workloadIdentityUser", member, gcpTestDeploy, awsConditional},
		{"the trust has expired", "roles/iam.workloadIdentityUser", member, gcpTestDeploy, ""},
		{"asks for another", "roles/iam.workloadIdentityUser", member, "app@demo-app.iam.gserviceaccount.com", ""},
		{"another right", "roles/viewer", member, gcpTestDeploy, ""},
		{"another account is trusted", "roles/iam.workloadIdentityUser", "serviceAccount:demo-app.svc.id.goog[shop/api]", gcpTestDeploy, ""},
	} {
		grant := []string{tt.role, tt.member}
		if tt.name == "the trust has expired" {
			grant = append(grant, gcpTestPast)
		}
		a := kubeNew(t)
		a.c = gcpWith(t, map[string]gcpPolicy{gcpTestSA: gcpAccess(grant)})
		a.put(kindKubeCluster, kubeCluster{Seen: []string{"ServiceAccount"}})
		a.asks("shop", "web", askGCP, tt.asks)
		pod := a.workload(kubeWorkload{Kind: "Pod", Name: "p", Account: "web", Live: true})
		host := a.workload(kubeWorkload{Kind: "Pod", Name: "h", Account: "web", Live: true, HostNetwork: true})
		g := graphOf(t, a.c)
		bridgeCheck(t, tt.name, g, [4]string{bridgeWeb, crossAnnotated.name, "gcp:" + member, tt.want},
			[4]string{pod, crossAnnotated.name, "gcp:" + member, tt.want}, [4]string{host, crossAnnotated.name, "gcp:" + member, ""})
	}
}

// A pod with a token for a workload identity pool, from exports.
func TestBridgePoolExports(t *testing.T) {
	const provider = "projects/111122223333/locations/global/workloadIdentityPools/ci-pool/providers/cluster"
	g := graphOf(t, collect(t, append(slices.Clone(gcpEstate),
		export{Origin{Name: "provider.json"}, `[{"name":"` + provider + `","state":"ACTIVE","attributeMapping":{"google.subject":"assertion.sub"},
 "oidc":{"issuerUri":"https://container.googleapis.com/v1/projects/demo-app/locations/europe-west1/clusters/prod"}}]`},
		export{Origin{Name: "cluster.json", Cluster: "gke_demo-app_europe-west1_prod"}, companyCluster(`"labels":{}`, "gce://demo-app/europe-west1-b/node-1", "", "{}", "//iam.googleapis.com/"+provider)})...))
	p, err := g.Paths(context.Background(), Query{From: []string{"ci/deploy-1"}, To: gcpEstateBuilder, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	const want = "pod ci/deploy-1 (gke_demo-app_europe-west1_prod) token for another audience in a pod token for //iam.googleapis.com/" + provider
	if got := written(p); !strings.HasPrefix(got, want) {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// Without its Kubernetes exports, whoever controls a cluster of any cloud still gets what trusts
// its service accounts, and it is said that the workloads are not known.
func TestBridgeAlone(t *testing.T) {
	const aks, tag = "oidc.example.invalid/prod", ":system:serviceaccount:shop:web"
	for _, tt := range []struct {
		name, issuer, admin string
		cluster             func(z *azureTest)
	}{
		{"EKS", bridgeIssuer, kubeAdminID(bridgeEKS), func(z *azureTest) {
			awsKeep(t, z.Collector, kindAWSCluster, map[string]awsCluster{bridgeEKS: {Name: "prod", Issuer: bridgeIssuer}})
		}},
		{"GKE", "container.googleapis.com/v1/" + bridgeGKE, kubeAdminID(bridgeGKE), func(z *azureTest) {
			z.put(kindGCPPolicy, "projects/demo-app", gcpAccess([]string{"roles/container.admin", gcpTestAna}))
			z.put(kindGCPCluster, bridgeGKE, gcpCluster{Name: "prod", Project: "demo-app"})
		}},
		{"AKS", aks, azureSubjectID(bridgeAKS), func(z *azureTest) {
			z.put(kindAzureCluster, bridgeAKS, azureCluster{Name: "prod", Issuer: aks})
		}},
	} {
		for _, known := range []bool{true, false} {
			z := azureNew()
			c := z.Collector
			awsWorld{"role/r": bridgeRole(tt.issuer, bridgeOnlyWeb), "role/ops": awsAdmin()}.in(t, awsHome, c)
			id := z.identity("bot", "bot")
			z.put(kindAzureTrust, "trust", azureTrust{Owner: id, Issuer: tt.issuer, Subject: tag[1:]})
			want, role, begin := "", "", startOutside
			if known {
				tt.cluster(z)
				want, role, begin = awsStatic, awsConditional, startNone // the trust policy of the role does not test the audience
			}
			g := graphOf(t, c)
			bridgeCheck(t, tt.name, g, [4]string{tt.admin, crossRole.name, awsARN("role/r"), role}, [4]string{tt.admin, crossFederated.name, azS("bot"), want})
			// AWS and Azure have no node for the tokens of a cluster of their own.
			for _, outside := range []string{"aws:token:" + tt.issuer + tag, "azure:outside:" + tt.issuer + " " + tag[1:]} {
				if i, ok := g.index[outside]; ok && g.nodes[i].start != begin {
					t.Errorf("%s, known %t: %s starts as %d", tt.name, known, outside, g.nodes[i].start)
				}
			}
			if slices.Contains(g.notes, crossNoteAlone) != known {
				t.Errorf("%s, known %t: notes %q", tt.name, known, g.notes)
			}
		}
	}
}

// Identities of a cloud that the exports do not have are missing, and that is said.
func TestBridgeMissingCloud(t *testing.T) {
	const client = "0000-client"
	world := func(t *testing.T, a kubeAt) { awsWorld{"role/r": awsAdmin()}.in(t, awsHome, a.c) }
	for _, tt := range []struct {
		name   string
		change func(t *testing.T, a kubeAt)
		want   bool
	}{
		{"nothing of a cloud", func(t *testing.T, a kubeAt) { a.put(kindKubeNode, kubeNode{Provider: "kind://docker/x/n1"}, "n1") }, false},
		{"a role", func(t *testing.T, a kubeAt) { a.asks("shop", "web", askAWS, awsARN("role/r")) }, true},
		{"a role that is there", func(t *testing.T, a kubeAt) { world(t, a); a.asks("shop", "web", askAWS, awsARN("role/r")) }, false},
		{"a Google service account", func(t *testing.T, a kubeAt) { a.asks("shop", "web", askGCP, gcpTestDeploy) }, true},
		{"one that is there", func(t *testing.T, a kubeAt) {
			a.c.put(kindGCPAccount, gcpTestDeploy, gcpAccount{Project: "demo-app"})
			a.asks("shop", "web", askGCP, gcpTestDeploy)
		}, false},
		{"an identity of Azure", func(t *testing.T, a kubeAt) { a.asks("shop", "web", askAzure, client) }, true},
		{"an identity that is there", func(t *testing.T, a kubeAt) {
			a.c.put(kindAzureSubject, "bot", azureSubject{Kind: azureServicePrincipal, App: client})
			a.asks("shop", "web", askAzure, strings.ToUpper(client))
		}, false},
		{"a node without a provider", func(t *testing.T, a kubeAt) { a.put(kindKubeNode, kubeNode{}, "n1") }, false},
		{"a node in AWS", func(t *testing.T, a kubeAt) { a.put(kindKubeNode, kubeNode{Provider: eksTestHost}, "n1") }, true},
		{"a node in AWS and its account", func(t *testing.T, a kubeAt) { world(t, a); a.put(kindKubeNode, kubeNode{Provider: eksTestHost}, "n1") }, false},
	} {
		a := kubeNew(t)
		a.put(kindKubeSpace, kubeSpace{}, "shop")
		tt.change(t, a)
		if g := graphOf(t, a.c); slices.Contains(g.notes, crossNoteCloud) != tt.want {
			t.Errorf("%s: notes %q", tt.name, g.notes)
		}
	}
}

// Every kind of edge has the text that a report needs, and a name of its own.
func TestBridgeTexts(t *testing.T) {
	kinds := []*kind{&crossRole, &crossFederated, &crossPool, &crossAnnotated, &crossMounted, &crossPart, &crossMachine, &crossNodeOf, &crossNode,
		&eksRights, &eksOwnEntry, &eksEntry, &eksPolicy, &eksMapped, &eksPodRole, &eksMetadata,
		&gkeProject, &gkeUser, &gkeGroup, &gkeAnyone, &gkePodIdentity, &gkeNewIdentity, &gkePoolOfNodes, &gkePodNode, &aksControl, &aksPodNode, &aksUser, &aksGroup}
	for i := range gkeRights {
		kinds = append(kinds, &gkeRights[i].kind)
	}
	for _, r := range aksRights {
		kinds = append(kinds, &r.way.kind)
	}
	seen := map[string]bool{}
	for _, k := range kinds {
		if k.provider != Cross || k.allows == "" || k.fix == "" || seen[k.name] {
			t.Errorf("%+v", k)
		}
		seen[k.name] = true
	}
}

// bridgeLarge fills a cluster on EKS and its account: 20 pods and 5 service accounts in each
// namespace, half as many trusting roles as namespaces, two nodes for each of them.
func bridgeLarge(t testing.TB, spaces int) *Collector {
	t.Helper()
	w := awsWorld{"role/node": awsAdmin("Allow sts:AssumeRole to Service:ec2.amazonaws.com")}
	for i := range spaces / 2 {
		subject := fmt.Sprintf("StringEquals ISSUER:sub = system:serviceaccount:team-%d:sa%d", i, i%5)
		if i%10 == 0 {
			subject = fmt.Sprintf("StringLike ISSUER:sub = system:serviceaccount:team-%d*:sa1", i)
		}
		w[fmt.Sprintf("role/pod-%d", i)] = bridgeRole(bridgeIssuer, subject, bridgeOnlyAWS)
	}
	a := bridgeNew(t, "API_AND_CONFIG_MAP", w)
	kubeLarge(a, spaces)
	for i := range 2 * spaces {
		id := fmt.Sprintf("i-%017x", i)
		name := fmt.Sprintf("node-team-%d", i)
		a.put(kindKubeNode, kubeNode{Provider: "aws:///eu-test-1a/" + id}, name)
		awsKeep(t, a.c, kindAWSResource, map[string]awsResource{"arn:aws:ec2:eu-test-1:111122223333:instance/" + id: {Name: name, Roles: []string{awsARN("role/node")}, State: "running", Tokens: "optional"}})
	}
	for i := range spaces {
		space, one := fmt.Sprintf("team-%d", i), fmt.Sprintf("sa%d", i%5)
		a.asks(space, one, askAWS, awsARN(fmt.Sprintf("role/pod-%d", i)))
		awsKeep(t, a.c, kindAWSPodRole, map[string]awsPodRole{
			fmt.Sprintf("arn:aws:eks:eu-test-1:111122223333:podidentityassociation/prod/a-%d", i): {Cluster: "prod", Namespace: space, Account: one, Role: awsARN("role/node")},
		})
	}
	return a.c
}

// Much data, and data that is made to be slow, ends in time, either done or cut.
func TestBridgeSize(t *testing.T) {
	const many = 1500
	trusts := func(subject func(i int) string) *Collector {
		w := awsWorld{}
		for i := range 300 {
			w[fmt.Sprintf("role/r%d", i)] = bridgeRole(bridgeIssuer, "StringLike ISSUER:sub = "+subject(i))
		}
		a := bridgeNew(t, "API", w)
		for i := range many {
			a.account(fmt.Sprintf("n%d", i), "a"+strings.Repeat("a", 60))
			a.workload(kubeWorkload{Kind: "Pod", Name: fmt.Sprint("p", i), Account: "web", Live: true, Tokens: []string{"sts.amazonaws.com", fmt.Sprint(i)}})
		}
		return a.c
	}
	for name, fill := range map[string]func() *Collector{
		"a large cluster": func() *Collector { return bridgeLarge(t, 200) },
		"patterns that match late": func() *Collector {
			return trusts(func(i int) string { return kubeRobot + strings.Repeat("*a", 20) + fmt.Sprint(i) })
		},
		"many clusters on both sides": func() *Collector {
			c := NewCollector(Limits{})
			for i := range 2 * many {
				c.put(kindAWSCluster, fmt.Sprintf("arn:aws:eks:eu-test-1:111122223333:cluster/c%d", i), awsCluster{Name: "same"})
				c.put(kindKubeCluster, fmt.Sprint("k", i), kubeCluster{Mappings: []kubeMapped{{Principal: awsARN("role/r"), User: "r"}}})
			}
			return c
		},
		"patterns that match everything": func() *Collector { return trusts(func(int) string { return "*" }) },
		"many managed clusters": func() *Collector {
			a := kubeNew(t)
			for i := range many / 3 {
				awsKeep(t, a.c, kindAWSCluster, map[string]awsCluster{fmt.Sprintf("arn:aws:eks:eu-test-1:111122223333:cluster/c%d", i): {Name: "same"}})
				awsKeep(t, a.c, kindAWSEntry, map[string]awsEntry{fmt.Sprintf("same %d", i): {Cluster: "same", Principal: awsARN(fmt.Sprint("role/r", i)), Policies: []awsEntryGrant{{Policy: eksTestPolicy + "AmazonEKSClusterAdminPolicy"}}}})
			}
			return a.c
		},
	} {
		c := fill()
		start := time.Now()
		if _, err := c.Graph(context.Background()); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > 60*time.Second {
			t.Errorf("%s took %s", name, took)
		}
	}
	// Without room or steps there is no panic, and what was cut is said.
	for _, lim := range []Limits{{Objects: 1}, {Objects: 10}, {Objects: 40}, {Objects: 60}, {Work: 1}, {Work: 50}, {Work: 500}, {Work: 3000}, {Edges: 5}} {
		c := bridgeLarge(t, 4)
		c.lim = lim.withDefaults()
		if g, err := c.Graph(context.Background()); err != nil || len(g.full) == 0 {
			t.Errorf("%+v: %v, %v", lim, err, g.full)
		}
	}
}

func BenchmarkBridgeGraph(b *testing.B) {
	c := bridgeLarge(b, 1000)
	b.ReportAllocs()
	for b.Loop() {
		g, err := c.Graph(context.Background())
		if err != nil || len(g.full) > 0 {
			b.Fatal(err, g.full)
		}
		b.ReportMetric(float64(len(g.edges)), "edges")
	}
}

// The exports of a project and of the GKE cluster in it, as the tools write them.
var gkeCompany = []export{
	{Origin{Name: "projects.json"}, `[{"projectId":"demo-app","projectNumber":"111122223333","name":"Demo App"}]`},
	{Origin{Name: "policy.json", Subject: "projects/demo-app"}, `{"version":3,"etag":"BwXAAAAAAAA=","bindings":[
 {"role":"roles/editor","members":["serviceAccount:111122223333-compute@developer.gserviceaccount.com"]},
 {"role":"roles/owner","members":["serviceAccount:deployer@demo-app.iam.gserviceaccount.com"]},
 {"role":"roles/container.admin","members":["user:kim@corp.example"]}]}`},
	{Origin{Name: "accounts.json"}, `[
 {"name":"projects/demo-app/serviceAccounts/deployer@demo-app.iam.gserviceaccount.com","projectId":"demo-app","uniqueId":"100000000000000000001","email":"deployer@demo-app.iam.gserviceaccount.com"},
 {"name":"projects/demo-app/serviceAccounts/111122223333-compute@developer.gserviceaccount.com","projectId":"demo-app","uniqueId":"100000000000000000002","email":"111122223333-compute@developer.gserviceaccount.com"}]`},
	{Origin{Name: "policy-deployer.json", Subject: "deployer@demo-app.iam.gserviceaccount.com"}, `{"version":1,"etag":"BwXBBBBBBBB=","bindings":[
 {"role":"roles/iam.workloadIdentityUser","members":["serviceAccount:demo-app.svc.id.goog[ci/deployer]"]}]}`},
	{Origin{Name: "clusters.json"}, `[{"name":"prod","location":"europe-west1","selfLink":"https://container.googleapis.com/v1/projects/demo-app/locations/europe-west1/clusters/prod","workloadIdentityConfig":{"workloadPool":"demo-app.svc.id.goog"},"masterAuth":{"clientKey":"FAKE-SECRET-MARKER"},
 "nodePools":[{"name":"main","config":{"serviceAccount":"default","oauthScopes":["https://www.googleapis.com/auth/cloud-platform"],"workloadMetadataConfig":{"mode":"GKE_METADATA"}}}]}]`},
	{Origin{Name: "instances.json"}, `[{"kind":"compute#instance","id":"1000000000000000001","name":"gke-1","status":"RUNNING","zone":"https://www.googleapis.com/compute/v1/projects/demo-app/zones/europe-west1-b","selfLink":"https://www.googleapis.com/compute/v1/projects/demo-app/zones/europe-west1-b/instances/gke-1",
 "serviceAccounts":[{"email":"111122223333-compute@developer.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform"]}],"metadata":{"items":[{"key":"kube-env","value":"FAKE-SECRET-MARKER"}]}}]`},
	{Origin{Name: "cluster.json", Cluster: "gke_demo-app_europe-west1_prod"}, companyCluster(`"labels":{"cloud.google.com/gke-nodepool":"main"}`, "gce://demo-app/europe-west1-b/gke-1", "", "{}", "")},
}

// The exports of a subscription and of the AKS cluster in it.
var aksCompany = []export{
	{Origin{Name: "aks.json"}, `{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/app/providers/Microsoft.ContainerService/managedClusters/prod","name":"prod","type":"Microsoft.ContainerService/ManagedClusters",
 "identityProfile":{"kubeletidentity":{"resourceId":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/MC_app/providers/Microsoft.ManagedIdentity/userAssignedIdentities/prod-agentpool","clientId":"cccccccc-0000-4000-8000-0000000000c6","objectId":"cccccccc-0000-4000-8000-000000000006"}},
 "servicePrincipalProfile":{"clientId":"msi","secret":"FAKE-SECRET-MARKER"},"networkProfile":{"podLinkLocalAccess":"None"},"oidcIssuerProfile":{"enabled":true,"issuerUrl":"https://oidc.example.invalid/prod/"},"nodeResourceGroup":"MC_app"}`},
	{Origin{Name: "scale-sets.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/MC_app/providers/Microsoft.Compute/virtualMachineScaleSets/pool1","name":"pool1","type":"Microsoft.Compute/virtualMachineScaleSets",
 "identity":{"type":"UserAssigned","userAssignedIdentities":{"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/MC_app/providers/Microsoft.ManagedIdentity/userAssignedIdentities/prod-agentpool":{"clientId":"cccccccc-0000-4000-8000-0000000000c6","principalId":"cccccccc-0000-4000-8000-000000000006"}}},
 "virtualMachineProfile":{"userData":"FAKE-SECRET-MARKER"}}]`},
	{Origin{Name: "role-assignments.json"}, `[
 {"id":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000001","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001","roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635","roleDefinitionName":"Owner","principalId":"cccccccc-0000-4000-8000-000000000006","principalType":"ServicePrincipal"},
 {"id":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000002","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001","roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635","roleDefinitionName":"Owner","principalId":"cccccccc-0000-4000-8000-000000000001","principalType":"ServicePrincipal"},
 {"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000003","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app","roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/0ab0b1a8-8aac-4efd-b8c2-3ee1fb270be8","roleDefinitionName":"Azure Kubernetes Service Cluster Admin Role","principalId":"bbbbbbbb-0000-4000-8000-000000000006","principalType":"User","principalName":"kube@corp.example"}]`},
	{Origin{Name: "identities.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer","name":"deployer","type":"Microsoft.ManagedIdentity/userAssignedIdentities","clientId":"cccccccc-0000-4000-8000-0000000000c1","principalId":"cccccccc-0000-4000-8000-000000000001","tenantId":"99999999-0000-4000-8000-000000000001"}]`},
	{Origin{Name: "federated-credentials.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer/federatedIdentityCredentials/pod","name":"pod","type":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials","issuer":"https://oidc.example.invalid/prod/","subject":"system:serviceaccount:ci:deployer","audiences":["api://AzureADTokenExchange"]}]`},
	{Origin{Name: "cluster.json", Cluster: "prod"}, companyCluster(`"labels":{"agentpool":"pool1"}`, aksInSet+"0",
		`,"annotations":{"azure.workload.identity/client-id":"cccccccc-0000-4000-8000-0000000000c1"}`, `{"azure.workload.identity/use":"true"}`, azureAudience)},
}

// companyCluster is a cluster with a node, a service account that has an identity in the cloud,
// and three running pods: one that is not isolated, one of this account and one with neither.
func companyCluster(labels, provider, annotations, podLabels, audience string) string {
	token, mount := "", ""
	if audience != "" {
		mount = `,"volumeMounts":[{"name":"t","mountPath":"/var/run/secrets/cloud"}]`
		token = `,"volumes":[{"name":"t","projected":{"sources":[{"serviceAccountToken":{"path":"token","audience":"` + audience + `"}}]}}]`
	}
	pod := func(space, name, account, labels, more, volumes string) string {
		return `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"` + name + `","namespace":"` + space + `","labels":` + labels + `},"spec":{"nodeName":"n1","serviceAccountName":"` + account +
			`","automountServiceAccountToken":false,"containers":[{"name":"main","env":[{"name":"KEY","value":"FAKE-SECRET-MARKER"}]` + more + `}]` + volumes + `},"status":{"phase":"Running"}}`
	}
	return `{"apiVersion":"v1","kind":"List","items":[
 {"apiVersion":"v1","kind":"Node","metadata":{"name":"n1",` + labels + `},"spec":{"providerID":"` + provider + `"}},
 {"apiVersion":"v1","kind":"Namespace","metadata":{"name":"ci"}},
 {"apiVersion":"v1","kind":"Namespace","metadata":{"name":"shop"}},
 {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"deployer","namespace":"ci"` + annotations + `}},
 {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"agent","namespace":"shop"}},
 ` + pod("shop", "agent-1", "agent", "{}", `,"securityContext":{"privileged":true}`, "") + `,
 ` + pod("ci", "deploy-1", "deployer", podLabels, mount, token) + `,
 ` + pod("shop", "quiet-1", "agent", "{}", "", "") + `]}`
}

// change is one other value in a file of the exports.
type change struct{ file, from, to string }

// These let pods reach the metadata service of their node.
var (
	eksOpenPods = change{"instances.json", `"required"`, `"optional"`}
	gkeOpenPods = change{"clusters.json", "GKE_METADATA", "GCE_METADATA"}
	aksOpenPods = change{"aks.json", `"podLinkLocalAccess":"None"`, `"podLinkLocalAccess":"IMDS"`}
)

func (c change) in(t *testing.T, exports []export) []export {
	t.Helper()
	out, found := slices.Clone(exports), c.file == ""
	for i := range out {
		if out[i].Name == c.file {
			found = found || strings.Contains(out[i].data, c.from)
			out[i].data = strings.ReplaceAll(out[i].data, c.from, c.to)
		}
	}
	if !found {
		t.Fatalf("%s does not have %s", c.file, c.from)
	}
	return out
}

// Whole ways between the exports of a cloud and of its cluster, and the settings that close
// them. Only what is certain counts.
func TestCompanyPaths(t *testing.T) {
	const (
		eksNode    = "node n1 (prod) node is a virtual machine ec2:instance i-0123456789abcdef0 (111122223333) runs with the role role node (111122223333)"
		gkeAccount = "service account 111122223333-compute@developer.gserviceaccount.com (demo-app) roles/editor projects/demo-app (Demo App)"
		gkeName    = "(gke_demo-app_europe-west1_prod)"
		gkeMember  = "GKE workload identity kubernetes service account demo-app.svc.id.goog[ci/deployer] (demo-app) iam.serviceAccounts.getAccessToken service account deployer@demo-app.iam.gserviceaccount.com"
		gkeOwner   = " resourcemanager.projects.setIamPolicy projects/demo-app (Demo App)"
		aksOwner   = " (11111111-0000-4000-8000-000000000001) * with Microsoft.Authorization/roleAssignments/write subscription 11111111-0000-4000-8000-000000000001"
		aksKube    = "user kube@corp.example Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action group of resources AKS clusters with local accounts in resource group app (11111111-0000-4000-8000-000000000001) contains AKS cluster prod (11111111-0000-4000-8000-000000000001) administrator of the AKS cluster administrator of prod"
	)
	none, eksAdmin, gkeAdmin, aksAdmin := change{}, awsAdminID("111122223333"), gcpControlID("projects/demo-app"), azureControlID(azSub)
	for _, tt := range []struct {
		name    string
		exports []export
		change  change
		from    string
		to      string
		want    string
	}{
		{"EKS, a pod that is not isolated", eksCompany, none, "shop/agent-1", eksAdmin, "pod shop/agent-1 (prod) privileged container " + eksNode + " administrator policy administrator of account 111122223333 = 5"},
		{"EKS, a token", eksCompany, none, "shop/web", eksAdmin, "service account shop/web (prod) service account token + sts:AssumeRoleWithWebIdentity role web (111122223333) administrator policy administrator of account 111122223333 = 1"},
		{"EKS, a user to the cluster", eksCompany, none, "dana", "k8s:prod:administrator", "user dana (111122223333) sts:AssumeRole role ops (111122223333) EKS access policy administrator of prod = 2"},
		{"EKS, on to another role", eksCompany, none, "dana", awsARN("role/web"), "user dana (111122223333) sts:AssumeRole role ops (111122223333) EKS access policy administrator of prod administrator of the cluster every service account (prod) " +
			"includes every service account in shop (prod) includes service account shop/web (prod) service account token + sts:AssumeRoleWithWebIdentity role web (111122223333) = 3"},
		{"EKS, required tokens and one hop", eksCompany, none, "shop/quiet-1", eksAdmin, ""},
		{"EKS, tokens are optional", eksCompany, eksOpenPods, "shop/quiet-1", eksAdmin, "pod shop/quiet-1 (prod) instance metadata service role node (111122223333) administrator policy administrator of account 111122223333 = 1"},
		{"EKS, two hops", eksCompany, change{"instances.json", `"HttpPutResponseHopLimit":1`, `"HttpPutResponseHopLimit":2`}, "shop/quiet-1", eksAdmin, "pod shop/quiet-1 (prod) instance metadata service role node (111122223333) administrator policy administrator of account 111122223333 = 1"},
		{"EKS, another namespace", eksCompany, change{"identities.json", "serviceaccount:shop:web", "serviceaccount:back:web"}, "shop/web", eksAdmin, ""},
		{"EKS, another issuer", eksCompany, change{"cluster.json", "id/EXAMPLE", "id/ANOTHER"}, "shop/web", eksAdmin, ""},

		{"GKE, a pod that is not isolated", gkeCompany, none, "shop/agent-1", gkeAdmin, "pod shop/agent-1 " + gkeName + " privileged container node n1 " + gkeName + " identity of the nodes " + gkeAccount + " = 7"},
		{"GKE, a node without its pool", gkeCompany, change{"cluster.json", `"cloud.google.com/gke-nodepool":"main"`, ""}, "shop/agent-1", gkeAdmin, "pod shop/agent-1 " + gkeName + " privileged container node n1 " + gkeName +
			" node is a virtual machine compute instance gke-1 (demo-app) attached service account " + gkeAccount + " = 7"},
		{"GKE, an identity", gkeCompany, none, "ci/deployer", gkeAdmin, "service account ci/deployer " + gkeName + " " + gkeMember + gkeOwner + " = 4"},
		{"GKE, the pod of it", gkeCompany, none, "ci/deploy-1", gkeAdmin, "pod ci/deploy-1 " + gkeName + " " + gkeMember + gkeOwner + " = 4"},
		{"GKE, a user on to another account", gkeCompany, none, "kim@corp.example", "deployer@demo-app.iam.gserviceaccount.com", "user kim@corp.example roles/container.admin administrator of gke_demo-app_europe-west1_prod administrator of the cluster every service account " + gkeName +
			" includes every service account in ci " + gkeName + " includes service account ci/deployer " + gkeName + " " + gkeMember + " = 3"},
		{"GKE, the metadata server", gkeCompany, none, "shop/quiet-1", gkeAdmin, ""},
		{"GKE, no metadata server", gkeCompany, gkeOpenPods, "shop/quiet-1", gkeAdmin, "pod shop/quiet-1 " + gkeName + " service account of the node from the metadata service " + gkeAccount + " = 3"},
		{"GKE, another namespace", gkeCompany, change{"policy-deployer.json", "[ci/", "[shop/"}, "ci/deployer", gkeAdmin, ""},
		{"GKE, another project", gkeCompany, change{"policy-deployer.json", "demo-app.svc", "side.svc"}, "ci/deployer", gkeAdmin, ""},

		{"AKS, a pod that is not isolated", aksCompany, none, "shop/agent-1", aksAdmin, "pod shop/agent-1 (prod) privileged container node n1 (prod) identity of the nodes managed identity prod-agentpool" + aksOwner + " = 6"},
		{"AKS, a token", aksCompany, none, "ci/deployer", aksAdmin, "service account ci/deployer (prod) service account token + federated credential managed identity deployer" + aksOwner + " = 2"},
		{"AKS, the pod of it", aksCompany, none, "ci/deploy-1", aksAdmin, "pod ci/deploy-1 (prod) service account token + federated credential managed identity deployer" + aksOwner + " = 2"},
		{"AKS, a user on to another identity", aksCompany, none, azKube, azDeployer, aksKube + " administrator of the cluster every service account (prod) includes every service account in ci (prod) includes service account ci/deployer (prod) " +
			"service account token + federated credential managed identity deployer (11111111-0000-4000-8000-000000000001) = 2"},
		{"AKS, pods are kept away", aksCompany, none, "shop/quiet-1", aksAdmin, ""},
		{"AKS, pods are not kept away", aksCompany, aksOpenPods, "shop/quiet-1", aksAdmin, "pod shop/quiet-1 (prod) identity of the node from the metadata service managed identity prod-agentpool" + aksOwner + " = 2"},
		{"AKS, another namespace", aksCompany, change{"federated-credentials.json", "serviceaccount:ci:", "serviceaccount:shop:"}, "ci/deployer", aksAdmin, ""},
		{"AKS, another issuer", aksCompany, change{"federated-credentials.json", "invalid/prod/", "invalid/dev/"}, "ci/deployer", aksAdmin, ""},
	} {
		g := graphOf(t, collect(t, tt.change.in(t, tt.exports)...))
		p, err := g.Paths(context.Background(), Query{From: []string{tt.from}, To: tt.to, Complete: true, Limit: 1})
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
		} else if got := written(p); got != tt.want {
			t.Errorf("%s:\ngot  %s\nwant %s", tt.name, got, tt.want)
		}
	}
}

// Everybody with a way into the control of the cloud, and what stands out by itself.
func TestCompanyExposed(t *testing.T) {
	for _, tt := range []struct {
		name    string
		exports []export
		change  change
		in      Provider
		want    string
		pods    *exposure
		shown   string
	}{
		{"EKS", eksCompany, eksOpenPods, AWS, `
user dana (111122223333) sts:AssumeRole role ops (111122223333) EKS access policy administrator of prod administrator of the cluster every node (prod) includes node n1 (prod) node is a virtual machine ec2:instance i-0123456789abcdef0 (111122223333) runs with the role role node (111122223333) = 2
service account shop/web (prod) service account token + sts:AssumeRoleWithWebIdentity role web (111122223333) = 1
pod shop/agent-1 (prod) instance metadata service role node (111122223333) = 1 +2`, &eksNodeRole, "prod: role node"},
		{"GKE", gkeCompany, gkeOpenPods, GCP, `
user kim@corp.example roles/container.admin administrator of gke_demo-app_europe-west1_prod administrator of the cluster every node (gke_demo-app_europe-west1_prod) includes node n1 (gke_demo-app_europe-west1_prod) identity of the nodes service account 111122223333-compute@developer.gserviceaccount.com (demo-app) roles/editor projects/demo-app (Demo App) = 3
service account ci/deployer (gke_demo-app_europe-west1_prod) GKE workload identity kubernetes service account demo-app.svc.id.goog[ci/deployer] (demo-app) iam.serviceAccounts.getAccessToken service account deployer@demo-app.iam.gserviceaccount.com = 2
node pool prod/main (demo-app) attached service account service account 111122223333-compute@developer.gserviceaccount.com (demo-app) roles/editor projects/demo-app (Demo App) = 2 +1
pod ci/deploy-1 (gke_demo-app_europe-west1_prod) service account of the node from the metadata service service account 111122223333-compute@developer.gserviceaccount.com (demo-app) roles/editor projects/demo-app (Demo App) = 3 +2`, &gkeOpenNodes, "gke_demo-app_europe-west1_prod: service account 111122223333-compute@developer.gserviceaccount.com"},
		{"AKS", aksCompany, aksOpenPods, Azure, `
scale set pool1 (11111111-0000-4000-8000-000000000001) managed identity managed identity prod-agentpool (11111111-0000-4000-8000-000000000001) = 0
user kube@corp.example Microsoft.ContainerService/managedClusters/runcommand/action group of resources AKS clusters that run commands in resource group app (11111111-0000-4000-8000-000000000001) contains AKS cluster prod (11111111-0000-4000-8000-000000000001) = 1
service account ci/deployer (prod) service account token + federated credential managed identity deployer (11111111-0000-4000-8000-000000000001) = 1
pod ci/deploy-1 (prod) service account token + federated credential managed identity deployer (11111111-0000-4000-8000-000000000001) = 1
pod shop/agent-1 (prod) identity of the node from the metadata service managed identity prod-agentpool (11111111-0000-4000-8000-000000000001) = 1 +1`, &aksOpenNodes, "prod: managed identity prod-agentpool"},
	} {
		g := graphOf(t, collect(t, tt.change.in(t, tt.exports)...))
		p, err := g.Exposed(context.Background(), Query{Provider: tt.in, Complete: true})
		if err != nil {
			t.Fatal(err)
		}
		if got := written(p); got != strings.TrimPrefix(tt.want, "\n") {
			t.Errorf("%s:\ngot\n%s\nwant%s", tt.name, got, tt.want)
		}
		if got := bridgeExposed(g, tt.pods); got != tt.shown {
			t.Errorf("%s: shown %q, want %q", tt.name, got, tt.shown)
		}
		if g := graphOf(t, collect(t, tt.exports...)); bridgeExposed(g, tt.pods) != "" {
			t.Errorf("%s: shown although the setting keeps pods away", tt.name)
		}
	}
}

// The same exports a second time and in another order change nothing.
func TestCompanyTwice(t *testing.T) {
	for i, exports := range [][]export{eksCompany, gkeCompany, aksCompany} {
		twice := append(slices.Clone(exports), exports...)
		slices.Reverse(twice)
		if once := edgeList(graphOf(t, collect(t, exports...))); !slices.Equal(once, edgeList(graphOf(t, collect(t, twice...)))) {
			t.Errorf("company %d differs", i)
		}
	}
}

// A service account that does not go through the group of its namespace, because the API server
// denies it a right of this group, still gets the identities that trust the whole namespace.
func TestBridgeDeniedMember(t *testing.T) {
	const web, bot = bridgeWeb, "k8s:prod:account:shop/bot"
	role, group := awsARN("role/r"), "k8s:prod:group:system:serviceaccounts:shop"
	a := bridgeNew(t, "API", awsWorld{"role/r": {Trust: bridgeToken(bridgeIssuer, "StringLike ISSUER:sub = system:serviceaccount:shop:*", bridgeOnlyAWS)}})
	a.account("shop", "web")
	a.account("shop", "bot")
	a.grant("ops", "reader", "Group:system:serviceaccounts:shop", kubeRules("get", "", "secrets"))
	a.grant("shop", "issuer", kubeAlice, kubeRules("create", "", "serviceaccounts/token", "web"))
	a.grant("shop", "actor", "User:bob", kubeRules("impersonate", "", "serviceaccounts", "web"))
	a.grant("ops", "everybody", kubeEverybod, kubeRules("get", "", "configmaps")) // bob does not go through this group, and is in none of accounts
	a.put(kindKubeReview, kubeReview{User: "bob", Self: true, Verb: "get", Resource: "configmaps", Space: "ops"}, "2")
	status := related(graphOf(t, a.c), group, crossRole.name, role)
	a.put(kindKubeReview, kubeReview{User: "system:serviceaccount:shop:web", Self: true, Verb: "get", Resource: "secrets", Space: "ops"}, "1")
	g := graphOf(t, a.c)
	bridgeCheck(t, "the namespace", g,
		[4]string{group, crossRole.name, role, status}, [4]string{web, crossRole.name, role, status}, [4]string{bot, crossRole.name, role, ""},
		[4]string{"k8s:prod:user:bob", crossRole.name, role, ""}, [4]string{"k8s:prod:user:bob", kubeMember.name, "k8s:prod:group:system:authenticated", ""},
		[4]string{web, kubeMember.name, group, ""}, [4]string{bot, kubeMember.name, group, "static_snapshot"})
	secrets := kubeClassID(kubeSecrets, "ops")
	for from, want := range map[string][2]bool{web: {true, false}, bot: {true, true}, "k8s:prod:user:alice": {true, false}, "k8s:prod:user:bob": {false, false}} {
		if got := [2]bool{reaches(g, from, role), reaches(g, from, secrets)}; got != want {
			t.Errorf("%s: %v, want %v", from, got, want)
		}
	}
}

// Who signs in as a user with groups has no right through a group that the API server denies to
// this user as a member of it.
func TestBridgeDeniedMapping(t *testing.T) {
	for _, denied := range []bool{false, true} {
		a := bridgeNew(t, "CONFIG_MAP", awsWorld{"role/ops": {}})
		a.put(kindKubeCluster, kubeCluster{User: "alice", Groups: []string{"corp:ops", kubeSignedIn}, Mappings: []kubeMapped{{Principal: awsARN("role/ops"), User: "alice", Groups: []string{"corp:ops"}}}})
		ci := a.account("shop", "ci")
		a.grant("shop", "ops", "Group:corp:ops", kubeRules("get", "", "secrets"), kubeRules("impersonate", "", "serviceaccounts", "ci"))
		if denied {
			a.put(kindKubeReview, kubeDenied(nil), "1")
		}
		g := graphOf(t, a.c)
		if reaches(g, awsARN("role/ops"), kubeClassID(kubeSecrets, "shop")) == denied || !reaches(g, awsARN("role/ops"), ci) {
			t.Errorf("denied %v: %q", denied, edgeList(g))
		}
	}
}

// Only the mapping says that the user is in the group. The user alone, and the group, keep what
// they have.
func TestBridgeDeniedMappingOnly(t *testing.T) {
	const who, group = "k8s:prod:user:ops", "k8s:prod:group:corp:ops"
	secrets := kubeClassID(kubeSecrets, "shop")
	mapped := func(role, user string, groups ...string) kubeMapped {
		return kubeMapped{Principal: awsARN("role/" + role), User: user, Groups: groups}
	}
	for _, tt := range []struct {
		name   string
		about  kubeCluster
		review kubeReview
		want   bool // the role reads the Secrets
	}{
		{"no answer", kubeCluster{}, kubeReview{User: "ops", Groups: []string{"corp:ops"}, Verb: "delete", Resource: "secrets", Space: "shop"}, true},
		{"the group is named", kubeCluster{}, kubeReview{User: "ops", Groups: []string{"corp:ops"}, Verb: "get", Resource: "secrets", Space: "shop"}, false},
		{"another group is named", kubeCluster{}, kubeReview{User: "ops", Groups: []string{"corp:dev"}, Verb: "get", Resource: "secrets", Space: "shop"}, true},
		{"an own question", kubeCluster{User: "ops"}, kubeReview{User: "ops", Self: true, Verb: "get", Resource: "secrets", Space: "shop"}, false},
		{"an own question without the group", kubeCluster{User: "ops", Groups: []string{"corp:dev"}}, kubeReview{User: "ops", Self: true, Verb: "get", Resource: "secrets", Space: "shop"}, true},
	} {
		a := bridgeNew(t, "CONFIG_MAP", awsWorld{"role/ops": {}, "role/both": {}, "role/other": {}})
		tt.about.Mappings = []kubeMapped{mapped("ops", "ops", "corp:ops"), mapped("both", "ops", "corp:ops", "corp:more"), mapped("other", "other", "corp:ops")}
		a.put(kindKubeCluster, tt.about)
		ci, own, more := a.account("shop", "ci"), a.account("shop", "own"), a.account("shop", "more")
		a.grant("shop", "ops", "Group:corp:ops", kubeRules("get", "", "secrets"), kubeRules("impersonate", "", "serviceaccounts", "ci"))
		a.grant("shop", "more", "Group:corp:more", kubeRules("impersonate", "", "serviceaccounts", "more"))
		a.grant("shop", "own", "User:ops", kubeRules("impersonate", "", "serviceaccounts", "own"))
		a.put(kindKubeReview, tt.review, "1")
		g := graphOf(t, a.c)
		for name, both := range map[string]bool{"role/ops": false, "role/both": true} {
			role := awsARN(name)
			if reaches(g, role, secrets) != tt.want || !reaches(g, role, ci) || !reaches(g, role, own) || reaches(g, role, more) != both {
				t.Errorf("%s, %s: %q", tt.name, name, edgeList(g))
			}
		}
		if !reaches(g, awsARN("role/other"), secrets) || !reaches(g, group, secrets) || reaches(g, who, secrets) || reaches(g, who, ci) || !reaches(g, who, own) {
			t.Errorf("%s: others: %q", tt.name, edgeList(g))
		}
	}
}

// An answer that names a group is certain for whoever signs in with this group, and open for who
// does not. It keeps the way that another answer denies only when it is certain.
func TestBridgeAllowedMappingOnly(t *testing.T) {
	for _, tt := range []struct {
		name   string
		groups []string // that the allowed answer names
		sure   bool
	}{
		{"a group of the mapping", []string{"corp:dev"}, true},
		{"both groups of the mapping", []string{"corp:ops", "corp:dev"}, true},
		{"a group that is not in the mapping", []string{"corp:x"}, false},
		{"only one of them is in the mapping", []string{"corp:dev", "corp:x"}, false},
	} {
		a := bridgeNew(t, "CONFIG_MAP", awsWorld{"role/ops": {}, "role/two": {}})
		a.put(kindKubeCluster, kubeCluster{Mappings: []kubeMapped{
			{Principal: awsARN("role/ops"), User: "ops", Groups: []string{"corp:ops", "corp:dev"}}, {Principal: awsARN("role/two"), User: "ops", Groups: []string{"corp:ops"}}}})
		a.grant("", "all", "ServiceAccount:shop/root", kubeRules("*", "*", "*"))
		a.put(kindKubeSecret, kubeSecret{Account: "root"}, "shop", "root-token")
		a.grant("shop", "ops", "Group:corp:ops", kubeRules("get", "", "secrets"))
		a.put(kindKubeReview, kubeReview{User: "ops", Groups: []string{"corp:ops"}, Verb: "get", Resource: "secrets", Space: "shop"}, "1")
		a.put(kindKubeReview, kubeReview{User: "ops", Groups: tt.groups, Verb: "get", Resource: "secrets", Space: "shop", Allowed: true}, "2")
		g := graphOf(t, a.c)
		if got := len(kubeSure(t, g, awsARN("role/ops")).Paths) > 0; got != tt.sure || !reaches(g, awsARN("role/ops"), kubeAdminOf) {
			t.Errorf("%s: a certain way: %v, %q", tt.name, got, edgeList(g))
		}
		if len(kubeSure(t, g, awsARN("role/two")).Paths) > 0 { // the same user, without the other group
			t.Errorf("%s: a certain way without the group: %q", tt.name, edgeList(g))
		}
	}
}

// The identity of a node is a user in a group, like any other.
func TestBridgeDeniedNode(t *testing.T) {
	a := kubeNew(t)
	a.put(kindKubeNode, kubeNode{}, "n1")
	a.put(kindKubeNode, kubeNode{}, "n2")
	ci := a.account("shop", "ci")
	a.grant("shop", "nodes", "Group:system:nodes", kubeRules("get", "", "secrets"), kubeRules("impersonate", "", "serviceaccounts", "ci"))
	a.put(kindKubeReview, kubeReview{User: "system:node:n1", Groups: []string{"system:nodes"}, Verb: "get", Resource: "secrets", Space: "shop"}, "1")
	for i, about := range []kubeCluster{{}, {User: "system:node:n1", Groups: []string{"system:nodes"}}} {
		a.put(kindKubeCluster, about)
		g := graphOf(t, a.c)
		for node, want := range map[string]bool{"n1": false, "n2": true} {
			from := kubeNodeID("prod", node)
			if reaches(g, from, kubeClassID(kubeSecrets, "shop")) != want || !reaches(g, from, ci) {
				t.Errorf("%d %s: %q", i, node, edgeList(g))
			}
		}
	}
}
