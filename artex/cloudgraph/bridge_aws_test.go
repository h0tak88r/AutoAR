package cloudgraph

import (
	"context"
	"slices"
	"strings"
	"testing"
)

const (
	eksTestPolicy = "arn:aws:eks::aws:cluster-access-policy/"
	eksTestTwin   = "arn:aws:eks:eu-test-2:111122223333:cluster/prod" // the same name in another region
	eksTestPods   = "Allow sts:AssumeRole,sts:TagSession to Service:pods.eks.amazonaws.com"
	eksTestNode   = "arn:aws:ec2:eu-test-1:111122223333:instance/i-0123456789abcdef0"
	eksTestHost   = "aws:///eu-test-1a/i-0123456789abcdef0"
	eksTestZone   = "k8s:prod:node:n1"
)

func eksTestEntry(t testing.TB, c *Collector, entries ...awsEntry) {
	t.Helper()
	for _, e := range entries {
		e.Cluster = "prod"
		awsKeep(t, c, kindAWSEntry, map[string]awsEntry{"prod " + e.Principal: e})
	}
}

// What each access policy gives, in the cluster and in a namespace.
func TestEKSAccessPolicies(t *testing.T) {
	ops, name := awsARN("role/ops"), eksPolicy.name
	for _, tt := range []struct {
		policy string
		spaces []string
		to     string
		reach  string // something that the principal controls through it
		not    string
	}{
		{"AmazonEKSClusterAdminPolicy", nil, bridgeAdmin, bridgeWeb, ""},
		{"AmazonEKSClusterAdminPolicy", []string{"shop"}, kubeClassID(kubeControl, "shop"), bridgeWeb, bridgeAdmin},
		{"AmazonEKSClusterAdminPolicy", []string{"sh*"}, kubeClassID(kubeControl, "shop"), bridgeWeb, bridgeAdmin},
		{"AmazonEKSClusterAdminPolicy", []string{"back"}, kubeClassID(kubeControl, "back"), "", bridgeWeb},
		{"AmazonEKSClusterAdminPolicy", []string{"gone"}, "", "", bridgeWeb},
		{"AmazonEKSClusterAdminPolicy", []string{""}, "", "", bridgeAdmin},
		{"AmazonEKSAdminPolicy", []string{"shop"}, "k8s:prod:policy:AmazonEKSAdminPolicy:shop", bridgeWeb, bridgeAdmin},
		{"AmazonEKSEditPolicy", []string{"shop"}, "k8s:prod:policy:AmazonEKSEditPolicy:shop", bridgeWeb, bridgeAdmin},
		{"AmazonEKSEditPolicy", nil, "k8s:prod:policy:AmazonEKSEditPolicy:", bridgeWeb, ""},
		{"AmazonEKSAdminViewPolicy", nil, kubeClassID(kubeSecrets, ""), "", ""},
		{"AmazonEKSSecretReaderPolicy", []string{"back"}, kubeClassID(kubeSecrets, "back"), "", bridgeWeb},
		{"AmazonEKSViewPolicy", nil, "", "", bridgeWeb},
		{"AmazonEKSSomethingNewPolicy", nil, "", "", bridgeWeb},
	} {
		what := tt.policy + " " + strings.Join(tt.spaces, ",")
		a := bridgeNew(t, "API", awsWorld{"role/ops": awsRoleOf(awsDoc(awsTrustHome))})
		a.put(kindKubeSpace, kubeSpace{}, "back")
		a.account("shop", "web")
		// The cluster took all rights from its own role with this name; the policy keeps them.
		a.put(kindKubeRole, kubeRole{}, "", "edit")
		eksTestEntry(t, a.c, awsEntry{Principal: ops, User: "ops", Policies: []awsEntryGrant{{Policy: eksTestPolicy + tt.policy, Namespaces: tt.spaces}}})
		g := graphOf(t, a.c)
		var got []string
		for _, line := range edgeList(g) {
			if rest, ok := strings.CutPrefix(line, ops+" ["+name+"] "); ok {
				got = append(got, rest[:strings.Index(rest, " (")])
				if !strings.Contains(rest, "("+awsStatic+"): access entry of "+ops+" in the cluster prod: "+tt.policy) {
					t.Errorf("%s: the edge says %q", what, rest)
				}
			}
		}
		if strings.Join(got, " ") != tt.to {
			t.Errorf("%s: got %q, want %q", what, got, tt.to)
		}
		if tt.reach != "" && !reaches(g, ops, tt.reach) || tt.not != "" && reaches(g, ops, tt.not) {
			t.Errorf("%s: %s is reached: %t, %s: %t", what, tt.reach, reaches(g, ops, tt.reach), tt.not, reaches(g, ops, tt.not))
		}
		if note := slices.Contains(g.notes, eksNotePolicy); note != strings.Contains(tt.policy, "New") {
			t.Errorf("%s: the note is there: %t", what, note)
		}
	}
}

// A namespace that no export lists can exist all the same.
func TestEKSUnknownNamespace(t *testing.T) {
	a := bridgeNew(t, "API", awsWorld{"role/ops": awsRoleOf(awsDoc(awsTrustHome))})
	a.put(kindKubeCluster, kubeCluster{Seen: []string{"ServiceAccount"}})
	eksTestEntry(t, a.c, awsEntry{Principal: awsARN("role/ops"), User: "ops", Policies: []awsEntryGrant{{Policy: eksTestPolicy + "AmazonEKSClusterAdminPolicy", Namespaces: []string{"gone"}}}})
	awsWant(t, graphOf(t, a.c), awsARN("role/ops"), eksPolicy.name, kubeClassID(kubeControl, "gone"), awsConditional)
}

// Access entries and the ConfigMap count as the authentication mode of the cluster says.
func TestEKSModes(t *testing.T) {
	ops, old, gone := awsARN("role/ops"), awsARN("role/old"), "arn:aws:iam::444455556666:role/away"
	for _, tt := range []struct {
		mode, entry, mapping string
		creator              bool
	}{
		{"API", awsStatic, "", false},
		{"API_AND_CONFIG_MAP", awsStatic, awsStatic, true},
		{"CONFIG_MAP", "", awsStatic, true},
		{"", awsStatic, awsConditional, true},
		{"no managed cluster", "", awsConditional, false},
	} {
		w := awsWorld{"role/ops": awsRoleOf(awsDoc(awsTrustHome)), "role/path/old": awsRoleOf(awsDoc(awsTrustHome))}
		a := bridgeNew(t, tt.mode, w)
		if tt.mode == "no managed cluster" {
			a = kubeNew(t)
			w.in(t, awsHome, a.c)
		}
		a.put(kindKubeCluster, kubeCluster{Mappings: []kubeMapped{{Principal: old, User: "old", Groups: []string{"system:masters"}}, {Principal: gone, Groups: []string{"corp:ops"}}}})
		eksTestEntry(t, a.c, awsEntry{Principal: ops, User: "ops", Groups: []string{"corp:ops"}})
		g := graphOf(t, a.c)
		oldARN := awsARN("role/path/old") // the ConfigMap has no paths
		bridgeCheck(t, tt.mode, g,
			[4]string{ops, eksEntry.name, "k8s:prod:user:ops", tt.entry}, [4]string{ops, eksEntry.name, "k8s:prod:group:corp:ops", tt.entry},
			[4]string{oldARN, eksMapped.name, "k8s:prod:user:old", tt.mapping}, [4]string{oldARN, eksMapped.name, "k8s:prod:group:system:masters", tt.mapping},
			[4]string{gone, eksMapped.name, "k8s:prod:group:corp:ops", tt.mapping}, [4]string{gone, eksMapped.name, "k8s:prod:group:system:authenticated", tt.mapping})
		if reaches(g, oldARN, bridgeAdmin) != (tt.mapping != "") {
			t.Errorf("%s: the mapping to system:masters is not used as it should be", tt.mode)
		}
		if slices.Contains(g.notes, eksNoteCreator) != tt.creator {
			t.Errorf("%s: notes %q", tt.mode, g.notes)
		}
	}
}

// Where a cluster reads both, an access entry stands for its principal alone: the ConfigMap counts
// only for principals without one. That needs an entry which is certainly one of this cluster.
func TestEKSEntryReplacesMapping(t *testing.T) {
	const both, mine = "API_AND_CONFIG_MAP", "arn:aws:eks:eu-test-1:111122223333:access-entry/prod/role/111122223333/ops/1a2b"
	other := strings.Replace(mine, "eu-test-1", "eu-test-2", 1)
	ops, away := awsARN("role/team/ops"), "arn:aws:iam::444455556666:"
	for _, tt := range []struct {
		name, mode string
		mapped     string // the principal in the ConfigMap
		entry      awsEntry
		twin       bool // a second cluster with this name
		want       string
	}{
		{"an entry", both, ops, awsEntry{Principal: ops, ARN: mine}, false, ""},
		{"an entry from the list", both, ops, awsEntry{Principal: ops}, false, ""},
		{"a role without its path", both, awsARN("role/ops"), awsEntry{Principal: ops, ARN: mine}, false, ""},
		{"a session of the role", both, "arn:aws:sts::111122223333:assumed-role/ops/x", awsEntry{Principal: ops}, false, ""},
		{"a role of another account without its path", both, away + "role/ops", awsEntry{Principal: away + "role/team/ops"}, false, ""},
		{"a user of another account", both, away + "user/dana", awsEntry{Principal: away + "user/dana"}, false, ""},
		{"an entry of nodes", both, ops, awsEntry{Principal: ops, Type: "EC2_LINUX"}, false, ""},
		{"the same name in another account", both, away + "role/ops", awsEntry{Principal: ops}, false, awsStatic},
		{"a user with the name of the role", both, away + "user/ops", awsEntry{Principal: away + "role/ops"}, false, awsStatic},
		{"another role", both, ops, awsEntry{Principal: awsARN("role/dev")}, false, awsStatic},
		{"two clusters with one name", both, ops, awsEntry{Principal: ops, ARN: mine}, true, awsConditional},
		{"an entry of another cluster with this name", both, ops, awsEntry{Principal: ops, ARN: other}, false, awsConditional},
		{"entries of several clusters", both, ops, awsEntry{Principal: ops, ARN: mine, Several: true}, false, awsConditional},
		{"only the ConfigMap is read", "CONFIG_MAP", ops, awsEntry{Principal: ops, ARN: mine}, false, awsStatic},
		{"the mode is not known", "", ops, awsEntry{Principal: ops, ARN: mine}, false, awsConditional},
		{"the ConfigMap is not read", "API", ops, awsEntry{Principal: ops, ARN: mine}, false, ""},
	} {
		a := bridgeNew(t, tt.mode, awsWorld{"role/team/ops": awsRoleOf(awsDoc(awsTrustHome)), "role/dev": awsRoleOf(awsDoc(awsTrustHome))})
		a.put(kindKubeNode, kubeNode{Provider: eksTestHost}, "n1") // this tells two clusters apart
		if tt.twin {
			awsKeep(t, a.c, kindAWSCluster, map[string]awsCluster{eksTestTwin: {Name: "prod", Mode: both}})
		}
		a.put(kindKubeCluster, kubeCluster{Mappings: []kubeMapped{{Principal: tt.mapped, User: "old", Groups: []string{"system:masters"}}}})
		tt.entry.User = "new"
		eksTestEntry(t, a.c, tt.entry)
		g, from := graphOf(t, a.c), tt.mapped
		if from == awsARN("role/ops") || strings.Contains(from, "assumed-role") {
			from = ops
		}
		bridgeCheck(t, tt.name, g, [4]string{from, eksMapped.name, "k8s:prod:user:old", tt.want}, [4]string{from, eksMapped.name, "k8s:prod:group:system:masters", tt.want})
		if reaches(g, from, bridgeAdmin) != (tt.want != "") {
			t.Errorf("%s: reaches the administrator: %t", tt.name, tt.want == "")
		}
		// What is open names the entry.
		if named := strings.Contains(bridgeGrounds(g, from, eksMapped.name, "k8s:prod:user:old"), "no access entry of its own for "+tt.entry.Principal); named != (tt.want == awsConditional && tt.mode != "") {
			t.Errorf("%s: %s", tt.name, bridgeGrounds(g, from, eksMapped.name, "k8s:prod:user:old"))
		}
	}
}

// Who may change the ConfigMap aws-auth gets the cluster only when its authentication mode reads it.
// The link says that it is EKS, also without a node.
func TestEKSModeOfConfigMap(t *testing.T) {
	for _, tt := range []struct{ mode, want, control string }{
		{"API", "", ""}, {"API_AND_CONFIG_MAP", awsStatic, awsStatic}, {"CONFIG_MAP", awsStatic, awsStatic}, {"", awsConditional, awsConditional},
	} {
		for _, provider := range []string{"", eksTestHost} {
			a := bridgeNew(t, tt.mode, awsWorld{})
			a.grant("kube-system", "maps", kubeAlice, kubeRules("patch", "", "configmaps"))
			a.grant("kube-system", "all", "User:local", kubeRules("*", "*", "*"))
			if provider != "" {
				a.put(kindKubeNode, kubeNode{Provider: provider}, "n1")
			}
			bridgeCheck(t, tt.mode+" "+provider, graphOf(t, a.c), [4]string{"k8s:prod:user:alice", kubeMapPrincipals.name, bridgeAdmin, tt.want},
				[4]string{kubeClassID(kubeControl, "kube-system"), kubeMapPrincipals.name, bridgeAdmin, tt.control})
		}
	}
	// When it is only the one cluster that is left, its mode decides nothing.
	a := kubeNew(t)
	a.grant("kube-system", "maps", kubeAlice, kubeRules("patch", "", "configmaps"))
	a.put(kindKubeNode, kubeNode{Provider: eksTestHost}, "n1")
	awsKeep(t, a.c, kindAWSCluster, map[string]awsCluster{strings.Replace(bridgeEKS, "/prod", "/main", 1): {Name: "main", Mode: "API"}})
	bridgeCheck(t, "an open link", graphOf(t, a.c), [4]string{"k8s:prod:user:alice", kubeMapPrincipals.name, bridgeAdmin, awsConditional})
}

// What signs in: roles and users, known or not, but no groups and no service of AWS itself.
func TestEKSPrincipals(t *testing.T) {
	const away = "arn:aws:iam::444455556666:"
	service := awsHomeARN + "role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"
	entries := []awsEntry{
		{Principal: away + "role/ops"}, {Principal: away + "user/dana"}, {Principal: away + "group/all"},
		{Principal: away + "root"}, {Principal: service}, {Principal: "not an ARN"},
	}
	for i := range entries {
		entries[i].User, entries[i].Groups = "somebody", []string{"corp:ops"}
	}
	a := bridgeNew(t, "API", awsWorld{strings.TrimPrefix(service, awsHomeARN): awsRoleOf(awsDoc("Allow sts:AssumeRole to Service:autoscaling.amazonaws.com"))})
	eksTestEntry(t, a.c, entries...)
	g := graphOf(t, a.c)
	want := []string{away + "role/ops (static_snapshot)", away + "root (static_snapshot)", away + "user/dana (static_snapshot)"}
	if got := bridgeInto(g, "k8s:prod:group:corp:ops", Cross); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if role, user := g.nodes[g.index[away+"role/ops"]], g.nodes[g.index[away+"user/dana"]]; role.start != startRobot || role.kind != "role" || user.start != startPerson || user.place != "444455556666" {
		t.Errorf("role %+v, user %+v", role, user)
	}
}

// Who may write access entries controls the cluster, and an entry names only its cluster's name.
func TestEKSClusterRights(t *testing.T) {
	ops := awsARN("role/ops")
	w := awsWorld{
		"role/maker": awsRoleOf(awsDoc(awsTrustHome), "Allow eks:CreateAccessEntry,eks:AssociateAccessPolicy on "+bridgeEKS+",arn:aws:eks:eu-test-1:111122223333:access-entry/prod/*"),
		"role/ops":   awsRoleOf(awsDoc(awsTrustHome)),
	}
	build := func(kube, twin bool) *Graph {
		a := bridgeNew(t, "API", w)
		if !kube {
			c := NewCollector(Limits{})
			w.in(t, awsHome, c)
			awsKeep(t, c, kindAWSCluster, map[string]awsCluster{bridgeEKS: {Name: "prod", Issuer: bridgeIssuer, Mode: "API"}})
			a.c = c
		} else {
			a.put(kindKubeNode, kubeNode{Provider: eksTestHost}, "n1") // this tells the two apart
		}
		if twin {
			awsKeep(t, a.c, kindAWSCluster, map[string]awsCluster{eksTestTwin: {Name: "prod", Mode: "API"}})
		}
		eksTestEntry(t, a.c, awsEntry{Principal: ops, User: "ops", Policies: []awsEntryGrant{{Policy: eksTestPolicy + "AmazonEKSClusterAdminPolicy"}}})
		return graphOf(t, a.c)
	}
	alone, twin := kubeAdminID(bridgeEKS), kubeAdminID(eksTestTwin)
	bridgeCheck(t, "with its export", build(true, false), [4]string{awsARN("role/maker"), eksRights.name, bridgeAdmin, awsStatic}, [4]string{ops, eksPolicy.name, bridgeAdmin, awsStatic})
	g := build(false, false)
	bridgeCheck(t, "alone", g, [4]string{awsARN("role/maker"), eksRights.name, alone, awsStatic}, [4]string{ops, eksPolicy.name, alone, awsStatic})
	if n := g.nodes[g.index[alone]]; !n.target || n.name != "administrator of prod" {
		t.Errorf("the control of the cluster is %+v", n)
	}
	bridgeCheck(t, "two with one name", build(true, true), [4]string{ops, eksPolicy.name, bridgeAdmin, awsConditional}, [4]string{ops, eksPolicy.name, twin, awsConditional}, [4]string{awsARN("role/maker"), eksRights.name, twin, ""})
	bridgeCheck(t, "two alone", build(false, true), [4]string{ops, eksPolicy.name, alone, awsConditional}, [4]string{ops, eksPolicy.name, twin, awsConditional})
}

// Who has an access entry and may add access policies to it needs no new entry.
func TestEKSOwnEntry(t *testing.T) {
	const entry = "arn:aws:eks:eu-test-1:111122223333:access-entry/prod/"
	ops := awsARN("role/team/ops")
	for _, tt := range []struct {
		name, on string
		entry    awsEntry
		want     string
	}{
		{"the own entry", entry + "role/111122223333/ops/*", awsEntry{Type: "STANDARD"}, awsStatic},
		{"every entry", "*", awsEntry{Type: "STANDARD"}, awsStatic},
		{"a type that is not known", "*", awsEntry{}, awsStatic},
		{"one of nodes", "*", awsEntry{Type: "EC2_LINUX"}, ""},
		{"one of nodes that takes policies", "*", awsEntry{Type: "EC2"}, awsStatic},
		{"an ID", entry + "role/111122223333/ops/1a2b", awsEntry{Type: "STANDARD"}, awsConditional},
		{"another entry", entry + "role/111122223333/other/*", awsEntry{Type: "STANDARD"}, ""},
		{"another cluster", strings.Replace(entry, "prod", "dev", 1) + "*", awsEntry{Type: "STANDARD"}, ""},
		{"the cluster only", bridgeEKS, awsEntry{Type: "STANDARD"}, ""},
		{"no entry", "*", awsEntry{Principal: awsARN("role/other")}, ""},
	} {
		a := bridgeNew(t, "API", awsWorld{"role/team/ops": awsRoleOf(awsDoc(awsTrustHome), "Allow eks:AssociateAccessPolicy on "+tt.on), "role/other": awsRoleOf(awsDoc(awsTrustHome))})
		if tt.entry.Principal == "" {
			tt.entry.Principal = ops
		}
		eksTestEntry(t, a.c, tt.entry)
		g := graphOf(t, a.c)
		bridgeCheck(t, tt.name, g, [4]string{ops, eksOwnEntry.name, bridgeAdmin, tt.want}, [4]string{awsARN("role/other"), eksOwnEntry.name, bridgeAdmin, ""}, [4]string{ops, eksRights.name, bridgeAdmin, ""})
	}
	// A deny of one ID may be about this entry, and an administrator needs no such step.
	d := bridgeNew(t, "API", awsWorld{"role/ops": awsRoleOf(nil, "Allow eks:AssociateAccessPolicy on *", "Deny eks:AssociateAccessPolicy on "+entry+"role/111122223333/ops/1a2b"), "role/top": awsRoleOf(nil, "Allow * on *")})
	eksTestEntry(t, d.c, awsEntry{Principal: awsARN("role/ops")})
	eksTestEntry(t, d.c, awsEntry{Principal: awsARN("role/top")})
	bridgeCheck(t, "deny", graphOf(t, d.c), [4]string{awsARN("role/ops"), eksOwnEntry.name, bridgeAdmin, awsConditional}, [4]string{awsARN("role/top"), eksOwnEntry.name, bridgeAdmin, ""})
	// The entry of a cluster with aws-auth alone counts for nothing, and one with a condition is open.
	a := bridgeNew(t, "CONFIG_MAP", awsWorld{"role/ops": awsRoleOf(nil, "Allow eks:AssociateAccessPolicy on *")})
	eksTestEntry(t, a.c, awsEntry{Principal: awsARN("role/ops")})
	bridgeCheck(t, "aws-auth", graphOf(t, a.c), [4]string{awsARN("role/ops"), eksOwnEntry.name, bridgeAdmin, ""})
	a = bridgeNew(t, "API", awsWorld{"role/ops": awsRoleOf(nil, "Allow eks:AssociateAccessPolicy on * if StringEquals corp:x = y")})
	eksTestEntry(t, a.c, awsEntry{Principal: awsARN("role/ops")})
	bridgeCheck(t, "condition", graphOf(t, a.c), [4]string{awsARN("role/ops"), eksOwnEntry.name, bridgeAdmin, awsConditional})
}

// What is known of the own entry decides: its ARN, what the policies say about it and what the
// simulator said about others.
func TestEKSOwnEntryKnown(t *testing.T) {
	const entries = "arn:aws:eks:eu-test-1:111122223333:access-entry/"
	const mine, other = entries + "prod/role/111122223333/ops/1a2b", entries + "dev/role/111122223333/ops/3c4d"
	ops := awsARN("role/ops")
	alone := kubeAdminID(bridgeEKS)
	for _, tt := range []struct {
		name, allow, deny, arn string
		sim, says              string
		want                   string
		several                bool
	}{
		{name: "the ID", allow: mine, arn: mine, want: awsStatic},
		{name: "another ID", allow: mine + "0", arn: mine},
		{name: "a deny of the ID", allow: "*", deny: mine, arn: mine},
		{name: "a deny of another ID", allow: "*", deny: mine + "0", arn: mine, want: awsStatic},
		{name: "a cluster with the same name elsewhere", allow: "*", arn: strings.Replace(mine, "eu-test-1", "eu-test-2", 1)},
		{name: "both, this one last", allow: "*", arn: mine, several: true, want: awsConditional},
		{name: "both, the other one last", allow: "*", arn: strings.Replace(mine, "eu-test-1", "eu-test-2", 1), several: true, want: awsConditional},
		{name: "an ARN with the path of the role", allow: "*", arn: entries + "prod/role/111122223333/team/ops/1a2b", want: awsStatic},
		{name: "the name of the cluster", allow: "* if StringEquals eks:clusterName = prod", want: awsStatic},
		{name: "a deny for others", allow: "*", deny: "* if ArnNotEquals eks:principalArn = " + ops, want: awsStatic},
		{name: "a deny for itself", allow: "*", deny: "* if ArnEquals eks:principalArn = " + ops},
		{name: "a simulation for another entry", allow: entries + "dev/*", sim: other, says: "allowed"},
		{name: "a denied simulation for another entry", allow: "*", sim: other, says: "explicitDeny", want: awsStatic},
		{name: "a simulation", allow: "*", arn: mine, sim: mine, says: "allowed", want: awsConfirmed},
		{name: "a denied simulation", allow: "*", arn: mine, sim: mine, says: "explicitDeny"},
		{name: "a simulation for every entry", allow: entries + "dev/*", sim: entries + "prod/*", says: "allowed", want: awsConditional},
		{name: "a simulation for an ID", allow: "*", sim: mine, says: "allowed", want: awsConditional},
	} {
		lines := []string{"Allow eks:AssociateAccessPolicy on " + tt.allow}
		if tt.deny != "" {
			lines = append(lines, "Deny eks:AssociateAccessPolicy on "+tt.deny)
		}
		in := func(c *Collector) *Graph {
			eksTestEntry(t, c, awsEntry{Principal: ops, ARN: tt.arn, Several: tt.several})
			if tt.sim != "" {
				awsDecide(t, c, awsDecision{Principal: ops, Action: "eks:AssociateAccessPolicy", Resource: tt.sim, Decision: tt.says})
			}
			return graphOf(t, c)
		}
		a := bridgeNew(t, "API", awsWorld{"role/ops": awsRoleOf(nil, lines...)})
		bridgeCheck(t, tt.name, in(a.c), [4]string{ops, eksOwnEntry.name, bridgeAdmin, tt.want})
		// The same without the exports of the cluster itself.
		c := NewCollector(Limits{})
		awsKeep(t, c, kindAWSCluster, map[string]awsCluster{bridgeEKS: {Name: "prod", Mode: "API"}})
		awsWorld{"role/ops": awsRoleOf(nil, lines...)}.in(t, awsHome, c)
		bridgeCheck(t, tt.name+", alone", in(c), [4]string{ops, eksOwnEntry.name, alone, tt.want})
	}
	// The record of two clusters with one name has the ARN of the one that was read last.
	second := strings.Replace(bridgeEKS, "eu-test-1", "eu-test-2", 1)
	for _, last := range []string{"eu-test-1", "eu-test-2"} {
		c := NewCollector(Limits{})
		awsKeep(t, c, kindAWSCluster, map[string]awsCluster{bridgeEKS: {Name: "prod", Mode: "API"}, second: {Name: "prod", Mode: "API"}})
		awsWorld{"role/ops": awsRoleOf(nil, "Allow eks:AssociateAccessPolicy on *")}.in(t, awsHome, c)
		eksTestEntry(t, c, awsEntry{Principal: ops, ARN: strings.Replace(mine, "eu-test-1", last, 1)})
		bridgeCheck(t, "two with one name, last "+last, graphOf(t, c), [4]string{ops, eksOwnEntry.name, alone, awsConditional}, [4]string{ops, eksOwnEntry.name, kubeAdminID(second), awsConditional})
	}
	// The entry of a cluster with this name that is not in the exports says nothing certain about this one.
	for arn, want := range map[string]string{"": awsStatic, mine: awsStatic, strings.Replace(mine, "eu-test-1", "eu-test-2", 1): awsConditional, "several " + mine: awsConditional} {
		arn, several := strings.CutPrefix(arn, "several ")
		x := awsEntry{Principal: ops, ARN: arn, Several: several, User: "ops", Policies: []awsEntryGrant{{Policy: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"}}}
		a := bridgeNew(t, "API", awsWorld{"role/ops": awsRoleOf(nil)})
		eksTestEntry(t, a.c, x)
		bridgeCheck(t, "entry "+arn, graphOf(t, a.c), [4]string{ops, eksEntry.name, "k8s:prod:user:ops", want}, [4]string{ops, eksPolicy.name, bridgeAdmin, want})
		c := NewCollector(Limits{})
		awsKeep(t, c, kindAWSCluster, map[string]awsCluster{bridgeEKS: {Name: "prod", Mode: "API"}})
		eksTestEntry(t, c, x)
		bridgeCheck(t, "entry "+arn+", alone", graphOf(t, c), [4]string{ops, eksPolicy.name, alone, want})
	}
	// An identity of another account can sign in, but not change the cluster.
	a := bridgeNew(t, "API", nil)
	awsWorld{"role/ops": awsRoleOf(nil, "Allow eks:AssociateAccessPolicy on *")}.in(t, "444455556666", a.c)
	guest := "arn:aws:iam::444455556666:role/ops"
	eksTestEntry(t, a.c, awsEntry{Principal: guest, User: "ops"})
	g := graphOf(t, a.c)
	bridgeCheck(t, "another account", g, [4]string{guest, eksOwnEntry.name, bridgeAdmin, ""}, [4]string{guest, eksEntry.name, "k8s:prod:user:ops", awsStatic})
}

// A cluster without an export: its administrator can use every service account.
func TestEKSAlone(t *testing.T) {
	ops := awsARN("role/ops")
	for _, mode := range []string{"API", "CONFIG_MAP"} {
		for _, policy := range []string{"AmazonEKSClusterAdminPolicy", "AmazonEKSEditPolicy"} {
			c := NewCollector(Limits{})
			awsWorld{
				"role/ops": awsRoleOf(awsDoc(awsTrustHome)), "role/pod": awsRoleOf(awsDoc(eksTestPods)),
				"role/web": awsRoleOf(bridgeToken(bridgeIssuer, bridgeOnlyWeb, bridgeOnlyAWS)), "role/all": awsRoleOf(bridgeToken(bridgeIssuer)), "role/other": awsRoleOf(bridgeToken(bridgeOther, bridgeOnlyWeb)),
			}.in(t, awsHome, c)
			awsKeep(t, c, kindAWSCluster, map[string]awsCluster{bridgeEKS: {Name: "prod", Issuer: bridgeIssuer, Mode: mode}})
			awsKeep(t, c, kindAWSPodRole, map[string]awsPodRole{
				"arn:aws:eks:eu-test-1:111122223333:podidentityassociation/prod/a-1": {Cluster: "prod", Namespace: "shop", Account: "api", Role: awsARN("role/pod")},
			})
			eksTestEntry(t, c, awsEntry{Principal: ops, User: "ops", Policies: []awsEntryGrant{{Policy: eksTestPolicy + policy}}})
			// The administrators of the account can write access entries, so the cluster has a node in any case.
			g, admin, want := graphOf(t, c), kubeAdminID(bridgeEKS), ""
			if mode == "API" && policy == "AmazonEKSClusterAdminPolicy" {
				want = awsStatic
			}
			bridgeCheck(t, mode+" "+policy, g, [4]string{ops, eksPolicy.name, admin, want},
				[4]string{admin, crossRole.name, awsARN("role/web"), awsStatic}, [4]string{admin, crossRole.name, awsARN("role/all"), awsConditional}, // no audience in the trust policy
				[4]string{admin, eksPodRole.name, awsARN("role/pod"), awsStatic}, [4]string{admin, crossRole.name, awsARN("role/other"), ""})
		}
	}
}

func TestEKSPodIdentity(t *testing.T) {
	const at = "arn:aws:eks:eu-test-1:111122223333:podidentityassociation/prod/a-1"
	usual := awsPodRole{Cluster: "prod", Namespace: "shop", Account: "web", Role: awsARN("role/r")}
	change := func(f func(p *awsPodRole)) awsPodRole { p := usual; f(&p); return p }
	for _, tt := range []struct {
		name    string
		key     string
		p       awsPodRole
		trust   *awsDocument
		account string
		pod     string
		note    string
		ghost   string
	}{
		{"the role trusts EKS", at, usual, awsDoc(eksTestPods), awsStatic, awsStatic, "", ""},
		{"it does not", at, usual, awsDoc("Allow sts:AssumeRole to Service:ec2.amazonaws.com"), "", "", "", ""},
		{"not with a tag", at, usual, awsDoc("Allow sts:AssumeRole to Service:pods.eks.amazonaws.com"), "", "", "", ""},
		{"only for another namespace", at, usual, awsDoc(eksTestPods + " if StringEquals aws:RequestTag/kubernetes-namespace = back"), "", "", "", ""},
		{"only for this cluster", at, usual, awsDoc(eksTestPods + " if StringEquals aws:RequestTag/eks-cluster-arn = " + bridgeEKS + "; ArnEquals aws:SourceArn = " + bridgeEKS), awsStatic, awsStatic, "", ""},
		{"only for another cluster", at, usual, awsDoc(eksTestPods + " if StringEquals aws:RequestTag/eks-cluster-arn = " + bridgeEKS + "-2"), "", "", "", ""},
		{"the trust is not exported", at, usual, nil, awsConditional, awsConditional, "", ""},
		{"another region", strings.Replace(at, "test-1", "test-2", 1), usual, awsDoc(eksTestPods), "", "", "", ""},
		{"another account", at, change(func(p *awsPodRole) { p.Account = "gone" }), awsDoc(eksTestPods), "", "", "", "shop/gone of prod: r"},
		{"the list without roles", at, change(func(p *awsPodRole) { p.Role = "" }), awsDoc(eksTestPods), "", "", eksNotePodRoles, ""},
		{"with a target role", at, change(func(p *awsPodRole) { p.Target = "arn:aws:iam::444455556666:role/shared" }), awsDoc(eksTestPods), awsConditional, awsConditional, "", ""},
		{"a role that is not exported", at, change(func(p *awsPodRole) { p.Role = awsARN("role/x") }), awsDoc(eksTestPods), "", "", noteAWSRoles, ""},
	} {
		role := awsAdmin()
		role.Trust = tt.trust
		a := bridgeNew(t, "API", awsWorld{"role/r": role})
		a.account("shop", "web")
		awsKeep(t, a.c, kindAWSPodRole, map[string]awsPodRole{tt.key: tt.p})
		pod := a.workload(kubeWorkload{Kind: "Pod", Name: "p", Account: "web", Live: true, Tokens: []string{eksPodAudience}})
		plain := a.workload(kubeWorkload{Kind: "Pod", Name: "old", Account: "web", Live: true}) // from before the association
		g := graphOf(t, a.c)
		name, r := eksPodRole.name, awsARN("role/r")
		bridgeCheck(t, tt.name, g, [4]string{bridgeWeb, name, r, tt.account}, [4]string{pod, name, r, tt.pod}, [4]string{plain, name, r, ""})
		if tt.note != "" && !slices.Contains(g.notes, tt.note) {
			t.Errorf("%s: notes %q", tt.name, g.notes)
		}
		if got := bridgeExposed(g, &crossGhost); got != tt.ghost {
			t.Errorf("%s: shown %q, want %q", tt.name, got, tt.ghost)
		}
	}
}

// A node and its instance are one machine, whichever cluster it is.
func TestEKSNodes(t *testing.T) {
	for _, tt := range []struct {
		name, host, state string
		want              string
		note              bool
	}{
		{"its instance", eksTestHost, "running", awsStatic, false},
		{"gone", eksTestHost, "terminated", "", true},
		{"another instance", "aws:///eu-test-1a/i-0123456789abcdef1", "running", "", true},
		{"another region", "aws:///eu-test-2a/i-0123456789abcdef0", "running", "", true},
		{"no machine of its own", "aws:///eu-test-1a/0123456789-abc/fargate-ip-10-0-0-1", "running", "", false},
		{"another cloud", "gce://demo-app/europe-test1-b/i-0123456789abcdef0", "running", "", false},
	} {
		a := kubeNew(t)
		awsWorld{"role/node": awsAdmin("Allow sts:AssumeRole to Service:ec2.amazonaws.com")}.in(t, awsHome, a.c)
		awsKeep(t, a.c, kindAWSResource, map[string]awsResource{eksTestNode: {Name: "n", State: tt.state, Roles: []string{awsARN("role/node")}}})
		a.put(kindKubeNode, kubeNode{Provider: tt.host}, "n1")
		g := graphOf(t, a.c)
		bridgeCheck(t, tt.name, g, [4]string{eksTestZone, crossMachine.name, eksTestNode, tt.want}, [4]string{eksTestNode, crossMachine.name, eksTestZone, tt.want})
		if slices.Contains(g.notes, eksNoteMachines) != tt.note {
			t.Errorf("%s: notes %q", tt.name, g.notes)
		}
	}
}

// Whether a pod gets the role of its node depends on the settings of the instance.
func TestEKSMetadata(t *testing.T) {
	for _, tt := range []struct {
		name  string
		r     awsResource
		pod   string
		host  string // with the network of the node
		shown bool
	}{
		{"no tokens", awsResource{Tokens: "optional", Hops: 1}, awsStatic, awsStatic, true},
		{"tokens over one hop", awsResource{Tokens: "required", Hops: 1}, "", awsStatic, false},
		{"tokens over two hops", awsResource{Tokens: "required", Hops: 2}, awsStatic, awsStatic, true},
		{"tokens over unknown hops", awsResource{Tokens: "required"}, awsConditional, awsStatic, false},
		{"one hop and unknown tokens", awsResource{Hops: 1}, awsConditional, awsStatic, false},
		{"nothing known", awsResource{}, awsConditional, awsStatic, false},
		{"off", awsResource{Tokens: "optional", Hops: 2, NoIMDS: true}, "", "", false},
	} {
		tt.r.Name, tt.r.State, tt.r.Roles = "n", "running", []string{awsARN("role/node")}
		a := kubeNew(t)
		role := awsARN("role/node")
		awsWorld{"role/node": awsAdmin("Allow sts:AssumeRole to Service:ec2.amazonaws.com")}.in(t, awsHome, a.c)
		awsKeep(t, a.c, kindAWSResource, map[string]awsResource{eksTestNode: tt.r})
		a.put(kindKubeNode, kubeNode{Provider: eksTestHost}, "n1")
		a.put(kindKubeNode, kubeNode{}, "n2")
		live := func(name, node string, hostNetwork bool) string {
			return a.workload(kubeWorkload{Kind: "Pod", Name: name, Live: true, Node: node, HostNetwork: hostNetwork})
		}
		pod, host, other, nowhere := live("p", "n1", false), live("h", "n1", true), live("o", "n2", false), live("pending", "", false)
		script := a.workload(kubeWorkload{Kind: "Deployment", Name: "d"})
		hosted := a.workload(kubeWorkload{Kind: "DaemonSet", Name: "s", HostNetwork: true})
		g := graphOf(t, a.c)
		name := eksMetadata.name
		some := func(status string) string { // the node for all of them is there only when something leads on
			if status == "" {
				return ""
			}
			return awsConditional
		}
		bridgeCheck(t, tt.name, g, [4]string{pod, name, role, tt.pod}, [4]string{host, name, role, tt.host}, [4]string{other, name, role, ""}, [4]string{nowhere, name, role, ""},
			[4]string{nowhere, crossPart.name, "k8s:prod:metadata:pods", ""},
			[4]string{script, crossPart.name, "k8s:prod:metadata:pods", some(tt.pod)}, [4]string{hosted, crossPart.name, "k8s:prod:metadata:pods with hostNetwork", some(tt.host)},
			[4]string{"k8s:prod:metadata:pods", name, role, tt.pod}, [4]string{"k8s:prod:metadata:pods with hostNetwork", name, role, tt.host})
		if by := blockedBy(g, pod, name, role); (by != "") != (tt.pod == "") {
			t.Errorf("%s: blocked by %q", tt.name, by)
		}
		if got := bridgeExposed(g, &eksNodeRole); (got == "prod: role node") != tt.shown {
			t.Errorf("%s: shown %q", tt.name, got)
		}
	}
}

// A network policy that keeps pods from other addresses also keeps them from this service.
func TestEKSMetadataAndNetworkPolicy(t *testing.T) {
	a := kubeNew(t)
	awsWorld{"role/node": awsAdmin("Allow sts:AssumeRole to Service:ec2.amazonaws.com")}.in(t, awsHome, a.c)
	awsKeep(t, a.c, kindAWSResource, map[string]awsResource{eksTestNode: {Name: "n", State: "running", Tokens: "optional", Roles: []string{awsARN("role/node")}}})
	a.put(kindKubeNode, kubeNode{Provider: eksTestHost}, "n1")
	a.put(kindKubeNetwork, kubeNetwork{Pods: kubeSelector{}, Egress: true}, "shop", "none")
	pod := a.workload(kubeWorkload{Kind: "Pod", Name: "p", Live: true, Node: "n1"})
	awsWant(t, graphOf(t, a.c), pod, eksMetadata.name, awsARN("role/node"), awsConditional)
}

// The pods of a DaemonSet get the role of their own node, and not the one of another node.
func TestEKSMetadataOfEachPod(t *testing.T) {
	const other = "arn:aws:ec2:eu-test-1:111122223333:instance/i-0123456789abcdef1"
	a := kubeNew(t)
	awsWorld{
		"role/first": awsRoleOf(awsDoc("Allow sts:AssumeRole to Service:ec2.amazonaws.com")), "role/second": awsRoleOf(awsDoc("Allow sts:AssumeRole to Service:ec2.amazonaws.com")),
	}.in(t, awsHome, a.c)
	awsKeep(t, a.c, kindAWSResource, map[string]awsResource{
		eksTestNode: {Name: "n1", State: "running", Tokens: "optional", Roles: []string{awsARN("role/first")}},
		other:       {Name: "n2", State: "running", Tokens: "optional", Roles: []string{awsARN("role/second")}},
	})
	a.put(kindKubeNode, kubeNode{Provider: eksTestHost}, "n1")
	a.put(kindKubeNode, kubeNode{Provider: "aws:///eu-test-1a/i-0123456789abcdef1"}, "n2")
	agent := a.workload(kubeWorkload{Kind: "DaemonSet", Name: "agent"})
	one := a.workload(kubeWorkload{Kind: "Pod", Name: "agent-a", Owner: "DaemonSet/agent", Live: true, Node: "n1"})
	two := a.workload(kubeWorkload{Kind: "Pod", Name: "agent-b", Owner: "DaemonSet/agent", Live: true, Node: "n2"})
	a.grant("shop", "exec-a", kubeAlice, kubeRules("create", "", "pods/exec", "agent-a"))
	a.grant("shop", "exec-b", "User:bob", kubeRules("create", "", "pods/exec", "agent-b"))
	g, first, second := graphOf(t, a.c), awsARN("role/first"), awsARN("role/second")
	bridgeCheck(t, "each pod", g, [4]string{one, eksMetadata.name, first, awsStatic}, [4]string{one, eksMetadata.name, second, ""},
		[4]string{two, eksMetadata.name, second, awsStatic}, [4]string{two, eksMetadata.name, first, ""})
	for from, want := range map[string][2]bool{agent: {true, true}, "k8s:prod:user:alice": {true, false}, "k8s:prod:user:bob": {false, true}} {
		if got := [2]bool{reaches(g, from, first), reaches(g, from, second)}; got != want {
			t.Errorf("%s reaches the roles: %v, want %v", from, got, want)
		}
	}
	if got := bridgeExposed(g, &eksNodeRole); got != "prod: role first | prod: role second" {
		t.Errorf("shown: %q", got)
	}
}

// What a workload does not get is one blocked step, not one for each of its pods.
func TestEKSBlockedOfPods(t *testing.T) {
	a := kubeNew(t)
	awsWorld{"role/node": awsAdmin("Allow sts:AssumeRole to Service:ec2.amazonaws.com")}.in(t, awsHome, a.c)
	awsKeep(t, a.c, kindAWSResource, map[string]awsResource{eksTestNode: {Name: "n", State: "running", Tokens: "required", Hops: 1, Roles: []string{awsARN("role/node")}}})
	a.put(kindKubeNode, kubeNode{Provider: eksTestHost}, "n1")
	for _, name := range []string{"web-a", "web-b", "web-c", "db-a", "db-b"} {
		a.workload(kubeWorkload{Kind: "Pod", Name: name, Owner: "ReplicaSet/" + name[:len(name)-2], Live: true, Node: "n1"})
	}
	g, ctx := graphOf(t, a.c), context.Background()
	if v, err := g.Node(ctx, "shop/web", "out", "", 0); err != nil || v.BlockedTotal != 1 || len(v.Blocked) != 1 || v.Blocked[0].From != "pod shop/web-a (prod)" {
		t.Errorf("the node of a workload: %v, %d blocked steps: %+v", err, v.BlockedTotal, v.Blocked)
	}
	if s, err := g.Surface(ctx); err != nil || s.BlockedTotal != 2 {
		t.Errorf("the summary: %v, %d blocked steps", err, s.BlockedTotal)
	}
	for want, from := range [][]string{1: {"shop/web"}, 2: {"shop/web", "shop/db"}, 3: {"shop/web-a", "shop/web-b", "shop/db"}} {
		if from == nil {
			continue
		}
		p, err := g.Paths(ctx, Query{From: from})
		if err != nil || p.BlockedTotal != want || len(p.Blocked) != want {
			t.Errorf("%v: %v, %d blocked steps: %+v", from, err, p.BlockedTotal, p.Blocked)
		}
	}
}

// When it is not certain which cluster an export is of, nothing that rests on it is certain.
func TestEKSOpenLink(t *testing.T) {
	a := kubeNew(t)
	awsWorld{"role/ops": awsRoleOf(awsDoc(awsTrustHome)), "role/r": bridgeRole(bridgeIssuer, bridgeOnlyWeb), "role/pod": awsAdmin(eksTestPods)}.in(t, awsHome, a.c)
	awsKeep(t, a.c, kindAWSCluster, map[string]awsCluster{strings.Replace(bridgeEKS, "prod", "shop", 1): {Name: "shop", Issuer: bridgeIssuer, Mode: "API_AND_CONFIG_MAP"}})
	awsKeep(t, a.c, kindAWSEntry, map[string]awsEntry{"shop ops": {Cluster: "shop", Principal: awsARN("role/ops"), User: "ops", Policies: []awsEntryGrant{{Policy: eksTestPolicy + "AmazonEKSClusterAdminPolicy"}}}})
	awsKeep(t, a.c, kindAWSPodRole, map[string]awsPodRole{
		"arn:aws:eks:eu-test-1:111122223333:podidentityassociation/shop/a-1": {Cluster: "shop", Namespace: "shop", Account: "web", Role: awsARN("role/pod")},
	})
	a.asks("shop", "web", askAWS, awsARN("role/r"))
	a.put(kindKubeCluster, kubeCluster{Mappings: []kubeMapped{{Principal: awsARN("role/ops"), User: "old"}}})
	g, found := graphOf(t, a.c), map[string]bool{}
	for _, e := range g.edges {
		if e.kind.provider != Cross {
			continue
		}
		found[e.kind.name] = true
		if e.status != statusConditional {
			t.Errorf("%s from %s is %s", e.kind.name, g.nodes[e.from].id, e.status)
		}
	}
	for _, k := range []*kind{&eksRights, &eksEntry, &eksPolicy, &eksMapped, &eksPodRole, &crossRole} {
		if !found[k.name] {
			t.Errorf("there is no %s", k.name)
		}
	}
}

// The notes say what else to export, and only then.
func TestEKSNotes(t *testing.T) {
	ops := awsEntry{Principal: awsARN("role/ops"), User: "ops"}
	for _, tt := range []struct {
		name, mode string
		entries    []awsEntry
		want       bool
	}{
		{"no entries", "API", nil, true},
		{"complete", "API", []awsEntry{ops}, false},
		{"only the list", "API", []awsEntry{{Principal: ops.Principal}}, true},
		{"it has none", "CONFIG_MAP", nil, false},
		{"unknown mode", "", nil, false},
	} {
		a := bridgeNew(t, tt.mode, awsWorld{"role/ops": awsRoleOf(awsDoc(awsTrustHome))})
		eksTestEntry(t, a.c, tt.entries...)
		if g := graphOf(t, a.c); slices.Contains(g.notes, eksNoteEntries) != tt.want {
			t.Errorf("%s: notes %q", tt.name, g.notes)
		}
	}
}

// The exports of an account and of the EKS cluster in it, as the tools write them.
var eksCompany = []export{
	{Origin{Name: "identities.json"}, `{"UserDetailList":[
 {"UserName":"dana","UserId":"AIDAEXAMPLEDANA00001","Arn":"arn:aws:iam::111122223333:user/dana","GroupList":[],"UserPolicyList":[{"PolicyName":"ops","PolicyDocument":{"Version":"2012-10-17",
  "Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::111122223333:role/ops"}]}}]}],
"RoleDetailList":[
 {"RoleName":"ops","RoleId":"AROAEXAMPLEOPS000001","Arn":"arn:aws:iam::111122223333:role/ops","AssumeRolePolicyDocument":{"Version":"2012-10-17",
  "Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}]}},
 {"RoleName":"node","RoleId":"AROAEXAMPLENODE00001","Arn":"arn:aws:iam::111122223333:role/node","AssumeRolePolicyDocument":{"Version":"2012-10-17",
  "Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]},
  "InstanceProfileList":[{"InstanceProfileName":"node","Arn":"arn:aws:iam::111122223333:instance-profile/node","Roles":[{"RoleName":"node","Arn":"arn:aws:iam::111122223333:role/node"}]}],
  "AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]},
 {"RoleName":"web","RoleId":"AROAEXAMPLEWEB000001","Arn":"arn:aws:iam::111122223333:role/web","AssumeRolePolicyDocument":{"Version":"2012-10-17",
  "Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"},"Action":"sts:AssumeRoleWithWebIdentity",
   "Condition":{"StringEquals":{"oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE:sub":"system:serviceaccount:shop:web","oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE:aud":"sts.amazonaws.com"}}}]},
  "AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}]}`},
	{Origin{Name: "provider.json", Subject: "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"},
		`{"Url":"https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE","ClientIDList":["sts.amazonaws.com"],"ThumbprintList":["FAKE-SECRET-MARKER"]}`},
	{Origin{Name: "cluster.json"}, `{"cluster":{"name":"prod","arn":"arn:aws:eks:eu-west-1:111122223333:cluster/prod",
 "identity":{"oidc":{"issuer":"https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"}},"accessConfig":{"authenticationMode":"API"}}}`},
	{Origin{Name: "entry.json"}, `{"accessEntry":{"clusterName":"prod","principalArn":"arn:aws:iam::111122223333:role/ops","kubernetesGroups":["corp:ops"],"username":"ops",
 "accessEntryArn":"arn:aws:eks:eu-west-1:111122223333:access-entry/prod/role/111122223333/ops/00000000","type":"STANDARD"}}`},
	{Origin{Name: "entry-policies.json"}, `{"clusterName":"prod","principalArn":"arn:aws:iam::111122223333:role/ops","associatedAccessPolicies":[
 {"policyArn":"arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy","accessScope":{"type":"cluster","namespaces":[]}}]}`},
	{Origin{Name: "instances.json"}, `{"Reservations":[{"OwnerId":"111122223333","Instances":[{"InstanceId":"i-0123456789abcdef0","State":{"Name":"running"},"Placement":{"AvailabilityZone":"eu-west-1a"},
 "IamInstanceProfile":{"Arn":"arn:aws:iam::111122223333:instance-profile/node"},"MetadataOptions":{"HttpTokens":"required","HttpPutResponseHopLimit":1,"HttpEndpoint":"enabled"}}]}]}`},
	{Origin{Name: "cluster.yaml", Cluster: "prod"}, `{"apiVersion":"v1","kind":"List","items":[
 {"apiVersion":"v1","kind":"Node","metadata":{"name":"n1"},"spec":{"providerID":"aws:///eu-west-1a/i-0123456789abcdef0"}},
 {"apiVersion":"v1","kind":"Namespace","metadata":{"name":"shop"}},
 {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"web","namespace":"shop","annotations":{"eks.amazonaws.com/role-arn":"arn:aws:iam::111122223333:role/web"}}},
 {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"agent","namespace":"shop"}},
 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"web-1","namespace":"shop"},
  "spec":{"nodeName":"n1","serviceAccountName":"web","containers":[{"name":"main","env":[{"name":"KEY","value":"FAKE-SECRET-MARKER"}],"volumeMounts":[{"name":"aws-iam-token","mountPath":"/var/run/secrets/eks.amazonaws.com/serviceaccount"}]}],
   "volumes":[{"name":"aws-iam-token","projected":{"sources":[{"serviceAccountToken":{"path":"token","audience":"sts.amazonaws.com"}}]}}]},"status":{"phase":"Running"}},
 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"agent-1","namespace":"shop"},
  "spec":{"nodeName":"n1","serviceAccountName":"agent","containers":[{"name":"main","securityContext":{"privileged":true}}]},"status":{"phase":"Running"}},
 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"quiet-1","namespace":"shop"},
  "spec":{"nodeName":"n1","serviceAccountName":"agent","containers":[{"name":"main"}]},"status":{"phase":"Running"}}]}`},
}
