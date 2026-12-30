package cloudgraph

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// kubeAt makes a collector for one cluster. Its objects are named without the cluster.
type kubeAt struct {
	t testing.TB
	c *Collector
}

func kubeNew(t testing.TB) kubeAt {
	a := kubeAt{t, NewCollector(Limits{})}
	a.put(kindKubeCluster, kubeCluster{Seen: []string{
		"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ServiceAccount", "Pod", "Namespace", "Secret", "NetworkPolicy",
	}})
	return a
}

func (a kubeAt) put(kind string, v any, key ...string) {
	a.t.Helper()
	if !a.c.put(kind, join(append([]string{"prod"}, key...)...), v) {
		a.t.Fatalf("%s %v was not kept", kind, key)
	}
}

func kubeRules(verbs, group, resources string, names ...string) kubeRule {
	return kubeRule{Verbs: strings.Split(verbs, ","), Groups: []string{group}, Resources: strings.Split(resources, ","), Names: names}
}

func kubeWho(name string) kubeSubject {
	kind, rest, _ := strings.Cut(name, ":")
	if space, account, ok := strings.Cut(rest, "/"); ok && kind == "ServiceAccount" {
		return kubeSubject{Kind: kind, Space: space, Name: account}
	}
	return kubeSubject{Kind: kind, Name: rest}
}

// grant makes a ClusterRole and binds it, in a namespace or in the whole cluster.
func (a kubeAt) grant(space, role, subject string, rules ...kubeRule) {
	a.t.Helper()
	a.put(kindKubeRole, kubeRole{Rules: rules}, "", role)
	a.put(kindKubeBinding, kubeBinding{Role: role, Subjects: []kubeSubject{kubeWho(subject)}}, space, "to-"+role)
}

func (a kubeAt) account(space, name string) string {
	a.put(kindKubeAccount, kubeAccount{}, space, name)
	return kubeAccountID("prod", space, name)
}

// kubeOf computes the cluster and gives what is known of it, for questions.
func kubeOf(t testing.TB, c *Collector) *kube {
	t.Helper()
	b := newBuilder(context.Background(), c)
	b.kube()
	k := b.kubeView.clusters["prod"]
	if k == nil {
		t.Fatal("there is no cluster")
	}
	return k
}

type kubeQuestion struct{ verb, group, resource, space, name string }

func (k *kube) may(who kubeSubject, q kubeQuestion) bool {
	p := k.group(who.Name)
	switch who.Kind {
	case "User":
		p = k.user(who.Name)
	case "ServiceAccount":
		p = k.account(who.Space, who.Name)
	}
	return slices.ContainsFunc(k.held(p, q.space, q.group, q.resource, q.verb), func(h kubeHold) bool {
		return h.denied == 0 && (h.name == "" || h.name == q.name)
	})
}

const (
	kubeAlice    = "User:alice"
	kubeCI       = "ServiceAccount:build/ci"
	kubeEverybod = "Group:system:authenticated"
	kubeAdminOf  = "k8s:prod:administrator"
)

func kubeClassID(c kubeClass, space string) string { return "k8s:prod:" + string(c) + ":" + space }

func TestKubeQuestion(t *testing.T) {
	const rbac = kubeRBAC
	tests := []struct {
		name string
		rule kubeRule
		in   string // namespace of the binding
		to   string // subject, alice when empty
		who  string // who asks, the subject when empty
		q    kubeQuestion
		want bool
	}{
		{"exact", kubeRules("get", "", "pods"), "", "", "", kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"other verb", kubeRules("get", "", "pods"), "", "", "", kubeQuestion{"list", "", "pods", "shop", ""}, false},
		{"other group", kubeRules("get", "apps", "deployments"), "", "", "", kubeQuestion{"get", "", "deployments", "shop", ""}, false},
		{"core is not apps", kubeRules("get", "", "deployments"), "", "", "", kubeQuestion{"get", "apps", "deployments", "shop", ""}, false},
		{"other resource", kubeRules("get", "", "pods"), "", "", "", kubeQuestion{"get", "", "secrets", "shop", ""}, false},
		{"any verb", kubeRules("*", "", "pods"), "", "", "", kubeQuestion{"escalate", "", "pods", "shop", ""}, true},
		{"any group", kubeRules("get", "*", "deployments"), "", "", "", kubeQuestion{"get", "apps", "deployments", "shop", ""}, true},
		{"any group has core", kubeRules("get", "*", "pods"), "", "", "", kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"any resource", kubeRules("get", "", "*"), "", "", "", kubeQuestion{"get", "", "secrets", "shop", ""}, true},
		{"any resource has subresources", kubeRules("create", "", "*"), "", "", "", kubeQuestion{"create", "", "pods/exec", "shop", ""}, true},
		{"any resource keeps the group", kubeRules("get", "", "*"), "", "", "", kubeQuestion{"get", "apps", "deployments", "shop", ""}, false},
		{"everything", kubeRules("*", "*", "*"), "", "", "", kubeQuestion{"impersonate", "", "users", "", ""}, true},
		{"everything in a namespace", kubeRules("*", "*", "*"), "shop", "", "", kubeQuestion{"delete", "x.example", "things", "shop", "a"}, true},
		{"no part of a verb is a wildcard", kubeRules("ge*", "", "pods"), "", "", "", kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"no part of a group is a wildcard", kubeRules("get", "*.k8s.io", "roles"), "", "", "", kubeQuestion{"get", rbac, "roles", "shop", ""}, false},
		{"no part of a resource is a wildcard", kubeRules("get", "", "pod*"), "", "", "", kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"a verb is written small", kubeRules("GET", "", "pods"), "", "", "", kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"a resource is written small", kubeRules("get", "", "Pods"), "", "", "", kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"pods without exec", kubeRules("create", "", "pods"), "", "", "", kubeQuestion{"create", "", "pods/exec", "shop", "a"}, false},
		{"exec without pods", kubeRules("create", "", "pods/exec"), "", "", "", kubeQuestion{"create", "", "pods", "shop", ""}, false},
		{"exec", kubeRules("create", "", "pods/exec"), "", "", "", kubeQuestion{"create", "", "pods/exec", "shop", "a"}, true},
		{"pods/* is no wildcard", kubeRules("create", "", "pods/*"), "", "", "", kubeQuestion{"create", "", "pods/exec", "shop", "a"}, false},
		{"pods/* is not pods", kubeRules("create", "", "pods/*"), "", "", "", kubeQuestion{"create", "", "pods", "shop", ""}, false},
		{"*/exec", kubeRules("create", "", "*/exec"), "", "", "", kubeQuestion{"create", "", "pods/exec", "shop", "a"}, true},
		{"*/scale is not exec", kubeRules("create", "", "*/scale"), "", "", "", kubeQuestion{"create", "", "pods/exec", "shop", "a"}, false},
		{"*/exec is not pods", kubeRules("create", "", "*/exec"), "", "", "", kubeQuestion{"create", "", "pods", "shop", ""}, false},
		{"name fits", kubeRules("get", "", "secrets", "db"), "shop", "", "", kubeQuestion{"get", "", "secrets", "shop", "db"}, true},
		{"name does not fit", kubeRules("get", "", "secrets", "db"), "shop", "", "", kubeQuestion{"get", "", "secrets", "shop", "mail"}, false},
		{"a name is no pattern", kubeRules("get", "", "secrets", "*"), "shop", "", "", kubeQuestion{"get", "", "secrets", "shop", "db"}, false},
		{"list has no name", kubeRules("list", "", "secrets", "db"), "shop", "", "", kubeQuestion{"list", "", "secrets", "shop", ""}, false},
		{"list of one name", kubeRules("list", "", "secrets", "db"), "shop", "", "", kubeQuestion{"list", "", "secrets", "shop", "db"}, true},
		{"create has no name", kubeRules("create", "", "pods", "a"), "shop", "", "", kubeQuestion{"create", "", "pods", "shop", "a"}, false},
		{"deletecollection has no name", kubeRules("deletecollection", "", "pods", "a"), "shop", "", "", kubeQuestion{"deletecollection", "", "pods", "shop", "a"}, false},
		{"create below a name", kubeRules("create", "", "serviceaccounts/token", "a"), "shop", "", "", kubeQuestion{"create", "", "serviceaccounts/token", "shop", "a"}, true},
		{"create below another name", kubeRules("create", "", "serviceaccounts/token", "a"), "shop", "", "", kubeQuestion{"create", "", "serviceaccounts/token", "shop", "b"}, false},
		{"no name asks for all", kubeRules("get", "", "secrets", "db"), "shop", "", "", kubeQuestion{"get", "", "secrets", "shop", ""}, false},
		{"ClusterRole in its namespace", kubeRules("get", "", "pods"), "shop", "", "", kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"ClusterRole in another namespace", kubeRules("get", "", "pods"), "shop", "", "", kubeQuestion{"get", "", "pods", "ops", ""}, false},
		{"one namespace is not the cluster", kubeRules("get", "", "pods"), "shop", "", "", kubeQuestion{"get", "", "pods", "", ""}, false},
		{"nodes in a namespace", kubeRules("*", "*", "*"), "shop", "", "", kubeQuestion{"get", "", "nodes/proxy", "shop", ""}, false},
		{"a node with the name of the namespace", kubeRules("get", "", "nodes/proxy"), "shop", "", "", kubeQuestion{"get", "", "nodes/proxy", "shop", "shop"}, false},
		{"volumes in a namespace", kubeRules("create", "", "persistentvolumes"), "shop", "", "", kubeQuestion{"create", "", "persistentvolumes", "shop", ""}, false},
		{"nodes in the cluster", kubeRules("get", "", "nodes/proxy"), "", "", "", kubeQuestion{"get", "", "nodes/proxy", "", "n1"}, true},
		{"its own namespace", kubeRules("patch", "", "namespaces"), "shop", "", "", kubeQuestion{"patch", "", "namespaces", "shop", "shop"}, true},
		{"its own namespace by name", kubeRules("patch", "", "namespaces", "shop"), "shop", "", "", kubeQuestion{"patch", "", "namespaces", "shop", "shop"}, true},
		{"another namespace by name", kubeRules("patch", "", "namespaces", "ops"), "shop", "", "", kubeQuestion{"patch", "", "namespaces", "shop", "ops"}, false},
		{"another namespace", kubeRules("patch", "", "namespaces"), "shop", "", "", kubeQuestion{"patch", "", "namespaces", "shop", "ops"}, false},
		{"binding a ClusterRole in a namespace", kubeRules("bind", rbac, "clusterroles"), "shop", "", "", kubeQuestion{"bind", rbac, "clusterroles", "shop", "edit"}, true},
		{"changing a ClusterRole in a namespace", kubeRules("update", rbac, "clusterroles"), "shop", "", "", kubeQuestion{"update", rbac, "clusterroles", "shop", "edit"}, false},
		{"another user", kubeRules("get", "", "pods"), "", "", "User:bob", kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"names of users are exact", kubeRules("get", "", "pods"), "", "", "User:Alice", kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"a user is not a group", kubeRules("get", "", "pods"), "", "Group:alice", kubeAlice, kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"signed-in user", kubeRules("get", "", "pods"), "", kubeEverybod, kubeAlice, kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"signed-in service account", kubeRules("get", "", "pods"), "", kubeEverybod, kubeCI, kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"nobody is not signed in", kubeRules("get", "", "pods"), "", kubeEverybod, "User:system:anonymous", kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"without credentials", kubeRules("get", "", "pods"), "", "Group:system:unauthenticated", "User:system:anonymous", kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"signed in is not without credentials", kubeRules("get", "", "pods"), "", "Group:system:unauthenticated", kubeAlice, kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"all service accounts", kubeRules("get", "", "pods"), "", "Group:system:serviceaccounts", kubeCI, kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"a user is no service account", kubeRules("get", "", "pods"), "", "Group:system:serviceaccounts", kubeAlice, kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"service accounts of a namespace", kubeRules("get", "", "pods"), "", "Group:system:serviceaccounts:build", kubeCI, kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"service accounts of another namespace", kubeRules("get", "", "pods"), "", "Group:system:serviceaccounts:shop", kubeCI, kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"service account by its user name", kubeRules("get", "", "pods"), "", "User:system:serviceaccount:build:ci", kubeCI, kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"service account of another namespace in a RoleBinding", kubeRules("get", "", "pods"), "shop", kubeCI, "", kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"same name in another namespace", kubeRules("get", "", "pods"), "", kubeCI, "ServiceAccount:shop/ci", kubeQuestion{"get", "", "pods", "shop", ""}, false},
		{"no namespace in a RoleBinding", kubeRules("get", "", "pods"), "shop", "ServiceAccount:ci", "ServiceAccount:shop/ci", kubeQuestion{"get", "", "pods", "shop", ""}, true},
		{"no namespace in a ClusterRoleBinding", kubeRules("get", "", "pods"), "", "ServiceAccount:ci", "ServiceAccount:default/ci", kubeQuestion{"get", "", "pods", "shop", ""}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := kubeNew(t)
			to := cmp.Or(tt.to, kubeAlice)
			a.grant(tt.in, "r", to, tt.rule)
			if got := kubeOf(t, a.c).may(kubeWho(cmp.Or(tt.who, to)), tt.q); got != tt.want {
				t.Errorf("%+v by %s: %v, want %v", tt.q, cmp.Or(tt.who, to), got, tt.want)
			}
		})
	}
}

// kubeSlow answers questions in the way of the API server: rule by rule, with nothing kept or
// prepared. It judges the evaluator, which is faster.
type kubeSlow struct {
	roles    map[kubeObject]kubeRole
	bindings map[kubeObject]kubeBinding
}

// rules gives those of a role with all that it takes over.
func (s *kubeSlow) rules(o kubeObject) (out []kubeRule) {
	seen, next := map[kubeObject]bool{}, []kubeObject{o}
	for len(next) > 0 {
		one := next[0]
		if next = next[1:]; seen[one] {
			continue
		}
		seen[one] = true
		role := s.roles[one]
		out = append(out, role.Rules...)
		for other, r := range s.roles {
			for _, selector := range role.Aggregate {
				fits := other.space == ""
				for key, value := range selector.Labels {
					fits = fits && slices.Contains(r.Labels, key+"="+value)
				}
				if fits {
					next = append(next, other)
				}
			}
		}
	}
	return out
}

func (s *kubeSlow) allows(user string, groups []string, q kubeQuestion) bool {
	has := func(list []string, one string) bool { return slices.Contains(list, "*") || slices.Contains(list, one) }
	_, sub, _ := strings.Cut(q.resource, "/")
	name := q.name
	if sub == "" && (q.verb == "create" || q.verb == "deletecollection") {
		name = ""
	}
	for at, b := range s.bindings {
		if at.space != "" && at.space != q.space {
			continue
		}
		if !slices.ContainsFunc(b.Subjects, func(x kubeSubject) bool {
			switch x.Kind {
			case "User":
				return x.Name == user
			case "Group":
				return slices.Contains(groups, x.Name)
			}
			space := x.Space
			if space == "" {
				space = at.space
			}
			return space != "" && user == "system:serviceaccount:"+space+":"+x.Name
		}) {
			continue
		}
		role := kubeObject{name: b.Role}
		if b.OfSpace {
			role.space = at.space
		}
		for _, rule := range s.rules(role) {
			resource := has(rule.Resources, q.resource) || sub != "" && slices.Contains(rule.Resources, "*/"+sub)
			if has(rule.Verbs, q.verb) && has(rule.Groups, q.group) && resource && (len(rule.Names) == 0 || slices.Contains(rule.Names, name)) {
				return true
			}
		}
	}
	return false
}

func TestKubeSlowEvaluator(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	some := func(from ...string) []string {
		var out []string
		for range 1 + rnd.IntN(2) {
			out = append(out, from[rnd.IntN(len(from))])
		}
		return out
	}
	one := func(from ...string) string { return from[rnd.IntN(len(from))] }
	verbs := []string{"get", "list", "create", "update", "deletecollection", "bind", "*"}
	groups := []string{"", "apps", kubeRBAC, "*"}
	resources := []string{"pods", "pods/exec", "secrets", "nodes", "nodes/proxy", "namespaces", "clusterroles", "roles", "*", "*/exec", "*/proxy", "pods/*"}
	names := []string{"a", "b", "shop", "ops"}
	spaces := []string{"shop", "ops"}
	subjects := []kubeSubject{
		{Kind: "User", Name: "alice"}, {Kind: "User", Name: "system:serviceaccount:shop:ci"}, {Kind: "User", Name: "system:anonymous"}, {Kind: "ServiceAccount", Name: "ci"},
		{Kind: "ServiceAccount", Name: "ci", Space: "ops"}, {Kind: "Group", Name: kubeSignedIn}, {Kind: "Group", Name: kubeNobody}, {Kind: "Group", Name: kubeRobots},
		{Kind: "Group", Name: kubeRobots + ":shop"}, {Kind: "Group", Name: "alice"},
	}
	who := []struct {
		subject kubeSubject
		user    string
		groups  []string
	}{
		{kubeWho("User:alice"), "alice", []string{kubeSignedIn}},
		{kubeWho("User:system:anonymous"), "system:anonymous", []string{kubeNobody}},
		{kubeWho("ServiceAccount:shop/ci"), "system:serviceaccount:shop:ci", []string{kubeSignedIn, kubeRobots, kubeRobots + ":shop"}},
		{kubeWho("ServiceAccount:ops/ci"), "system:serviceaccount:ops:ci", []string{kubeSignedIn, kubeRobots, kubeRobots + ":ops"}},
	}
	allowed, asked := 0, 0
	for round := range 400 {
		a, slow := kubeNew(t), &kubeSlow{map[kubeObject]kubeRole{}, map[kubeObject]kubeBinding{}}
		for i := range 5 {
			o := kubeObject{space: one("", "", "shop", "ops"), name: names[i%len(names)]}
			var role kubeRole
			for range rnd.IntN(3) {
				rule := kubeRule{Verbs: some(verbs...), Groups: some(groups...), Resources: some(resources...)}
				if rnd.IntN(3) == 0 {
					rule.Names = some(names...)
				}
				role.Rules = append(role.Rules, rule)
			}
			if o.space == "" {
				role.Labels = []string{"to=" + one("x", "y", "z")}
				if rnd.IntN(3) == 0 {
					role.Aggregate = []kubeSelector{{Labels: map[string]string{"to": one("x", "y", "z")}}}
				}
			}
			slow.roles[o] = role
		}
		for i := range 4 {
			at := kubeObject{space: one("", "shop", "ops"), name: names[i]}
			slow.bindings[at] = kubeBinding{
				Role: one(names...), OfSpace: at.space != "" && rnd.IntN(2) == 0, Subjects: []kubeSubject{subjects[rnd.IntN(len(subjects))], subjects[rnd.IntN(len(subjects))]},
			}
		}
		for o, role := range slow.roles {
			a.put(kindKubeRole, role, o.space, o.name)
		}
		for o, b := range slow.bindings {
			a.put(kindKubeBinding, b, o.space, o.name)
		}
		k := kubeOf(t, a.c)
		for _, w := range who {
			for _, verb := range verbs {
				for _, resource := range resources[:8] {
					for _, group := range groups[:3] {
						for _, name := range []string{"", "a", "shop"} {
							q := kubeQuestion{verb, group, resource, one(spaces...), name}
							parent, _, _ := strings.Cut(resource, "/")
							switch {
							case kubeWide[kubeObject{kind: group, name: parent}] && parent != "namespaces" && verb != "bind":
								q.space = "" // requests for these name no namespace
							case kubeWide[kubeObject{kind: group, name: parent}] && parent == "namespaces":
								if q.name != "shop" || verb == "create" || verb == "list" || verb == "deletecollection" {
									continue
								}
								q.space = q.name
							}
							asked++
							want := slow.allows(w.user, w.groups, q)
							if want {
								allowed++
							}
							if got := k.may(w.subject, q); got != want {
								t.Fatalf("round %d: %s asks %+v: %v, want %v\nroles %+v\nbindings %+v", round, w.user, q, got, want, slow.roles, slow.bindings)
							}
						}
					}
				}
			}
		}
	}
	if allowed < asked/50 || allowed > asked/2 {
		t.Errorf("%d of %d questions are allowed, so the test says little", allowed, asked)
	}
}

func TestKubeRoles(t *testing.T) {
	get := kubeQuestion{"get", "", "secrets", "shop", ""}
	secrets := kubeRules("get", "", "secrets")
	bind := func(a kubeAt, space, role string, ofSpace bool) {
		a.put(kindKubeBinding, kubeBinding{Role: role, OfSpace: ofSpace, Subjects: []kubeSubject{kubeWho(kubeAlice)}}, space, "b")
	}
	aggregate := func(terms ...kubeTerm) func(kubeAt) {
		return func(a kubeAt) {
			a.put(kindKubeRole, kubeRole{Aggregate: []kubeSelector{{Terms: terms}}}, "", "sum")
			a.put(kindKubeRole, kubeRole{Rules: []kubeRule{secrets}, Labels: []string{"tier=high"}}, "", "part")
			bind(a, "", "sum", false)
		}
	}
	tests := []struct {
		name string
		make func(a kubeAt)
		want bool
	}{
		{"Role of the namespace", func(a kubeAt) {
			a.put(kindKubeRole, kubeRole{Rules: []kubeRule{secrets}}, "shop", "r")
			bind(a, "shop", "r", true)
		}, true},
		{"ClusterRole of that name is another role", func(a kubeAt) {
			a.put(kindKubeRole, kubeRole{Rules: []kubeRule{secrets}}, "", "r")
			bind(a, "shop", "r", true)
		}, false},
		{"Role of another namespace", func(a kubeAt) {
			a.put(kindKubeRole, kubeRole{Rules: []kubeRule{secrets}}, "ops", "r")
			bind(a, "shop", "r", true)
		}, false},
		{"missing role", func(a kubeAt) { bind(a, "", "gone", false) }, false},
		{"role without rules", func(a kubeAt) { a.put(kindKubeRole, kubeRole{}, "", "r"); bind(a, "", "r", false) }, false},
		{"rule without resources", func(a kubeAt) {
			a.put(kindKubeRole, kubeRole{Rules: []kubeRule{{Verbs: []string{"*"}}}}, "", "r")
			bind(a, "", "r", false)
		}, false},
		{"shipped cluster-admin", func(a kubeAt) { bind(a, "", "cluster-admin", false) }, true},
		{"shipped edit", func(a kubeAt) { bind(a, "shop", "edit", false) }, true},
		{"shipped view", func(a kubeAt) { bind(a, "shop", "view", false) }, false},
		{"changed edit", func(a kubeAt) { a.put(kindKubeRole, kubeRole{}, "", "edit"); bind(a, "shop", "edit", false) }, false},
		{"aggregated by label", func(a kubeAt) {
			a.put(kindKubeRole, kubeRole{Aggregate: []kubeSelector{{Labels: map[string]string{"tier": "low"}}, {Labels: map[string]string{"tier": "high"}}}}, "", "sum")
			a.put(kindKubeRole, kubeRole{Rules: []kubeRule{secrets}, Labels: []string{"tier=high"}}, "", "part")
			bind(a, "", "sum", false)
		}, true},
		{"aggregated needs all labels", func(a kubeAt) {
			a.put(kindKubeRole, kubeRole{Aggregate: []kubeSelector{{Labels: map[string]string{"tier": "high", "team": "x"}}}}, "", "sum")
			a.put(kindKubeRole, kubeRole{Rules: []kubeRule{secrets}, Labels: []string{"tier=high"}}, "", "part")
			bind(a, "", "sum", false)
		}, false},
		{"aggregated through another role and in a circle", func(a kubeAt) {
			next := func(name, value, wants string, rules ...kubeRule) {
				a.put(kindKubeRole, kubeRole{Rules: rules, Labels: []string{"to=" + value}, Aggregate: []kubeSelector{{Labels: map[string]string{"to": wants}}}}, "", name)
			}
			next("admin-like", "none", "admin")
			next("edit-like", "admin", "edit")
			next("view-like", "edit", "admin", secrets)
			bind(a, "", "admin-like", false)
		}, true},
		{"a Role is never taken over", func(a kubeAt) {
			a.put(kindKubeRole, kubeRole{Aggregate: []kubeSelector{{Labels: map[string]string{"tier": "high"}}}}, "", "sum")
			a.put(kindKubeRole, kubeRole{Rules: []kubeRule{secrets}, Labels: []string{"tier=high"}}, "shop", "part")
			bind(a, "", "sum", false)
		}, false},
		{"added to the shipped view", func(a kubeAt) {
			a.put(kindKubeRole, kubeRole{Rules: []kubeRule{secrets}, Labels: []string{"rbac.authorization.k8s.io/aggregate-to-view=true"}}, "", "extra")
			bind(a, "shop", "view", false)
		}, true},
		{"added to the shipped admin", func(a kubeAt) {
			a.put(kindKubeRole, kubeRole{Rules: []kubeRule{secrets}, Labels: []string{"rbac.authorization.k8s.io/aggregate-to-admin=true"}}, "", "extra")
			bind(a, "shop", "view", false)
		}, false},
		{"empty selector", aggregate(), true},
		{"In", aggregate(kubeTerm{"tier", "In", []string{"mid", "high"}}), true},
		{"In without the value", aggregate(kubeTerm{"tier", "In", []string{"mid"}}), false},
		{"In without the label", aggregate(kubeTerm{"team", "In", []string{""}}), false},
		{"NotIn", aggregate(kubeTerm{"tier", "NotIn", []string{"mid"}}), true},
		{"NotIn with the value", aggregate(kubeTerm{"tier", "NotIn", []string{"high"}}), false},
		{"NotIn without the label", aggregate(kubeTerm{"team", "NotIn", []string{"x"}}), true},
		{"Exists", aggregate(kubeTerm{Key: "tier", Operator: "Exists"}), true},
		{"Exists without the label", aggregate(kubeTerm{Key: "team", Operator: "Exists"}), false},
		{"DoesNotExist", aggregate(kubeTerm{Key: "team", Operator: "DoesNotExist"}), true},
		{"DoesNotExist with the label", aggregate(kubeTerm{Key: "tier", Operator: "DoesNotExist"}), false},
		{"all terms", aggregate(kubeTerm{Key: "tier", Operator: "Exists"}, kubeTerm{Key: "team", Operator: "Exists"}), false},
		{"unknown operator", aggregate(kubeTerm{Key: "tier", Operator: "Near"}), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := kubeNew(t)
			tt.make(a)
			if got := kubeOf(t, a.c).may(kubeWho(kubeAlice), get); got != tt.want {
				t.Errorf("%v, want %v", got, tt.want)
			}
		})
	}
}

// What is added to view is in edit and admin as well.
func TestKubeShippedRoles(t *testing.T) {
	for role, want := range map[string]bool{"view": true, "edit": true, "admin": true, "cluster-admin": true, "other": false} {
		a := kubeNew(t)
		a.put(kindKubeRole, kubeRole{Rules: []kubeRule{kubeRules("get", "corp.example", "things")}, Labels: []string{"rbac.authorization.k8s.io/aggregate-to-view=true"}}, "", "extra")
		a.put(kindKubeBinding, kubeBinding{Role: role, Subjects: []kubeSubject{kubeWho(kubeAlice)}}, "shop", "b")
		if got := kubeOf(t, a.c).may(kubeWho(kubeAlice), kubeQuestion{"get", "corp.example", "things", "shop", ""}); got != want {
			t.Errorf("%s: %v", role, got)
		}
	}
}

// Rights of the caller come from its groups too, and an access review counts more than what
// the roles say.
func TestKubeReviews(t *testing.T) {
	const alice, conditional, verified = "k8s:prod:user:alice", "conditional", "verified_by_policy_sim"
	secrets := kubeClassID(kubeSecrets, "shop")
	const name = "get, list or watch secrets"
	review := func(a kubeAt, key string, r kubeReview) { a.put(kindKubeReview, r, key) }
	read := kubeReview{User: "alice", Verb: "get", Resource: "secrets", Space: "shop"}

	a := kubeNew(t)
	allowed := read
	allowed.Allowed = true
	review(a, "1", allowed)
	if got := related(graphOf(t, a.c), alice, name, secrets); got != verified {
		t.Errorf("allowed without a role: %q", got)
	}
	a.grant("shop", "reader", kubeAlice, kubeRules("get", "", "secrets"))
	g := graphOf(t, a.c)
	if got := related(g, alice, name, secrets); got != verified {
		t.Errorf("allowed with a role: %q", got)
	}
	if text := strings.Join(edgeList(g), "\n"); !strings.Contains(text, "access review: get on secrets in shop is allowed; RoleBinding shop/to-reader to ClusterRole reader") {
		t.Errorf("the grounds are missing: %s", text)
	}

	a = kubeNew(t)
	a.grant("shop", "reader", kubeAlice, kubeRules("get", "", "secrets"))
	if got := related(graphOf(t, a.c), alice, name, secrets); got != "static_snapshot" {
		t.Errorf("without a review: %q", got)
	}
	review(a, "1", read)
	g = graphOf(t, a.c)
	if related(g, alice, name, secrets) != "" || blockedBy(g, alice, name, secrets) != "access review: get on secrets in shop is denied" {
		t.Errorf("denied: %v, %v", edgeList(g), g.blocked)
	}

	// What was asked decides how far an answer goes.
	for _, tt := range []struct {
		name   string
		review kubeReview
		in     string
		want   bool
	}{
		{"denied in another namespace", kubeReview{User: "alice", Verb: "get", Resource: "secrets", Space: "ops"}, "shop", true},
		{"denied for the cluster only", kubeReview{User: "alice", Verb: "get", Resource: "secrets"}, "shop", true},
		{"denied in one of all namespaces", read, "", false},
		{"denied for one name", kubeReview{User: "alice", Verb: "get", Resource: "secrets", Space: "shop", Name: "db"}, "shop", false},
		{"denied to somebody else", kubeReview{User: "bob", Verb: "get", Resource: "secrets", Space: "shop"}, "shop", true},
		{"denied another verb", kubeReview{User: "alice", Verb: "list", Resource: "secrets", Space: "shop"}, "shop", true},
		{"denied to her group", kubeReview{Groups: []string{"corp:x", kubeSignedIn}, Verb: "get", Resource: "secrets", Space: "shop"}, "shop", true},
	} {
		a := kubeNew(t)
		a.grant(tt.in, "reader", kubeAlice, kubeRules("get", "", "secrets"))
		a.put(kindKubeReview, tt.review, "1")
		if got := kubeOf(t, a.c).may(kubeWho(kubeAlice), kubeQuestion{"get", "", "secrets", tt.in, ""}); got != tt.want {
			t.Errorf("%s: %v", tt.name, got)
		}
	}

	// A right of a group is denied by a question that named the group, or by one's own. What the
	// group may not, she does not get from it.
	for _, tt := range []struct {
		name   string
		review kubeReview
		want   bool
	}{
		{"asked without the group", kubeReview{User: "alice"}, true},
		{"asked with the group", kubeReview{User: "alice", Groups: []string{kubeSignedIn}}, false},
		{"asked by herself", kubeReview{User: "alice", Self: true}, false},
		{"asked for several groups", kubeReview{Groups: []string{"corp:x", kubeSignedIn}}, false},
	} {
		a := kubeNew(t)
		a.grant("shop", "reader", kubeEverybod, kubeRules("get", "", "secrets"))
		tt.review.Verb, tt.review.Resource, tt.review.Space = "get", "secrets", "shop"
		a.put(kindKubeReview, tt.review, "1")
		k := kubeOf(t, a.c)
		if got := k.may(kubeWho(kubeAlice), kubeQuestion{"get", "", "secrets", "shop", ""}); got != tt.want {
			t.Errorf("%s: %v", tt.name, got)
		}
		if got := k.may(kubeWho(kubeEverybod), kubeQuestion{"get", "", "secrets", "shop", ""}); got != (len(tt.review.Groups) < 2) {
			t.Errorf("%s: the group: %v", tt.name, got)
		}
	}
	// One that allows something to a user with certain groups rests on these groups.
	for group, want := range map[string]string{"corp:sre": conditional, kubeSignedIn: verified} {
		a := kubeNew(t)
		r := allowed
		r.Groups = []string{group}
		review(a, "1", r)
		if got := related(graphOf(t, a.c), alice, name, secrets); got != want {
			t.Errorf("allowed for a member of %s: %q", group, got)
		}
		a.grant("shop", "reader", kubeAlice, kubeRules("get", "", "secrets"))
		if got := related(graphOf(t, a.c), alice, name, secrets); got == conditional {
			t.Errorf("a role counts more than what is open about a review: %q", got)
		}
	}

	// Without a user it is about the one who asked, with one group about that group.
	a = kubeNew(t)
	self := allowed
	self.User, self.Self = "", true
	review(a, "1", self)
	if g := graphOf(t, a.c); g.index[alice] != 0 || strings.Contains(strings.Join(edgeList(g), "\n"), verified) || !slices.ContainsFunc(g.notes, func(s string) bool { return strings.Contains(s, "whom it is about") }) {
		t.Errorf("a review without a subject: %v, %v", edgeList(g), g.notes)
	}
	a.put(kindKubeCluster, kubeCluster{User: "alice", Groups: []string{"corp:dev", "system:authenticated"}})
	self.Groups, self.Self = []string{"corp:ops"}, false
	self.Name = "db"
	review(a, "2", self)
	g = graphOf(t, a.c)
	if related(g, alice, name, secrets) != verified || related(g, alice, "member of", "k8s:prod:group:corp:dev") == "" || !g.nodes[g.index[alice]].caller {
		t.Errorf("the caller: %v", edgeList(g))
	}
	if !kubeOf(t, a.c).may(kubeWho("Group:corp:ops"), kubeQuestion{"get", "", "secrets", "shop", "db"}) {
		t.Error("a review of a group is lost")
	}

	// Two rights of one user, each from another group.
	a.put(kindKubeCluster, kubeCluster{User: "alice", Groups: []string{"corp:dev", "corp:ops"}})
	a.grant("shop", "maker", "Group:corp:dev", kubeRules("create", "", "secrets"))
	a.grant("shop", "seer", "Group:corp:ops", kubeRules("list", "", "secrets"))
	if got := related(graphOf(t, a.c), alice, "create secrets + get secrets", kubeClassID(kubeActing, "shop")); got != "static_snapshot" {
		t.Errorf("rights of two groups: %q", got)
	}

	// An allowed review of everything is an administrator; a denied one takes that away.
	a = kubeNew(t)
	review(a, "1", kubeReview{User: "alice", Verb: "*", Group: "*", Resource: "*", Allowed: true})
	if g := graphOf(t, a.c); !g.nodes[g.index[alice]].target {
		t.Error("the review of an administrator is lost")
	}
	a = kubeNew(t)
	a.grant("", "all", kubeAlice, kubeRules("*", "*", "*"))
	review(a, "1", read)
	if g := graphOf(t, a.c); g.nodes[g.index[alice]].target || blockedBy(g, alice, "* on *.*", kubeAdminOf) != "access review: get on secrets in shop is denied" {
		t.Error("an administrator to whom something is denied stays one")
	}
	a = kubeNew(t)
	review(a, "1", kubeReview{User: "alice", Groups: []string{"corp:sre"}, Verb: "*", Group: "*", Resource: "*", Allowed: true})
	a.grant("shop", "reader", kubeAlice, kubeRules("get", "", "secrets"))
	if g := graphOf(t, a.c); g.nodes[g.index[alice]].target || related(g, alice, "* on *.*", kubeAdminOf) != conditional || related(g, alice, name, secrets) != "static_snapshot" {
		t.Errorf("the administrator depends on a group, and her role does not: %v", edgeList(g))
	}
	// What a user of two groups may, neither of them may alone.
	a = kubeNew(t)
	both := allowed
	both.User, both.Groups = "", []string{"corp:a", "corp:b"}
	review(a, "1", both)
	if k := kubeOf(t, a.c); k.may(kubeWho("Group:corp:a"), kubeQuestion{"get", "", "secrets", "shop", ""}) || k.may(kubeWho("Group:corp:b"), kubeQuestion{"get", "", "secrets", "shop", ""}) {
		t.Error("a right of two groups together is given to one of them")
	}
	// An answer about one object is surer than a role that was not exported.
	a = kubeNew(t)
	a.workload(kubeWorkload{Kind: "Pod", Name: "web", Live: true})
	a.put(kindKubeBinding, kubeBinding{Role: "edit", Subjects: []kubeSubject{kubeWho(kubeAlice)}}, "shop", "b")
	review(a, "1", kubeReview{User: "alice", Verb: "create", Resource: "pods/exec", Space: "shop", Name: "web", Allowed: true})
	g = graphOf(t, a.c)
	if related(g, alice, "create pods/exec", kubeWorkloadID("prod", "shop", "Pod", "web")) != verified || related(g, alice, "create pods/exec", kubeClassID(kubePods, "shop")) != conditional {
		t.Errorf("the answer about one pod is lost: %v", edgeList(g))
	}
	// The own namespace is asked for without it, and then only a role of the whole cluster counts.
	a = kubeNew(t)
	a.grant("shop", "relabel", kubeAlice, kubeRules("patch", "", "namespaces"))
	review(a, "1", kubeReview{User: "alice", Verb: "patch", Resource: "namespaces", Name: "shop"})
	if !kubeOf(t, a.c).may(kubeWho(kubeAlice), kubeQuestion{"patch", "", "namespaces", "shop", "shop"}) {
		t.Error("a review of the whole cluster takes away a right in a namespace")
	}

	a = kubeNew(t)
	a.put(kindKubeBinding, kubeBinding{Role: "edit", Subjects: []kubeSubject{kubeWho(kubeAlice)}}, "shop", "b")
	g = graphOf(t, a.c)
	if got := related(g, alice, name, secrets); got != conditional {
		t.Errorf("a role that is not in the exports: %q", got)
	}
}

// kubeDenied is a review that said no to alice, about reading Secrets in shop, after a change.
func kubeDenied(change func(*kubeReview)) kubeReview {
	r := kubeReview{User: "alice", Self: true, Verb: "get", Resource: "secrets", Space: "shop"}
	if change != nil {
		change(&r)
	}
	return r
}

// kubeSure gives the ways to the administrator that depend on nothing.
func kubeSure(t *testing.T, g *Graph, from string) Paths {
	t.Helper()
	p, err := g.Paths(context.Background(), Query{From: []string{from}, To: kubeAdminOf, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// What the API server denies to a member of a group is no step of this member, also not
// through the group. The group and its other members keep it, and the member all the rest.
func TestKubeDeniedMember(t *testing.T) {
	const alice, group, read, act = "k8s:prod:user:alice", "k8s:prod:group:system:authenticated", "get, list or watch secrets", "create pods/exec"
	secrets := kubeClassID(kubeSecrets, "shop")
	for _, tt := range []struct {
		name   string
		in     string // namespace of the binding for everybody
		names  []string
		review kubeReview
		member bool // alice still goes through the group
		reads  bool // and gets the token
	}{
		{"her own question", "shop", nil, kubeDenied(nil), false, false},
		{"a question that names the group", "shop", nil, kubeDenied(func(r *kubeReview) { r.Self, r.Groups = false, []string{"corp:x", kubeSignedIn} }), false, false},
		{"a question that names another group", "shop", nil, kubeDenied(func(r *kubeReview) { r.Self, r.Groups = false, []string{"corp:x"} }), true, true},
		{"a question about the group alone", "shop", nil, kubeDenied(func(r *kubeReview) { r.Self, r.User, r.Groups = false, "", []string{"corp:x", kubeSignedIn} }), true, false},
		{"somebody else", "shop", nil, kubeDenied(func(r *kubeReview) { r.User = "carol" }), true, true},
		{"another verb", "shop", nil, kubeDenied(func(r *kubeReview) { r.Verb = "list" }), true, true},
		{"another namespace", "shop", nil, kubeDenied(func(r *kubeReview) { r.Space = "ops" }), true, true},
		{"one namespace of all", "", nil, kubeDenied(nil), false, false},
		{"one name of all", "shop", nil, kubeDenied(func(r *kubeReview) { r.Name = "db" }), false, false},
		{"the only name", "shop", []string{"root-token"}, kubeDenied(func(r *kubeReview) { r.Name = "root-token" }), false, false},
		{"another name", "shop", []string{"root-token"}, kubeDenied(func(r *kubeReview) { r.Name = "db" }), true, true},
		{"all names, where one is allowed", "shop", []string{"root-token"}, kubeDenied(nil), true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := kubeNew(t)
			a.grant("", "all", "ServiceAccount:shop/root", kubeRules("*", "*", "*"))
			a.put(kindKubeSecret, kubeSecret{Account: "root"}, "shop", "root-token")
			a.grant("ops", "other", "User:bob", kubeRules("get", "", "pods"))
			a.grant("ops", "more", kubeAlice, kubeRules("get", "", "pods"))
			a.grant(tt.in, "everybody", kubeEverybod, kubeRules("get", "", "secrets", tt.names...), kubeRules("create", "", "pods/exec"))
			a.put(kindKubeReview, tt.review, "1")
			g, pods := graphOf(t, a.c), kubeClassID(kubePods, tt.in)
			if got := related(g, alice, "member of", group) != ""; got != tt.member {
				t.Errorf("a member: %v", got)
			}
			p := kubeSure(t, g, alice)
			if got := len(p.Paths) > 0; got != tt.reads {
				t.Errorf("a way: %+v", p.Paths)
			}
			if !tt.member && p.BlockedTotal != 1 {
				t.Errorf("the denied step is not said: %+v", p.Blocked)
			}
			if !tt.member && related(g, alice, act, pods) != "static_snapshot" || !reaches(g, alice, pods) {
				t.Error("another right of the group is lost")
			}
			if tt.member && related(g, alice, act, pods) != "" {
				t.Error("a right of the group is repeated")
			}
			if tt.review.User != "" && (len(kubeSure(t, g, group).Paths) != 1 || len(kubeSure(t, g, "k8s:prod:user:bob").Paths) != 1) {
				t.Error("the group or another member lost the way")
			}
			if related(g, "k8s:prod:user:bob", "member of", group) != "static_snapshot" || related(g, "k8s:prod:user:bob", read, secrets) != "" {
				t.Error("another member changed")
			}
		})
	}

	// An answer that allows it wins over one that does not.
	a := kubeNew(t)
	a.grant("shop", "everybody", kubeEverybod, kubeRules("get", "", "secrets"))
	a.put(kindKubeReview, kubeDenied(nil), "1")
	a.put(kindKubeReview, kubeDenied(func(r *kubeReview) { r.Self, r.Allowed = false, true }), "2")
	if g := graphOf(t, a.c); related(g, alice, read, secrets) != "verified_by_policy_sim" || related(g, alice, "member of", group) == "" {
		t.Errorf("allowed: %q", edgeList(g))
	}
	// Also for one name, when a binding of her own for all of them is contradicted.
	a = kubeNew(t)
	a.grant("shop", "everybody", kubeEverybod, kubeRules("get", "", "secrets", "db"))
	a.grant("shop", "own", kubeAlice, kubeRules("get", "", "secrets"))
	a.put(kindKubeReview, kubeDenied(func(r *kubeReview) { r.Self, r.Groups, r.Name = false, []string{kubeSignedIn}, "db" }), "1")
	a.put(kindKubeReview, kubeDenied(func(r *kubeReview) { r.Name, r.Allowed = "db", true }), "2")
	if g := graphOf(t, a.c); related(g, alice, "member of", group) == "" || related(g, alice, read, secrets) != "" {
		t.Errorf("one name is allowed: %q", edgeList(g))
	}
	// A group that the question did not name gives the right in one namespace, and that is all.
	a = kubeNew(t)
	a.put(kindKubeCluster, kubeCluster{User: "alice", Groups: []string{"corp:dev"}})
	a.grant("", "everybody", kubeEverybod, kubeRules("get", "", "secrets"))
	a.grant("shop", "dev", "Group:corp:dev", kubeRules("get", "", "secrets"))
	a.put(kindKubeReview, kubeDenied(func(r *kubeReview) { r.Self, r.Groups = false, []string{kubeSignedIn} }), "1")
	if g := graphOf(t, a.c); !reaches(g, alice, secrets) || reaches(g, alice, kubeClassID(kubeSecrets, "ops")) || reaches(g, alice, kubeClassID(kubeSecrets, "")) || blockedBy(g, alice, read, kubeClassID(kubeSecrets, "")) == "" {
		t.Errorf("another group: %q", edgeList(g))
	}
	// One that has an open point does not: the certain way through the group is gone, the step
	// itself is conditional, and the other rights of the group stay.
	for name, allow := range map[string]func(kubeAt){
		"an answer that names a group she is not known to be in": func(a kubeAt) {
			a.put(kindKubeReview, kubeDenied(func(r *kubeReview) { r.Self, r.Groups, r.Allowed = false, []string{"corp:dev"}, true }), "2")
		},
		"a role that was not exported": func(a kubeAt) {
			a.put(kindKubeCluster, kubeCluster{User: "alice", Groups: []string{"corp:dev"}})
			a.put(kindKubeBinding, kubeBinding{Role: "edit", Subjects: []kubeSubject{kubeWho("Group:corp:dev")}}, "shop", "dev")
		},
	} {
		a = kubeNew(t)
		a.grant("", "all", "ServiceAccount:shop/root", kubeRules("*", "*", "*"))
		a.put(kindKubeSecret, kubeSecret{Account: "root"}, "shop", "root-token")
		a.grant("shop", "everybody", kubeEverybod, kubeRules("get", "", "secrets"))
		a.grant("ops", "more", kubeEverybod, kubeRules("create", "", "pods/exec"))
		a.put(kindKubeReview, kubeDenied(func(r *kubeReview) { r.Self, r.Groups = false, []string{kubeSignedIn} }), "1")
		allow(a)
		g := graphOf(t, a.c)
		if p := kubeSure(t, g, alice); len(p.Paths) != 0 || related(g, alice, "member of", group) != "" || !reaches(g, alice, kubeAdminOf) {
			t.Errorf("%s: %+v, %q", name, p.Paths, edgeList(g))
		}
		if related(g, alice, act, kubeClassID(kubePods, "ops")) != "static_snapshot" || len(kubeSure(t, g, group).Paths) != 1 {
			t.Errorf("%s: another right or the group itself changed: %q", name, edgeList(g))
		}
	}
	// What two groups may not, their members do not get from them. No membership changes.
	a = kubeNew(t)
	a.grant("shop", "everybody", kubeEverybod, kubeRules("get", "", "secrets"))
	a.put(kindKubeReview, kubeDenied(func(r *kubeReview) { r.Self, r.User, r.Groups = false, "", []string{"corp:x", kubeSignedIn} }), "1")
	if g := graphOf(t, a.c); related(g, "k8s:prod:group:corp:x", "member of", group) == "" || reaches(g, "k8s:prod:group:corp:x", secrets) {
		t.Errorf("two groups: %q", edgeList(g))
	}
	// Only the binding that the answer contradicts is gone.
	a = kubeNew(t)
	a.grant("shop", "here", kubeEverybod, kubeRules("get", "", "secrets"))
	a.grant("ops", "there", kubeEverybod, kubeRules("get", "", "secrets"))
	a.put(kindKubeReview, kubeDenied(nil), "1")
	if g := graphOf(t, a.c); related(g, alice, read, secrets) != "" || blockedBy(g, alice, read, secrets) == "" || related(g, alice, read, kubeClassID(kubeSecrets, "ops")) != "static_snapshot" {
		t.Errorf("another namespace: %q", edgeList(g))
	}
	// Nor does it matter when somebody else gives the right.
	a.grant("shop", "own", kubeAlice, kubeRules("list", "", "secrets"))
	if g := graphOf(t, a.c); related(g, alice, read, secrets) != "static_snapshot" {
		t.Errorf("another verb of her own: %q", edgeList(g))
	}
}

// A member that does not go through its group has the rights of the group as its own, but not
// the one that is denied to the group itself.
func TestKubeDeniedGroupOfMember(t *testing.T) {
	const alice = "k8s:prod:user:alice"
	a := kubeNew(t)
	a.put(kindKubeCluster, kubeCluster{User: "alice", Groups: []string{"corp:dev"}})
	ci := a.account("shop", "ci")
	a.grant("shop", "dev", "Group:corp:dev", kubeRules("get", "", "secrets"), kubeRules("create", "", "pods/exec"), kubeRules("impersonate", "", "serviceaccounts", "ci"))
	a.put(kindKubeReview, kubeReview{Groups: []string{"corp:dev"}, Verb: "get", Resource: "secrets", Space: "shop"}, "1")
	for i, parted := range []bool{false, true} {
		if parted {
			a.put(kindKubeReview, kubeDenied(func(r *kubeReview) { r.Verb, r.Resource = "create", "pods/exec" }), "2")
		}
		g := graphOf(t, a.c)
		if reaches(g, alice, kubeClassID(kubeSecrets, "shop")) || !reaches(g, alice, ci) || (related(g, alice, "member of", "k8s:prod:group:corp:dev") == "") != parted {
			t.Errorf("%d: %q", i, edgeList(g))
		}
	}
}

// A service account is in the group of its namespace, which is in the one of all accounts,
// which is in the one of everybody.
func TestKubeDeniedChain(t *testing.T) {
	const member, act = "member of", "impersonate serviceaccounts"
	groups := []string{kubeRobots + ":shop", kubeRobots, kubeSignedIn} // each has the rights to one account and to one Secret
	for i, denied := range groups {
		a := kubeNew(t)
		web, bot := a.account("shop", "web"), a.account("shop", "bot")
		for j, group := range groups {
			name := fmt.Sprint("a", j)
			a.account("ops", name)
			a.put(kindKubeSecret, kubeSecret{Account: name}, "ops", name)
			a.grant("ops", "r"+name, "Group:"+group, kubeRules("impersonate", "", "serviceaccounts", name), kubeRules("get", "", "secrets", name))
		}
		a.put(kindKubeReview, kubeReview{User: "system:serviceaccount:shop:web", Self: true, Verb: "get", Resource: "secrets", Space: "ops", Name: fmt.Sprint("a", i)}, "1")
		g := graphOf(t, a.c)
		for j, group := range groups {
			id, to := kubeGroupID("prod", group), kubeAccountID("prod", "ops", fmt.Sprint("a", j))
			// It goes only through the groups behind the one with the denied right.
			if got := related(g, web, member, id) != ""; got != (j > i) {
				t.Errorf("%s denied, member of %s: %v", denied, group, got)
			}
			if !reaches(g, web, to) || !reaches(g, bot, to) || !reaches(g, id, to) {
				t.Errorf("%s denied, the other right of %s is lost", denied, group)
			}
			if got := related(g, web, act, to); (got == "static_snapshot") != (j <= i) {
				t.Errorf("%s denied, the other right of %s: %q", denied, group, got)
			}
			if got := related(g, web, kubeSeeSecret.name, to); (got == "static_snapshot") != (j < i) {
				t.Errorf("%s denied, the Secret of %s: %q", denied, group, got)
			}
			if related(g, id, kubeSeeSecret.name, to) != "static_snapshot" || related(g, bot, kubeSeeSecret.name, to) != "" {
				t.Errorf("%s denied: the group or another member changed", denied)
			}
		}
		if related(g, bot, member, kubeGroupID("prod", groups[0])) == "" {
			t.Error("another account left its group")
		}
	}
}

// An administrator by a group to whom something is denied has the other rights only. When the
// question left this group out, its answer says nothing about it.
func TestKubeDeniedAdministrator(t *testing.T) {
	const alice, bind = "k8s:prod:user:alice", "bind roles + change bindings"
	for _, group := range []string{"corp:sre", kubeMasters} {
		for _, own := range []bool{false, true} {
			a := kubeNew(t)
			a.put(kindKubeCluster, kubeCluster{User: "alice", Groups: []string{group, kubeSignedIn}})
			if group != kubeMasters {
				a.grant("", "sre", "Group:"+group, kubeRules("*", "*", "*"))
			}
			a.grant("shop", "everybody", kubeEverybod, kubeRules("get", "", "secrets"))
			a.put(kindKubeReview, kubeDenied(func(r *kubeReview) {
				if !own {
					r.Self, r.Groups = false, []string{kubeSignedIn}
				}
			}), "1")
			g, id := graphOf(t, a.c), kubeGroupID("prod", group)
			if got := related(g, alice, "member of", id) != ""; got == own {
				t.Errorf("%s, asked by herself %v: a member: %v", group, own, got)
			}
			if got := blockedBy(g, alice, "* on *.*", kubeAdminOf) != ""; got != own {
				t.Errorf("%s, asked by herself %v: blocked: %v", group, own, got)
			}
			if got := related(g, alice, bind, kubeAdminOf) != ""; got != own || !reaches(g, id, kubeAdminOf) {
				t.Errorf("%s, asked by herself %v: her other rights: %v, %q", group, own, got, edgeList(g))
			}
		}
	}
}

// What is open or denied for all objects hides nothing that is certain for one of them.
func TestKubeRightsForOneName(t *testing.T) {
	const alice, roles, bindings = "k8s:prod:user:alice", "clusterroles", "clusterrolebindings"
	rule := func(verb, resource string, names ...string) kubeRule {
		return kubeRules(verb, kubeRBAC, resource, names...)
	}
	answer := func(verb, resource, name string, allowed bool) kubeReview {
		return kubeReview{User: "alice", Self: true, Verb: verb, Group: kubeRBAC, Resource: resource, Name: name, Allowed: allowed}
	}
	open := func(verb, resource string) kubeReview { // she is not known to be in the group
		return kubeReview{User: "alice", Groups: []string{"corp:x"}, Verb: verb, Group: kubeRBAC, Resource: resource, Allowed: true}
	}
	for _, tt := range []struct {
		name      string
		rules     []kubeRule
		reviews   []kubeReview
		sure, any bool // a way to the administrator
	}{
		{"bind one role with one binding", []kubeRule{rule("bind", roles, "root"), rule("update", bindings, "to-root")}, nil, true, true},
		{"any binding is open", []kubeRule{rule("bind", roles, "root"), rule("update", bindings, "to-root")}, []kubeReview{open("update", bindings)}, true, true},
		{"a new binding is open", []kubeRule{rule("bind", roles, "root"), rule("update", bindings, "to-root")}, []kubeReview{open("create", bindings)}, true, true},
		{"any role is open", []kubeRule{rule("bind", roles, "root"), rule("update", bindings)}, []kubeReview{open("bind", roles)}, true, true},
		{"any role is denied, and one is allowed", []kubeRule{rule("bind", roles), rule("update", bindings)}, []kubeReview{answer("bind", roles, "", false), answer("bind", roles, "root", true)}, true, true},
		{"any role is denied", []kubeRule{rule("bind", roles), rule("update", bindings)}, []kubeReview{answer("bind", roles, "", false)}, false, false},
		{"the right for the one binding is open", []kubeRule{rule("bind", roles, "root")}, []kubeReview{open("update", bindings)}, false, true},
		{"change a role of her own", []kubeRule{rule("escalate", roles, "own"), rule("update", roles, "own")}, nil, true, true},
		{"any role to raise is open", []kubeRule{rule("escalate", roles, "own"), rule("update", roles, "own")}, []kubeReview{open("escalate", roles)}, true, true},
		{"any role to change is open", []kubeRule{rule("escalate", roles, "own"), rule("update", roles, "own")}, []kubeReview{open("update", roles)}, true, true},
		{"any role to change is denied, and one is allowed", []kubeRule{rule("escalate", roles), rule("update", roles)}, []kubeReview{answer("update", roles, "", false), answer("update", roles, "own", true)}, true, true},
		{"changes are denied, and new roles are not", []kubeRule{rule("escalate", roles), rule("update,create", roles)}, []kubeReview{answer("update", roles, "", false)}, false, true},
		{"changes are denied", []kubeRule{rule("escalate", roles), rule("update", roles)}, []kubeReview{answer("update", roles, "", false)}, false, false},
	} {
		a := kubeNew(t)
		a.grant("", "root", "ServiceAccount:shop/root", kubeRules("*", "*", "*"))
		a.grant("", "own", kubeAlice, tt.rules...)
		for i, r := range tt.reviews {
			a.put(kindKubeReview, r, fmt.Sprint(i))
		}
		g := graphOf(t, a.c)
		if sure, any := len(kubeSure(t, g, alice).Paths) > 0, reaches(g, alice, kubeAdminOf); sure != tt.sure || any != tt.any {
			t.Errorf("%s: certain %v, any %v: %q", tt.name, sure, any, edgeList(g))
		}
	}
	// The group may change a role that only one of its members has.
	a := kubeNew(t)
	a.put(kindKubeCluster, kubeCluster{User: "alice", Groups: []string{"corp:dev"}})
	a.grant("", "own", kubeAlice, kubeRules("get", "", "pods"))
	a.grant("", "change", "Group:corp:dev", rule("escalate", roles, "own"), rule("update", roles, "own"))
	if g := graphOf(t, a.c); len(kubeSure(t, g, alice).Paths) == 0 || reaches(g, "k8s:prod:group:corp:dev", kubeAdminOf) {
		t.Errorf("a role of her own, and the right of her group: %q", edgeList(g))
	}
}

// Somebody who is found only while the ways are made is in his groups too.
func TestKubeLateMember(t *testing.T) {
	a := kubeNew(t)
	a.grant("", "act", kubeAlice, kubeRules("impersonate", "", "users"), kubeRules("impersonate", "", "groups", kubeMasters))
	if g := graphOf(t, a.c); related(g, kubeGroupID("prod", kubeMasters), "member of", kubeGroupID("prod", kubeSignedIn)) == "" {
		t.Errorf("%q", edgeList(g))
	}
}

// Many answers for a member of many groups stay within the budget.
func TestKubeDeniedMany(t *testing.T) {
	const many = 300
	a, groups, names := kubeNew(t), make([]string, many), make([]string, many)
	for i := range many {
		groups[i], names[i] = fmt.Sprint("g", i), fmt.Sprint("n", i)
		a.put(kindKubeReview, kubeDenied(func(r *kubeReview) { r.Name = names[i] }), names[i])
	}
	a.put(kindKubeCluster, kubeCluster{User: "alice", Groups: groups})
	for i, group := range groups[:20] {
		a.grant("shop", names[i], "Group:"+group, kubeRules("get", "", "secrets", names...))
	}
	k := kubeOf(t, a.c)
	if used := a.c.lim.Work - k.work; k.work < 0 || used > 300_000_000 {
		t.Errorf("%d steps", used)
	}
}

// Who may only change what makes pods needs one that is there. The exports say where.
func TestKubeChangeMakers(t *testing.T) {
	const alice, change = "k8s:prod:user:alice", "create or change deployments"
	world := func(verbs string, more ...kubeRule) kubeAt {
		a := kubeNew(t)
		for _, space := range []string{"shop", "safe"} {
			a.put(kindKubeSpace, kubeSpace{}, space)
		}
		a.put(kindKubeWorkload, kubeWorkload{Kind: "Deployment", Name: "api", Account: "ci"}, "shop", "Deployment", "api")
		a.account("shop", "ci")
		a.grant("", "changer", kubeAlice, append(more, kubeRules(verbs, "apps", "deployments"))...)
		return a
	}
	for _, tt := range []struct {
		verbs, home string // home of the administrator
		sure, any   bool
	}{
		{"patch", "safe", false, true},
		{"update,patch", "safe", false, true},
		{"patch", "shop", true, true},
		{"create", "safe", true, true},
		{"create,patch", "safe", true, true},
		{"get", "shop", false, false},
	} {
		a := world(tt.verbs)
		a.put(kindKubeSpace, kubeSpace{Enforce: "restricted"}, "safe")
		a.put(kindKubeSpace, kubeSpace{Enforce: "restricted"}, "shop")
		a.account(tt.home, "root")
		a.grant("", "all", "ServiceAccount:"+tt.home+"/root", kubeRules("*", "*", "*"))
		g := graphOf(t, a.c)
		if sure, any := len(kubeSure(t, g, alice).Paths) > 0, reaches(g, alice, kubeAdminOf); sure != tt.sure || any != tt.any {
			t.Errorf("%s, administrator in %s: certain %v, any %v\n%s", tt.verbs, tt.home, sure, any, strings.Join(edgeList(g), "\n"))
		}
		if strings.HasPrefix(tt.verbs, "create") && related(g, alice, change, kubeClassID(kubeStart, "")) != "static_snapshot" {
			t.Errorf("%s is no single certain step", tt.verbs)
		}
	}

	// With an object in every namespace nothing is open.
	a := world("patch")
	for _, space := range []string{"safe", "default", kubeSystem} {
		a.put(kindKubeWorkload, kubeWorkload{Kind: "Deployment", Name: "api"}, space, "Deployment", "api")
	}
	if g := graphOf(t, a.c); related(g, alice, change, kubeClassID(kubeStart, "")) != "static_snapshot" {
		t.Errorf("everywhere: %q", edgeList(g))
	}
	// What is denied is said once.
	a = world("patch")
	a.put(kindKubeReview, kubeReview{User: "alice", Self: true, Verb: "patch", Group: "apps", Resource: "deployments", Space: "shop"}, "1")
	if g := graphOf(t, a.c); reaches(g, alice, kubeClassID(kubeStart, "shop")) || len(g.blocked) != 1 || g.nodes[g.blocked[0].to].id != kubeClassID(kubeStart, "") {
		t.Errorf("denied: %q, %v", edgeList(g), g.blocked)
	}
}

// An answer about patch is surer than a role with create and says nothing about it: create still
// needs no object in the namespace.
func TestKubeChangeMakersReviewed(t *testing.T) {
	for _, space := range []string{"", "safe"} { // where alice has create
		a := kubeNew(t)
		a.put(kindKubeSpace, kubeSpace{Enforce: "restricted"}, "shop")
		a.put(kindKubeSpace, kubeSpace{Enforce: "restricted"}, "safe")
		a.put(kindKubeWorkload, kubeWorkload{Kind: "Deployment", Name: "api", Account: "ci"}, "shop", "Deployment", "api")
		a.account("safe", "root")
		a.grant("", "all", "ServiceAccount:safe/root", kubeRules("*", "*", "*"))
		a.grant(space, "maker", kubeAlice, kubeRules("create", "apps", "deployments"))
		a.put(kindKubeReview, kubeReview{User: "alice", Verb: "patch", Group: "apps", Resource: "deployments", Allowed: true}, "1")
		if g := graphOf(t, a.c); len(kubeSure(t, g, "k8s:prod:user:alice").Paths) == 0 {
			t.Errorf("create in %q gives no certain way: %q", space, edgeList(g))
		}
		a.put(kindKubeReview, kubeReview{User: "alice", Self: true, Verb: "create", Group: "apps", Resource: "deployments", Space: space}, "2")
		if g := graphOf(t, a.c); len(kubeSure(t, g, "k8s:prod:user:alice").Paths) != 0 || !reaches(g, "k8s:prod:user:alice", kubeAdminOf) {
			t.Errorf("denied create in %q gives a certain way, or patch none: %q", space, edgeList(g))
		}
	}
}

// The same for the configurations of webhooks.
func TestKubeWebhooksReviewed(t *testing.T) {
	const alice, resource = "k8s:prod:user:alice", "mutatingwebhookconfigurations"
	review := kubeReview{User: "alice", Verb: "patch", Group: kubeAdmission, Resource: resource, Allowed: true}
	a := kubeNew(t)
	a.put(kindKubeReview, review, "1")
	if got := related(graphOf(t, a.c), alice, kubeMutate.name, kubeAdminOf); got != "conditional" {
		t.Errorf("patch alone: %q", got)
	}
	a.grant("", "hooks", kubeAlice, kubeRules("create", kubeAdmission, resource))
	if got := related(graphOf(t, a.c), alice, kubeMutate.name, kubeAdminOf); got != "static_snapshot" {
		t.Errorf("a role with create: %q", got)
	}
	review.Verb, review.Allowed = "create", false
	a.put(kindKubeReview, review, "2")
	if got := related(graphOf(t, a.c), alice, kubeMutate.name, kubeAdminOf); got != "conditional" {
		t.Errorf("create is denied: %q", got)
	}
}

// What else is needed has to be there in a namespace where the pods can be started.
func TestKubeChangeMakersPlace(t *testing.T) {
	const alice, sure, perhaps = "k8s:prod:user:alice", "static_snapshot", "conditional"
	nodes := kubeClassID(kubeNodes, "")
	volume := kubeRules("create", "", "persistentvolumes,persistentvolumeclaims")
	label := func(names ...string) kubeRule { return kubeRules("patch", "", "namespaces", names...) }
	patch, create := kubeRules("patch", "apps", "deployments"), kubeRules("create", "apps", "deployments")
	daemons := kubeRules("patch", "apps", "daemonsets")
	for _, tt := range []struct {
		name  string
		shop  string // level of the namespace with the Deployment; the DaemonSet is in ops, which has none
		rules []kubeRule
		kind  *kind
		want  string
	}{
		{"a volume where no pod runs as root", "restricted", []kubeRule{volume, patch}, &kubeVolumePath, perhaps},
		{"a volume where one can", "baseline", []kubeRule{volume, patch}, &kubeVolumePath, sure},
		{"a volume with the maker of another namespace", "restricted", []kubeRule{volume, patch, daemons}, &kubeVolumePath, sure},
		{"a volume with a maker for all", "restricted", []kubeRule{volume, create}, &kubeVolumePath, sure},
		{"the label of the namespace", "restricted", []kubeRule{label("shop"), patch}, &kubeRelabel, sure},
		{"the labels of all", "restricted", []kubeRule{label(), patch}, &kubeRelabel, sure},
		{"the label of a namespace without the object", "restricted", []kubeRule{label("safe"), patch}, &kubeRelabel, perhaps},
		{"the label of a namespace, with a maker for all", "restricted", []kubeRule{label("safe"), create}, &kubeRelabel, sure},
		{"a namespace that needs no label", "", []kubeRule{label(), patch}, &kubeRelabel, ""},
		{"labels that nobody needs", "restricted", []kubeRule{label(), create}, &kubeRelabel, ""},
	} {
		a := kubeNew(t)
		a.put(kindKubeSpace, kubeSpace{Enforce: tt.shop}, "shop")
		a.put(kindKubeSpace, kubeSpace{Enforce: "restricted"}, "safe")
		a.put(kindKubeSpace, kubeSpace{}, "ops")
		a.put(kindKubeWorkload, kubeWorkload{Kind: "Deployment", Name: "api"}, "shop", "Deployment", "api")
		a.put(kindKubeWorkload, kubeWorkload{Kind: "DaemonSet", Name: "log"}, "ops", "DaemonSet", "log")
		a.grant("", "r", kubeAlice, tt.rules...)
		if g := graphOf(t, a.c); related(g, alice, tt.kind.name, nodes) != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, related(g, alice, tt.kind.name, nodes), tt.want)
		}
	}
}

// TestKubeRights has one row for each right that leads somewhere, and the ones next to it
// that do not.
func TestKubeRights(t *testing.T) {
	const (
		rbac      = kubeRBAC
		sure      = "static_snapshot"
		perhaps   = "conditional"
		readName  = "get, list or watch secrets"
		fill      = "create secrets + get secrets"
		bindName  = "bind roles + change bindings"
		raise     = "escalate roles + change roles"
		groupName = "impersonate groups + impersonate users or serviceaccounts"
		cert      = "create certificatesigningrequests + approve signers"
		relabel   = "patch namespaces + create pods"
		volume    = "create persistentvolumes + persistentvolumeclaims + pods"
	)
	class := kubeClassID
	ci := kubeAccountID("prod", "shop", "ci")
	pod := kubeWorkloadID("prod", "shop", "Pod", "web")
	tests := []struct {
		name  string
		in    string
		rules []kubeRule
		kind  string
		to    string
		want  string
	}{
		{"everything in a namespace", "shop", []kubeRule{kubeRules("*", "*", "*")}, "* on *.*", class(kubeControl, "shop"), sure},
		{"read secrets", "shop", []kubeRule{kubeRules("list", "", "secrets")}, readName, class(kubeSecrets, "shop"), sure},
		{"watch secrets everywhere", "", []kubeRule{kubeRules("watch", "", "secrets")}, readName, class(kubeSecrets, ""), sure},
		{"read one secret with a token", "shop", []kubeRule{kubeRules("get", "", "secrets", "ci-token")}, readName, ci, sure},
		{"read one secret in all namespaces", "", []kubeRule{kubeRules("get", "", "secrets", "ci-token")}, readName, ci, sure},
		{"read another secret", "shop", []kubeRule{kubeRules("get", "", "secrets", "db")}, readName, ci, ""},
		{"delete secrets", "shop", []kubeRule{kubeRules("delete", "", "secrets")}, readName, class(kubeSecrets, "shop"), ""},
		{"patch secrets", "shop", []kubeRule{kubeRules("patch", "", "secrets")}, "patch secrets", class(kubeSecrets, "shop"), sure},
		{"patch one secret with a token", "shop", []kubeRule{kubeRules("patch", "", "secrets", "ci-token")}, "patch secrets", ci, sure},
		{"patch secrets and read them", "shop", []kubeRule{kubeRules("get,patch", "", "secrets")}, "patch secrets", class(kubeSecrets, "shop"), ""},
		{"update secrets", "shop", []kubeRule{kubeRules("update", "", "secrets")}, "patch secrets", class(kubeSecrets, "shop"), ""},
		{"create and patch secrets", "shop", []kubeRule{kubeRules("create,patch", "", "secrets")}, fill, class(kubeActing, "shop"), sure},
		{"create and read secrets", "shop", []kubeRule{kubeRules("create", "", "secrets"), kubeRules("get", "", "secrets")}, fill, class(kubeActing, "shop"), sure},
		{"create secrets only", "shop", []kubeRule{kubeRules("create", "", "secrets")}, fill, class(kubeActing, "shop"), ""},
		{"create secrets and read one", "shop", []kubeRule{kubeRules("create", "", "secrets"), kubeRules("get", "", "secrets", "db")}, fill, class(kubeActing, "shop"), ""},
		{"issue tokens", "shop", []kubeRule{kubeRules("create", "", "serviceaccounts/token")}, "create serviceaccounts/token", class(kubeAccounts, "shop"), sure},
		{"issue tokens of one", "shop", []kubeRule{kubeRules("create", "", "serviceaccounts/token", "ci")}, "create serviceaccounts/token", ci, sure},
		{"create accounts", "shop", []kubeRule{kubeRules("create", "", "serviceaccounts")}, "create serviceaccounts/token", class(kubeAccounts, "shop"), ""},
		{"create pods", "shop", []kubeRule{kubeRules("create", "", "pods")}, "create pods", class(kubeStart, "shop"), sure},
		{"create pods everywhere", "", []kubeRule{kubeRules("create", "", "pods")}, "create pods", class(kubeStart, ""), sure},
		{"create deployments", "shop", []kubeRule{kubeRules("create", "apps", "deployments")}, "create or change deployments", class(kubeStart, "shop"), sure},
		{"patch deployments that are there", "shop", []kubeRule{kubeRules("patch", "apps", "deployments")}, "create or change deployments", class(kubeStart, "shop"), sure},
		{"patch daemonsets that are not there", "shop", []kubeRule{kubeRules("patch", "apps", "daemonsets")}, "create or change daemonsets", class(kubeStart, "shop"), perhaps},
		{"patch one deployment", "shop", []kubeRule{kubeRules("patch", "apps", "deployments", "api")}, "create or change deployments", class(kubeStart, "shop"), sure},
		{"patch one that is not there", "shop", []kubeRule{kubeRules("patch", "apps", "deployments", "gone")}, "create or change deployments", class(kubeStart, "shop"), ""},
		{"scale", "shop", []kubeRule{kubeRules("patch", "apps", "deployments/scale")}, "create or change deployments", class(kubeStart, "shop"), ""},
		{"deployments of another group", "shop", []kubeRule{kubeRules("create", "", "deployments")}, "create or change deployments", class(kubeStart, "shop"), ""},
		{"cronjobs", "shop", []kubeRule{kubeRules("create", "batch", "cronjobs")}, "create or change cronjobs", class(kubeStart, "shop"), sure},
		{"create jobs", "shop", []kubeRule{kubeRules("create", "batch", "jobs")}, "create jobs", class(kubeStart, "shop"), sure},
		{"patch a job, whose template is fixed", "shop", []kubeRule{kubeRules("update,patch", "batch", "jobs")}, "create jobs", class(kubeStart, "shop"), ""},
		{"replication controllers", "shop", []kubeRule{kubeRules("create", "", "replicationcontrollers")}, "create or change replicationcontrollers", class(kubeStart, "shop"), sure},
		{"change pods", "shop", []kubeRule{kubeRules("patch", "", "pods")}, "update or patch pods", class(kubePods, "shop"), sure},
		{"change one pod", "shop", []kubeRule{kubeRules("update", "", "pods", "web")}, "update or patch pods", pod, sure},
		{"ephemeral containers", "shop", []kubeRule{kubeRules("patch", "", "pods/ephemeralcontainers")}, "update or patch pods/ephemeralcontainers", class(kubePods, "shop"), sure},
		{"exec", "shop", []kubeRule{kubeRules("create", "", "pods/exec")}, "create pods/exec", class(kubePods, "shop"), sure},
		{"exec in one pod", "shop", []kubeRule{kubeRules("create", "", "pods/exec", "web")}, "create pods/exec", pod, sure},
		{"exec in a pod that has ended", "shop", []kubeRule{kubeRules("create", "", "pods/exec", "ended")}, "create pods/exec", kubeWorkloadID("prod", "shop", "Pod", "ended"), ""},
		{"exec in a pod that is not there", "shop", []kubeRule{kubeRules("create", "", "pods/exec", "gone")}, "create pods/exec", kubeWorkloadID("prod", "shop", "Pod", "gone"), ""},
		{"exec with get", "shop", []kubeRule{kubeRules("get", "", "pods/exec")}, "create pods/exec", class(kubePods, "shop"), perhaps},
		{"attach", "shop", []kubeRule{kubeRules("create", "", "pods/attach")}, "create pods/attach", class(kubePods, "shop"), sure},
		{"read pods", "shop", []kubeRule{kubeRules("get,list,watch", "", "pods")}, "create pods/exec", class(kubePods, "shop"), ""},
		{"kubelet with get", "", []kubeRule{kubeRules("get", "", "nodes/proxy")}, "get or create nodes/proxy", class(kubeNodes, ""), sure},
		{"kubelet of one node", "", []kubeRule{kubeRules("get", "", "nodes/proxy", "n1")}, "get or create nodes/proxy", kubeNodeID("prod", "n1"), sure},
		{"kubelet through a namespace", "shop", []kubeRule{kubeRules("get", "", "nodes/proxy")}, "get or create nodes/proxy", class(kubeNodes, ""), ""},
		{"metrics of nodes", "", []kubeRule{kubeRules("get", "", "nodes/metrics,nodes")}, "get or create nodes/proxy", class(kubeNodes, ""), ""},
		{"volumes with pods", "", []kubeRule{kubeRules("create", "", "persistentvolumes,persistentvolumeclaims,pods")}, volume, class(kubeNodes, ""), sure},
		{"volumes with one name of a pod", "", []kubeRule{kubeRules("create", "", "persistentvolumes,persistentvolumeclaims"), kubeRules("create", "", "pods", "x")}, volume, class(kubeNodes, ""), ""},
		{"volumes with a daemonset that is not there", "", []kubeRule{kubeRules("create", "", "persistentvolumes,persistentvolumeclaims"), kubeRules("patch", "apps", "daemonsets")}, volume, class(kubeNodes, ""), perhaps},
		{"volumes with the surer maker", "", []kubeRule{kubeRules("create", "", "persistentvolumes,persistentvolumeclaims"), kubeRules("patch", "apps", "statefulsets"), kubeRules("create", "batch", "jobs")}, volume, class(kubeNodes, ""), sure},
		{"volumes without pods", "", []kubeRule{kubeRules("create", "", "persistentvolumes,persistentvolumeclaims")}, volume, class(kubeNodes, ""), ""},
		{"volumes without claims", "", []kubeRule{kubeRules("create", "", "persistentvolumes,pods")}, volume, class(kubeNodes, ""), ""},
		{"act as accounts", "shop", []kubeRule{kubeRules("impersonate", "", "serviceaccounts")}, "impersonate serviceaccounts", class(kubeActing, "shop"), sure},
		{"act as one account", "shop", []kubeRule{kubeRules("impersonate", "", "serviceaccounts", "ci")}, "impersonate serviceaccounts", ci, sure},
		{"act as users", "", []kubeRule{kubeRules("impersonate", "", "users")}, "impersonate users", class(kubeUsers, ""), sure},
		{"act as one user", "", []kubeRule{kubeRules("impersonate", "", "users", "root")}, "impersonate users", "k8s:prod:user:root", sure},
		{"act as users through a namespace", "shop", []kubeRule{kubeRules("impersonate", "", "users")}, "impersonate users", class(kubeUsers, ""), ""},
		{"act as groups and users", "", []kubeRule{kubeRules("impersonate", "", "users,groups")}, groupName, kubeAdminOf, sure},
		{"act as groups only", "", []kubeRule{kubeRules("impersonate", "", "groups")}, groupName, kubeAdminOf, ""},
		{"act as another group", "", []kubeRule{kubeRules("impersonate", "", "users"), kubeRules("impersonate", "", "groups", "corp:dba")}, groupName, "k8s:prod:group:corp:dba", sure},
		{"act as another group is not administrator", "", []kubeRule{kubeRules("impersonate", "", "users"), kubeRules("impersonate", "", "groups", "corp:dba")}, groupName, kubeAdminOf, ""},
		{"act as system:masters", "", []kubeRule{kubeRules("impersonate", "", "users"), kubeRules("impersonate", "", "groups", kubeMasters)}, groupName, "k8s:prod:group:system:masters", sure},
		{"narrow impersonation", "", []kubeRule{kubeRules("impersonate:user-info", "authentication.k8s.io", "users,groups")}, groupName, kubeAdminOf, ""},
		{"escalate and update", "", []kubeRule{kubeRules("escalate,update", rbac, "clusterroles")}, raise, kubeAdminOf, sure},
		{"escalate its own role", "", []kubeRule{kubeRules("escalate,patch", rbac, "clusterroles", "r")}, raise, kubeAdminOf, sure},
		{"escalate the role of others", "", []kubeRule{kubeRules("escalate,patch", rbac, "clusterroles", "other")}, raise, kubeAdminOf, ""},
		{"escalate one and patch another", "", []kubeRule{kubeRules("escalate", rbac, "clusterroles", "r"), kubeRules("patch", rbac, "clusterroles", "x")}, raise, kubeAdminOf, ""},
		{"escalate one and patch all", "", []kubeRule{kubeRules("escalate", rbac, "clusterroles", "r"), kubeRules("patch", rbac, "clusterroles")}, raise, kubeAdminOf, sure},
		{"escalate all and patch one", "", []kubeRule{kubeRules("escalate", rbac, "clusterroles"), kubeRules("patch", rbac, "clusterroles", "r")}, raise, kubeAdminOf, sure},
		{"escalate and create", "", []kubeRule{kubeRules("escalate,create", rbac, "clusterroles")}, raise, kubeAdminOf, perhaps},
		{"escalate only", "", []kubeRule{kubeRules("escalate", rbac, "clusterroles")}, raise, kubeAdminOf, ""},
		{"update roles without escalate", "", []kubeRule{kubeRules("create,update,patch", rbac, "clusterroles,clusterrolebindings")}, raise, kubeAdminOf, ""},
		{"escalate in a namespace", "shop", []kubeRule{kubeRules("escalate,update", rbac, "roles")}, raise, class(kubeControl, "shop"), perhaps},
		{"escalate cluster roles through a namespace", "shop", []kubeRule{kubeRules("escalate,update", rbac, "clusterroles")}, raise, kubeAdminOf, ""},
		{"bind anything", "", []kubeRule{kubeRules("bind", rbac, "clusterroles"), kubeRules("create", rbac, "clusterrolebindings")}, bindName, kubeAdminOf, sure},
		{"bind without a binding", "", []kubeRule{kubeRules("bind", rbac, "clusterroles")}, bindName, kubeAdminOf, ""},
		{"bindings without bind", "", []kubeRule{kubeRules("create,update,patch", rbac, "clusterrolebindings,rolebindings")}, bindName, kubeAdminOf, ""},
		{"bind one role", "", []kubeRule{kubeRules("bind", rbac, "clusterroles", "other"), kubeRules("create", rbac, "clusterrolebindings")}, bindName, "k8s:prod:role:/other:", sure},
		{"bind one role is not administrator", "", []kubeRule{kubeRules("bind", rbac, "clusterroles", "other"), kubeRules("create", rbac, "clusterrolebindings")}, bindName, kubeAdminOf, ""},
		{"bind one role in a namespace", "shop", []kubeRule{kubeRules("bind", rbac, "clusterroles", "other"), kubeRules("create", rbac, "rolebindings")}, bindName, "k8s:prod:role:/other:shop", sure},
		{"bind one role in every namespace", "", []kubeRule{kubeRules("bind", rbac, "clusterroles", "other"), kubeRules("create", rbac, "rolebindings")}, bindName, "k8s:prod:role:/other:shop", sure},
		{"bind any cluster role in a namespace", "shop", []kubeRule{kubeRules("bind", rbac, "clusterroles"), kubeRules("create", rbac, "rolebindings")}, bindName, class(kubeControl, "shop"), sure},
		{"bind the roles of a namespace", "shop", []kubeRule{kubeRules("bind", rbac, "roles"), kubeRules("create", rbac, "rolebindings")}, bindName, class(kubeRoles, "shop"), sure},
		{"bind a role that is not there", "", []kubeRule{kubeRules("bind", rbac, "clusterroles", "gone"), kubeRules("create", rbac, "clusterrolebindings")}, bindName, "k8s:prod:role:/gone:", ""},
		{"bind by changing", "", []kubeRule{kubeRules("bind", rbac, "clusterroles"), kubeRules("patch", rbac, "clusterrolebindings")}, bindName, kubeAdminOf, perhaps},
		{"bind by changing one binding", "", []kubeRule{kubeRules("bind", rbac, "clusterroles"), kubeRules("patch", rbac, "clusterrolebindings", "to-other")}, bindName, "k8s:prod:role:/other:", sure},
		{"bind another role than the binding has", "", []kubeRule{kubeRules("bind", rbac, "clusterroles", "r"), kubeRules("patch", rbac, "clusterrolebindings", "to-other")}, bindName, "k8s:prod:role:/other:", ""},
		{"certificates", "", []kubeRule{kubeRules("create", kubeCerts, "certificatesigningrequests"), kubeRules("update", kubeCerts, "certificatesigningrequests/approval"), kubeRules("approve", kubeCerts, "signers")}, cert, class(kubeNames, ""), sure},
		{"certificates of the client signer", "", []kubeRule{kubeRules("create", kubeCerts, "certificatesigningrequests"), kubeRules("update", kubeCerts, "certificatesigningrequests/approval"), kubeRules("approve", kubeCerts, "signers", "kubernetes.io/kube-apiserver-client")}, cert, class(kubeNames, ""), sure},
		{"certificates of another signer", "", []kubeRule{kubeRules("create", kubeCerts, "certificatesigningrequests"), kubeRules("update", kubeCerts, "certificatesigningrequests/approval"), kubeRules("approve", kubeCerts, "signers", "corp.example/web")}, cert, class(kubeNames, ""), ""},
		{"certificates without approval", "", []kubeRule{kubeRules("create", kubeCerts, "certificatesigningrequests"), kubeRules("approve", kubeCerts, "signers")}, cert, class(kubeNames, ""), ""},
		{"mutating webhook", "", []kubeRule{kubeRules("create", kubeAdmission, "mutatingwebhookconfigurations")}, "change mutatingwebhookconfigurations", kubeAdminOf, sure},
		{"mutating webhook that may not be there", "", []kubeRule{kubeRules("patch", kubeAdmission, "mutatingwebhookconfigurations", "x")}, "change mutatingwebhookconfigurations", kubeAdminOf, perhaps},
		{"validating webhook", "", []kubeRule{kubeRules("create", kubeAdmission, "validatingwebhookconfigurations")}, "change validatingwebhookconfigurations", kubeAdminOf, perhaps},
		{"read webhooks", "", []kubeRule{kubeRules("get,list", kubeAdmission, "mutatingwebhookconfigurations")}, "change mutatingwebhookconfigurations", kubeAdminOf, ""},
		{"mutating policy", "", []kubeRule{kubeRules("create", kubeAdmission, "mutatingadmissionpolicies,mutatingadmissionpolicybindings")}, "change mutatingadmissionpolicies and their bindings", kubeAdminOf, perhaps},
		{"mutating policy without a binding", "", []kubeRule{kubeRules("create", kubeAdmission, "mutatingadmissionpolicies")}, "change mutatingadmissionpolicies and their bindings", kubeAdminOf, ""},
		{"labels of a limited namespace", "safe", []kubeRule{kubeRules("patch", "", "namespaces"), kubeRules("create", "", "pods")}, relabel, class(kubeNodes, ""), sure},
		{"labels of one limited namespace", "", []kubeRule{kubeRules("patch", "", "namespaces", "safe"), kubeRules("create", "", "pods")}, relabel, class(kubeNodes, ""), sure},
		{"labels of one namespace without a limit", "", []kubeRule{kubeRules("patch", "", "namespaces", "shop"), kubeRules("create", "", "pods")}, relabel, class(kubeNodes, ""), ""},
		{"labels without pods", "safe", []kubeRule{kubeRules("patch", "", "namespaces")}, relabel, class(kubeNodes, ""), ""},
		{"labels of a namespace without a limit", "shop", []kubeRule{kubeRules("patch", "", "namespaces"), kubeRules("create", "", "pods")}, relabel, class(kubeNodes, ""), ""},
		{"aws-auth without EKS", "kube-system", []kubeRule{kubeRules("update", "", "configmaps")}, "change configmaps in kube-system", kubeAdminOf, ""},
		{"ports, policies and quotas", "", []kubeRule{kubeRules("create", "", "pods/portforward,pods/proxy,services/proxy"), kubeRules("delete", "networking.k8s.io", "networkpolicies")}, "create pods/exec", class(kubePods, ""), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := kubeNew(t)
			a.account("shop", "ci")
			a.put(kindKubeSecret, kubeSecret{Account: "ci"}, "shop", "ci-token")
			a.put(kindKubeSecret, kubeSecret{}, "shop", "db")
			a.put(kindKubeSpace, kubeSpace{Enforce: "restricted"}, "safe")
			a.put(kindKubeNode, kubeNode{}, "n1")
			a.put(kindKubeWorkload, kubeWorkload{Kind: "Pod", Name: "web", Account: "ci", Live: true}, "shop", "Pod", "web")
			a.put(kindKubeWorkload, kubeWorkload{Kind: "Pod", Name: "ended", Account: "ci", Live: true, Done: true}, "shop", "Pod", "ended")
			a.put(kindKubeWorkload, kubeWorkload{Kind: "Deployment", Name: "api", Account: "ci"}, "shop", "Deployment", "api")
			a.grant("", "other", "User:root", kubeRules("list", "", "secrets"))
			a.grant("shop", "dba", "Group:corp:dba", kubeRules("list", "", "secrets"))
			a.grant(tt.in, "r", kubeAlice, tt.rules...)
			g := graphOf(t, a.c)
			if got := related(g, "k8s:prod:user:alice", tt.kind, tt.to); got != tt.want {
				t.Errorf("%q, want %q\n%s", got, tt.want, strings.Join(edgeList(g), "\n"))
			}
		})
	}
}

// Where a role is bound decides what it helps to change it.
func TestKubeOwnRole(t *testing.T) {
	const raise = "escalate roles + change roles"
	a := kubeNew(t)
	a.grant("", "editor", kubeAlice, kubeRules("escalate,patch", kubeRBAC, "roles"))
	a.put(kindKubeRole, kubeRole{}, "shop", "own")
	a.put(kindKubeBinding, kubeBinding{Role: "own", OfSpace: true, Subjects: []kubeSubject{kubeWho(kubeAlice)}}, "shop", "own")
	a.put(kindKubeBinding, kubeBinding{Role: "editor", Subjects: []kubeSubject{kubeWho("User:bob")}}, "ops", "bob")
	g := graphOf(t, a.c)
	if related(g, "k8s:prod:user:alice", raise, kubeClassID(kubeControl, "shop")) != "static_snapshot" || related(g, "k8s:prod:user:alice", raise, kubeClassID(kubeControl, "")) != "conditional" {
		t.Errorf("her own role: %v", edgeList(g))
	}
	if related(g, "k8s:prod:user:bob", raise, kubeClassID(kubeControl, "ops")) != "conditional" {
		t.Errorf("no role of his own: %v", edgeList(g))
	}
}

// Acting as a group needs somebody to act as: one that the API server denies does not count
// when there is another.
func TestKubeActGroup(t *testing.T) {
	const name = "impersonate groups + impersonate users or serviceaccounts"
	a := kubeNew(t)
	a.grant("", "act", kubeAlice, kubeRules("impersonate", "", "users,groups"))
	a.put(kindKubeReview, kubeReview{User: "alice", Verb: "impersonate", Resource: "users"}, "1")
	if g := graphOf(t, a.c); related(g, "k8s:prod:user:alice", name, kubeAdminOf) != "" || blockedBy(g, "k8s:prod:user:alice", name, kubeAdminOf) == "" {
		t.Errorf("nobody to act as: %v", edgeList(g))
	}
	a.grant("shop", "robot", kubeAlice, kubeRules("impersonate", "", "serviceaccounts", "ci"))
	if g := graphOf(t, a.c); related(g, "k8s:prod:user:alice", name, kubeAdminOf) != "static_snapshot" {
		t.Errorf("a service account to act as: %v", edgeList(g))
	}
}

// Who may add a container to a running pod can have its node too, unless Pod Security or the pod
// itself forbids it.
func TestKubeDebugNode(t *testing.T) {
	const name = "update or patch pods/ephemeralcontainers without isolation"
	pod := func(change func(*kubeWorkload)) kubeWorkload {
		w := kubeWorkload{Kind: "Pod", Name: "web", Live: true, Node: "n1"}
		change(&w)
		return w
	}
	for _, tt := range []struct {
		name, level string
		w           kubeWorkload
		want        bool
	}{
		{"no level", "", pod(func(*kubeWorkload) {}), true},
		{"a level", "baseline", pod(func(*kubeWorkload) {}), false},
		{"a user namespace", "", pod(func(w *kubeWorkload) { w.UserSpace = true }), false},
		{"a pod of a file on a node", "", pod(func(w *kubeWorkload) { w.Owner = "Node/n1" }), false},
		{"a pod that has ended", "", pod(func(w *kubeWorkload) { w.Done = true }), false},
		{"a pod that waits for a node", "", pod(func(w *kubeWorkload) { w.Node = "" }), false},
	} {
		for _, names := range [][]string{nil, {"web"}} {
			a := kubeNew(t)
			a.put(kindKubeSpace, kubeSpace{Enforce: tt.level}, "shop")
			a.put(kindKubeNode, kubeNode{}, "n1")
			a.put(kindKubeNode, kubeNode{}, "n2")
			a.workload(tt.w)
			a.grant("shop", "r", kubeAlice, kubeRules("patch", "", "pods/ephemeralcontainers", names...))
			g := graphOf(t, a.c)
			if got := reaches(g, "k8s:prod:user:alice", kubeNodeID("prod", "n1")); got != tt.want {
				t.Errorf("%s, names %q: %v\n%s", tt.name, names, got, strings.Join(edgeList(g), "\n"))
			}
			if reaches(g, "k8s:prod:user:alice", kubeNodeID("prod", "n2")) {
				t.Errorf("%s: a node without such a pod", tt.name)
			}
		}
	}
	a := kubeNew(t)
	a.put(kindKubeCluster, kubeCluster{Admission: true})
	a.workload(pod(func(*kubeWorkload) {}))
	a.grant("", "r", kubeAlice, kubeRules("patch", "", "pods/ephemeralcontainers"))
	if g := graphOf(t, a.c); related(g, "k8s:prod:user:alice", name, kubeClassID(kubePlaces, "")) != "conditional" || !reaches(g, kubeClassID(kubePlaces, ""), kubeNodeID("prod", "n1")) {
		t.Errorf("with admission policies: %v", edgeList(g))
	}
}

// A binding can be older than the service account that it names. That is no way as long as
// nobody makes the account again.
func TestKubeMissingAccount(t *testing.T) {
	a := kubeNew(t)
	a.account("shop", "ci")
	a.grant("", "all", "ServiceAccount:shop/gone", kubeRules("*", "*", "*"))
	a.grant("", "more", "ServiceAccount:shop/default", kubeRules("list", "", "pods"))
	a.grant("shop", "issue", kubeAlice, kubeRules("create", "", "serviceaccounts/token", "gone"))
	class, gone := kubeClassID(kubeAccounts, "shop"), kubeAccountID("prod", "shop", "gone")
	g := graphOf(t, a.c)
	for name, want := range map[string]string{"gone": "conditional", "ci": "static_snapshot", "default": "static_snapshot"} {
		if got := related(g, class, "includes", kubeAccountID("prod", "shop", name)); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if got := related(g, "k8s:prod:user:alice", "create serviceaccounts/token", gone); got != "conditional" {
		t.Errorf("a token of it: %q", got)
	}
	// Exports without service accounts do not say that it is missing.
	a.put(kindKubeCluster, kubeCluster{Seen: []string{"ClusterRole"}})
	if got := related(graphOf(t, a.c), class, "includes", gone); got != "static_snapshot" {
		t.Errorf("not exported: %q", got)
	}
}

func TestKubeVersions(t *testing.T) {
	exec := func(version string) string {
		a := kubeNew(t)
		a.put(kindKubeNode, kubeNode{Kubelet: version}, "n1")
		a.grant("shop", "r", kubeAlice, kubeRules("get", "", "pods/exec"))
		return related(graphOf(t, a.c), "k8s:prod:user:alice", "create pods/exec", kubeClassID(kubePods, "shop"))
	}
	for version, want := range map[string]string{
		"": "conditional", "v1.34.2": "conditional", "v1.35.0": "", "v1.38.0-gke.100": "", "v2.1": "conditional", "v1.x": "conditional", "bad": "conditional",
	} {
		if got := exec(version); got != want {
			t.Errorf("%q: %q, want %q", version, got, want)
		}
	}
}

func TestKubeAwsAuth(t *testing.T) {
	const name = "change configmaps in kube-system"
	for _, tt := range []struct {
		in, object, want string
	}{{"kube-system", "aws-auth", "conditional"}, {"", "", "conditional"}, {"kube-system", "other", ""}, {"shop", "", ""}} {
		a := kubeNew(t)
		rule := kubeRules("patch", "", "configmaps")
		if tt.object != "" {
			rule.Names = []string{tt.object}
		}
		a.grant(tt.in, "r", kubeAlice, rule)
		a.put(kindKubeNode, kubeNode{Provider: "aws:///eu-test-1a/i-0123456789abcdef0"}, "n1")
		if got := related(graphOf(t, a.c), "k8s:prod:user:alice", name, kubeAdminOf); got != tt.want {
			t.Errorf("%+v: %q", tt, got)
		}
	}
	// The principals of the ConfigMap are there for the ways from the account.
	a := kubeNew(t)
	a.put(kindKubeCluster, kubeCluster{Mappings: []kubeMapped{{Principal: "arn:aws:iam::111122223333:role/ops", User: "ops", Groups: []string{kubeMasters, "corp:ops"}}}})
	a.grant("kube-system", "all", "User:local", kubeRules("*", "*", "*"))
	g := graphOf(t, a.c)
	masters := g.index["k8s:prod:group:system:masters"]
	if !g.nodes[masters].target || g.index["k8s:prod:user:ops"] == 0 || g.index["k8s:prod:group:corp:ops"] == 0 {
		t.Errorf("the mapped principals are missing: %v", slices.Sorted(maps.Keys(g.index)))
	}
	if got := related(g, kubeClassID(kubeControl, "kube-system"), name, kubeAdminOf); got != "conditional" {
		t.Errorf("control of kube-system: %q", got)
	}
}

// With several clusters, the names of what is weak say in which one it is.
func TestKubeExposuresOfTwoClusters(t *testing.T) {
	const pod = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a","namespace":"shop"},"spec":{"containers":[{"name":"main","securityContext":{"privileged":true}}]},"status":{"phase":"Running"}}`
	one := export{Origin{Cluster: "one"}, pod}
	two := export{Origin{Cluster: "two"}, pod}
	if got := bridgeExposed(graphOf(t, collect(t, one)), &kubeOpenPods); got != "shop/a" {
		t.Errorf("one cluster: %q", got)
	}
	if got := bridgeExposed(graphOf(t, collect(t, one, two)), &kubeOpenPods); got != "shop/a of one | shop/a of two" {
		t.Errorf("two clusters: %q", got)
	}
}

func TestKubeAdministrators(t *testing.T) {
	a := kubeNew(t)
	all := kubeRules("*", "*", "*")
	a.put(kindKubeRole, kubeRole{Rules: []kubeRule{all}}, "", "cluster-admin")
	a.put(kindKubeBinding, kubeBinding{Role: "cluster-admin", Shipped: true, Subjects: []kubeSubject{{Kind: "Group", Name: kubeMasters}}}, "", "cluster-admin")
	a.put(kindKubeBinding, kubeBinding{Role: "cluster-admin", Subjects: []kubeSubject{
		kubeWho(kubeAlice), kubeWho(kubeCI), {Kind: "Group", Name: "corp:sre"}, {Kind: "Group", Name: "system:serviceaccounts:tools"},
	}}, "", "wide")
	a.put(kindKubeBinding, kubeBinding{Role: "cluster-admin", Subjects: []kubeSubject{{Kind: "Group", Name: kubeSignedIn}, {Kind: "User", Name: "system:anonymous"}}}, "", "worst")
	a.account("tools", "x")
	g := graphOf(t, a.c)
	for id, want := range map[string]bool{
		"k8s:prod:user:alice": true, kubeAccountID("prod", "build", "ci"): true, "k8s:prod:group:corp:sre": true, "k8s:prod:group:system:masters": true, kubeAdminOf: true,
		"k8s:prod:group:system:authenticated": false, "k8s:prod:group:system:serviceaccounts:tools": false, "k8s:prod:user:system:anonymous": false,
	} {
		if n := g.nodes[g.index[id]]; n.id != id || n.target != want {
			t.Errorf("%s is a target: %v", id, n.target)
		}
	}
	for _, from := range []string{"k8s:prod:group:system:authenticated", "k8s:prod:group:system:serviceaccounts:tools", "k8s:prod:user:system:anonymous"} {
		if related(g, from, "* on *.*", kubeAdminOf) != "static_snapshot" {
			t.Errorf("%s has no edge to the control", from)
		}
	}
	if g.nodes[g.index["k8s:prod:user:system:anonymous"]].start != startPublic || g.nodes[g.index["k8s:prod:group:system:serviceaccounts:tools"]].start != startNone {
		t.Error("the starts are wrong")
	}
	// The ways between a cluster and a cloud go over the control of the cluster.
	edges := edgeList(g)
	for _, want := range []string{
		"k8s:prod:user:alice [administrator of the cluster] " + kubeAdminOf + " (static_snapshot): ClusterRoleBinding wide to ClusterRole cluster-admin",
		"k8s:prod:group:system:masters [administrator of the cluster] " + kubeAdminOf + " (static_snapshot): Kubernetes gives this group every right",
		kubeAdminOf + " [administrator of the cluster] " + kubeClassID(kubeAccounts, "") + " (static_snapshot): ",
		kubeAdminOf + " [administrator of the cluster] " + kubeClassID(kubeNodes, "") + " (static_snapshot): ",
	} {
		if !slices.Contains(edges, want) {
			t.Errorf("missing: %s", want)
		}
	}
	if !reaches(g, kubeAdminOf, kubeAccountID("prod", "tools", "x")) {
		t.Error("the administrator does not control the service accounts")
	}
	if g.nodes[g.index["k8s:prod:group:system:masters"]].start != startNone {
		t.Error("what Kubernetes ships is a start")
	}
	exposed := kubeExposed(g)
	if exposed[kubeAdmins.title] != 3 || exposed[kubeBroad.title] != 2 {
		t.Errorf("exposures: %v", exposed)
	}
}

func kubeExposed(g *Graph) map[string]int {
	out := map[string]int{}
	for _, x := range g.exposed {
		out[x.title] = x.count
	}
	return out
}

func TestKubePortForward(t *testing.T) {
	a := kubeNew(t)
	forward := kubeRules("create", "", "pods/portforward")
	a.grant("", "all", "User:alice", forward)
	a.grant("shop", "all", "User:alice", forward) // nothing new
	a.grant("shop", "dev", "Group:dev", forward)
	a.grant("shop", "web", kubeCI, kubeRule{Verbs: []string{"create"}, Groups: []string{""}, Resources: []string{"pods/portforward"}, Names: []string{"web"}})
	a.grant("shop", "read", "User:bob", kubeRules("get,list", "", "pods,pods/portforward"))
	a.put(kindKubeRole, kubeRole{Rules: []kubeRule{forward}}, "", "system:node")
	a.put(kindKubeBinding, kubeBinding{Role: "system:node", Shipped: true, Subjects: []kubeSubject{{Kind: "User", Name: "system:kube-scheduler"}}}, "", "shipped")
	// A role that somebody may bind is no principal.
	a.put(kindKubeRole, kubeRole{Rules: []kubeRule{forward}}, "", "forwarder")
	a.grant("", "binder", "User:bob", kubeRules("bind", kubeRBAC, "clusterroles", "forwarder"), kubeRules("create", kubeRBAC, "clusterrolebindings"))
	g := graphOf(t, a.c)
	if !reaches(g, "k8s:prod:user:bob", "k8s:prod:role:/forwarder:") {
		t.Fatal("the role is not looked at")
	}
	var names []string
	for _, x := range g.exposed {
		if x.exposure == &kubeForward {
			names = slices.Sorted(slices.Values(x.names))
		}
	}
	if got := strings.Join(names, "; "); got != "alice; build/ci in shop; dev in shop" {
		t.Error(got)
	}
	if reaches(g, "k8s:prod:user:alice", kubeClassID(kubePods, "")) {
		t.Error("a forwarded port is a step to the pods")
	}
}

// What Kubernetes ships is no finding, but a label alone does not make something shipped.
func TestKubeShipped(t *testing.T) {
	a := kubeNew(t)
	bind := func(role, name string, subjects ...kubeSubject) {
		a.put(kindKubeRole, kubeRole{Rules: []kubeRule{kubeRules("*", "", "secrets,serviceaccounts/token")}}, "", role)
		a.put(kindKubeBinding, kubeBinding{Role: role, Shipped: true, Subjects: subjects}, "", name)
	}
	bind("system:kube-controller-manager", "a", kubeSubject{Kind: "User", Name: "system:kube-controller-manager"})
	bind("system:controller:x", "b", kubeSubject{Kind: "ServiceAccount", Space: "kube-system", Name: "x"})
	bind("fake", "c", kubeWho(kubeAlice), kubeWho(kubeCI))
	bind("system:discovery", "d", kubeSubject{Kind: "Group", Name: kubeSignedIn}, kubeSubject{Kind: "Group", Name: kubeRobots})
	a.put(kindKubeBinding, kubeBinding{Role: "gone", Subjects: []kubeSubject{kubeWho(kubeAlice), {Kind: "Robot", Name: "r"}, {Kind: "User"}}}, "", "e")
	for _, role := range []string{"view", "system:node-proxier"} { // not exported, but every cluster has them
		a.put(kindKubeBinding, kubeBinding{Role: role, Subjects: []kubeSubject{kubeWho(kubeAlice)}}, "", "to-"+role)
	}
	g := graphOf(t, a.c)
	for id, want := range map[string]start{
		"k8s:prod:user:system:kube-controller-manager": startNone, kubeAccountID("prod", "kube-system", "x"): startNone,
		"k8s:prod:user:alice": startPerson, kubeAccountID("prod", "build", "ci"): startRobot,
	} {
		if n := g.nodes[g.index[id]]; n.id != id || n.start != want {
			t.Errorf("%s starts as %d, want %d", id, n.start, want)
		}
	}
	if got := kubeExposed(g); got[kubeBroad.title] != 1 || got[kubeDangling.title] != 1 {
		t.Errorf("exposures: %v", got)
	}
	// The label does not hide a role that everybody has, nor a service account behind a user name.
	for _, who := range []kubeSubject{{Kind: "Group", Name: kubeSignedIn}, {Kind: "User", Name: "system:anonymous"}, {Kind: "User", Name: "system:serviceaccount:build:x"}} {
		a := kubeNew(t)
		a.put(kindKubeBinding, kubeBinding{Role: "cluster-admin", Shipped: true, Subjects: []kubeSubject{who}}, "", "cluster-admin")
		k := kubeOf(t, a.c)
		if p := k.user(who.Name); who.Kind == "User" && k.nodes[p.node].start == startNone || who.Kind == "Group" && k.nodes[k.group(who.Name).node].start == startNone {
			t.Errorf("%s is hidden", who.Name)
		}
	}
	a.put(kindKubeCluster, kubeCluster{Spaces: []string{"shop"}, Admission: true, Networks: true})
	a.put(kindKubeRole, kubeRole{Rules: []kubeRule{kubeRules("impersonate:user-info", "authentication.k8s.io", "users")}}, "", "narrow")
	g = graphOf(t, a.c)
	if got := kubeExposed(g); got[kubeDangling.title] != 0 {
		t.Error("a role that was not exported is said to be missing")
	}
	if want := len(kubeGaps) + 6; len(g.notes) != want {
		t.Errorf("%d notes, want %d: %q", len(g.notes), want, g.notes)
	}
}

// Rights in the whole cluster are not repeated for each namespace, rights of a group not for
// each member, and two rights count only on one principal.
func TestKubeCombinations(t *testing.T) {
	const fill = "create secrets + get secrets"
	ci := kubeAccountID("prod", "build", "ci")
	a := kubeNew(t)
	a.account("build", "ci")
	a.grant("", "maker", kubeCI, kubeRules("create", "", "secrets"))
	a.grant("shop", "reader", "Group:system:serviceaccounts:build", kubeRules("get", "", "secrets"))
	a.grant("ops", "other", "ServiceAccount:build/other", kubeRules("get", "", "secrets"))
	g := graphOf(t, a.c)
	if related(g, ci, fill, kubeClassID(kubeActing, "shop")) != "static_snapshot" {
		t.Errorf("a right of its own and one of its group: %v", edgeList(g))
	}
	if related(g, ci, fill, kubeClassID(kubeActing, "ops")) != "" || related(g, ci, "get, list or watch secrets", kubeClassID(kubeSecrets, "shop")) != "" {
		t.Error("rights of others count")
	}

	a = kubeNew(t)
	a.grant("", "wide", kubeAlice, kubeRules("create", "", "pods"))
	a.grant("shop", "narrow", kubeAlice, kubeRules("create", "", "pods"))
	g = graphOf(t, a.c)
	if related(g, "k8s:prod:user:alice", "create pods", kubeClassID(kubeStart, "")) == "" || related(g, "k8s:prod:user:alice", "create pods", kubeClassID(kubeStart, "shop")) != "" {
		t.Errorf("the same right twice: %v", edgeList(g))
	}

	// Acting as a user does not give the groups that he has at the identity provider.
	a = kubeNew(t)
	a.put(kindKubeCluster, kubeCluster{User: "bob", Groups: []string{"corp:sre"}})
	a.grant("", "sre", "Group:corp:sre", kubeRules("*", "*", "*"))
	a.grant("", "act", kubeAlice, kubeRules("impersonate", "", "users"))
	g = graphOf(t, a.c)
	if related(g, kubeClassID(kubeUsers, ""), "includes", "k8s:prod:user:bob") != "conditional" {
		t.Errorf("the groups come with the user: %v", edgeList(g))
	}

	// A certificate can have the user name of a service account, but not the group of masters.
	a = kubeNew(t)
	a.account("build", "ci")
	a.put(kindKubeCluster, kubeCluster{User: "bob", Groups: []string{kubeMasters}})
	a.grant("", "signer", kubeAlice, kubeRules("create", kubeCerts, "certificatesigningrequests"),
		kubeRules("update", kubeCerts, "certificatesigningrequests/approval"), kubeRules("approve", kubeCerts, "signers"))
	g = graphOf(t, a.c)
	if related(g, kubeClassID(kubeNames, ""), "includes", kubeClassID(kubeActing, "")) == "" || related(g, kubeClassID(kubeActing, ""), "includes", kubeClassID(kubeActing, "build")) == "" || !reaches(g, kubeClassID(kubeActing, "build"), ci) {
		t.Errorf("no certificate for a service account: %v", edgeList(g))
	}
	if related(g, kubeClassID(kubeNames, ""), "includes", "k8s:prod:group:"+kubeMasters) != "" || related(g, kubeClassID(kubeNames, ""), "includes", "k8s:prod:group:"+kubeSignedIn) == "" {
		t.Errorf("the groups of a certificate: %v", edgeList(g))
	}
	if related(g, kubeClassID(kubeNames, ""), "includes", "k8s:prod:user:bob") != "conditional" || related(g, kubeClassID(kubeNames, ""), "includes", "k8s:prod:user:alice") != awsStatic {
		t.Errorf("the group of masters comes with a name: %v", edgeList(g))
	}

	// The role that somebody may bind leads on like a principal.
	a = kubeNew(t)
	a.put(kindKubeRole, kubeRole{Rules: []kubeRule{kubeRules("*", "*", "*")}}, "", "all")
	a.put(kindKubeRole, kubeRole{Rules: []kubeRule{kubeRules("create", "", "pods")}}, "shop", "starter")
	a.grant("", "deployer", kubeCI, kubeRules("bind", kubeRBAC, "clusterroles", "all"), kubeRules("create", kubeRBAC, "clusterrolebindings"))
	a.grant("shop", "local", kubeAlice, kubeRules("bind", kubeRBAC, "roles", "starter"), kubeRules("create", kubeRBAC, "rolebindings"))
	g = graphOf(t, a.c)
	if !reaches(g, ci, kubeAdminOf) || !reaches(g, "k8s:prod:user:alice", kubeClassID(kubeStart, "shop")) {
		t.Errorf("the way ends at the role: %v", edgeList(g))
	}
}

func TestKubeClusters(t *testing.T) {
	a := kubeNew(t)
	a.grant("shop", "r", kubeCI, kubeRules("*", "*", "*"))
	if !a.c.put(kindKubeAccount, join("test", "shop", "ci"), kubeAccount{}) {
		t.Fatal("not kept")
	}
	g := graphOf(t, a.c)
	if g.index["k8s:test:administrator"] == 0 {
		t.Error("the second cluster is missing")
	}
	for _, e := range g.edges {
		if g.nodes[e.from].place != g.nodes[e.to].place {
			t.Errorf("an edge between clusters: %s to %s", g.nodes[e.from].id, g.nodes[e.to].id)
		}
	}
}

// Texts are shown to people: complete, short and plain.
func TestKubeTexts(t *testing.T) {
	a := kubeNew(t)
	kubeLarge(a, 20)
	g := graphOf(t, a.c)
	for _, e := range g.edges {
		k := e.kind
		if k.provider != Kubernetes || k.weight > 5 {
			t.Errorf("%q: provider %q, weight %d", k.name, k.provider, k.weight)
		}
		for _, s := range []string{k.allows, k.fix} {
			if !strings.HasSuffix(s, ".") || len(s) > 160 {
				t.Errorf("%q: %q", k.name, s)
			}
		}
	}
	seen := map[string]bool{}
	for _, e := range g.edges {
		seen[e.kind.name] = true
	}
	if len(seen) < 8 {
		t.Errorf("only %d kinds of edges", len(seen))
	}
}

// kubeLarge fills a cluster: n namespaces, 5 service accounts, 3 bindings and 20 pods in each.
func kubeLarge(a kubeAt, n int) {
	a.t.Helper()
	a.put(kindKubeRole, kubeRole{Rules: []kubeRule{kubeRules("*", "*", "*")}}, "", "all")
	a.put(kindKubeRole, kubeRole{Rules: []kubeRule{
		kubeRules("create,update,patch", "apps", "deployments,daemonsets"), kubeRules("get,list,create", "", "secrets,pods,pods/exec"),
	}}, "", "deploy")
	a.put(kindKubeRole, kubeRole{Rules: []kubeRule{kubeRules("get", "", "secrets", "db"), kubeRules("create", "", "serviceaccounts/token", "sa1")}}, "", "narrow")
	for i := range n {
		space := fmt.Sprintf("team-%d", i)
		a.put(kindKubeSpace, kubeSpace{Enforce: []string{"", "baseline"}[i%2]}, space)
		a.put(kindKubeNode, kubeNode{Runtime: "containerd://2.1.0"}, "node-"+space)
		for j := range 5 {
			a.put(kindKubeAccount, kubeAccount{}, space, fmt.Sprintf("sa%d", j))
		}
		for j, role := range []string{"deploy", "narrow", "deploy"} {
			a.put(kindKubeBinding, kubeBinding{Role: role, Subjects: []kubeSubject{
				{Kind: "ServiceAccount", Name: fmt.Sprintf("sa%d", j)}, {Kind: "Group", Name: "corp:" + space},
			}}, space, fmt.Sprintf("b%d", j))
		}
		for j := range 20 {
			w := kubeWorkload{
				Kind: "Pod", Name: fmt.Sprintf("p%d", j), Owner: fmt.Sprintf("ReplicaSet/r%d", j/4), Account: fmt.Sprintf("sa%d", j%5),
				Live: true, Node: fmt.Sprintf("node-team-%d", (i*7+j)%n), Tokens: []string{""}, Labels: map[string]string{"app": "x"},
				Containers: []kubeContainer{{Name: "main", Privileged: j == 0, Add: []string{"SYS_PTRACE"}, Mounts: []kubeMount{{Path: "/var/log"}}}},
			}
			a.put(kindKubeWorkload, w, space, w.Kind, w.Name)
		}
	}
	a.put(kindKubeBinding, kubeBinding{Role: "deploy", Subjects: []kubeSubject{kubeWho(kubeAlice)}}, "", "wide")
	a.put(kindKubeBinding, kubeBinding{Role: "all", Subjects: []kubeSubject{kubeWho("ServiceAccount:team-0/sa0")}}, "", "all")
}

// Data that is made to be slow ends in time, either done or cut.
func TestKubeHostile(t *testing.T) {
	const many = 500
	name := func(i int) string { return fmt.Sprintf("n%d", i) }
	list := make([]string, many)
	for i := range list {
		list[i] = name(i)
	}
	tests := map[string]func(a kubeAt){
		"roles that take over each other": func(a kubeAt) {
			for i := range many / 2 {
				a.put(kindKubeRole, kubeRole{Labels: []string{"a=b"}, Aggregate: []kubeSelector{{Labels: map[string]string{"a": "b"}}}}, "", name(i))
				a.put(kindKubeBinding, kubeBinding{Role: name(i), Subjects: []kubeSubject{{Kind: "User", Name: name(i)}}}, "", name(i))
			}
		},
		"names of objects": func(a kubeAt) {
			for i := range many {
				a.put(kindKubeSecret, kubeSecret{Account: "x"}, name(i%50), name(i))
			}
			for i := range 20 {
				a.grant("", name(i), "User:"+name(i), kubeRules("*", "*", "*", list...))
			}
		},
		"one principal everywhere": func(a kubeAt) {
			for i := range many {
				a.grant(name(i), name(i), "Group:system:serviceaccounts", kubeRules("bind,create,update,impersonate", "*", "*"))
			}
		},
		"bindings that can be changed": func(a kubeAt) {
			for i := range many {
				a.grant("", name(i), "User:"+name(i), kubeRules("bind", kubeRBAC, "clusterroles", name(i+1)), kubeRules("patch", kubeRBAC, "clusterrolebindings"))
			}
		},
		"answers that contradict a role": func(a kubeAt) {
			a.grant("", "names", kubeAlice, kubeRules("*", "*", "*", list...))
			for i := range many {
				a.put(kindKubeReview, kubeReview{User: "alice", Verb: "get", Resource: "secrets", Space: name(i), Name: name(i)}, name(i))
			}
		},
		"owners in a circle and policies": func(a kubeAt) {
			for i := range many {
				a.put(kindKubeWorkload, kubeWorkload{Kind: "ReplicaSet", Name: name(i), Owner: "ReplicaSet/" + name((i+1)%many), Account: "x"}, "shop", "ReplicaSet", name(i))
				a.put(kindKubeWorkload, kubeWorkload{Kind: "Pod", Name: name(i), Owner: "ReplicaSet/" + name(i), Account: "x", Live: true, Node: "n"}, "shop", "Pod", name(i))
				a.put(kindKubeNetwork, kubeNetwork{Pods: kubeSelector{Terms: []kubeTerm{{"a", "NotIn", []string{"b"}}}}, Egress: true}, "shop", name(i))
			}
		},
	}
	for name, fill := range tests {
		t.Run(name, func(t *testing.T) {
			a := kubeNew(t)
			fill(a)
			start := time.Now()
			if _, err := a.c.Graph(context.Background()); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took > 60*time.Second {
				t.Errorf("it took %s", took)
			}
		})
	}
	// Without room or steps there is no panic, and what was cut is said.
	for _, lim := range []Limits{{Objects: 1}, {Work: 1}, {Work: 500}, {Work: 5000}, {Edges: 5}} {
		full := kubeNew(t)
		kubeLarge(full, 3)
		full.c.lim = lim.withDefaults()
		g, err := full.c.Graph(context.Background())
		if err != nil || len(g.full) == 0 {
			t.Errorf("%+v: %v, %v", lim, err, g.full)
		}
	}
}

func BenchmarkKubeGraph(b *testing.B) {
	a := kubeNew(b)
	kubeLarge(a, 1000)
	b.ReportAllocs()
	for b.Loop() {
		g, err := a.c.Graph(context.Background())
		if err != nil || len(g.full) > 0 {
			b.Fatal(err, g.full)
		}
		b.ReportMetric(float64(len(g.edges)), "edges")
	}
}

// The exports of one cluster, as its operator hands them over.
const (
	kubeProdRoles = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: role-manager}
rules:
- apiGroups: ["rbac.authorization.k8s.io"]
  resources: ["clusterroles"]
  verbs: ["bind"]
  resourceNames: ["cluster-admin"]
- apiGroups: ["rbac.authorization.k8s.io"]
  resources: ["clusterrolebindings"]
  verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: looks-harmful-but-is-not}
rules:
- {apiGroups: [""], resources: ["pods/*"], verbs: ["create"]}
- {apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterrolebindings"], verbs: ["create"]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: shop-extra, labels: {rbac.authorization.k8s.io/aggregate-to-view: "true"}}
rules:
- {apiGroups: [""], resources: ["secrets"], verbs: ["list"]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: deploy, namespace: shop}
rules:
- {apiGroups: ["apps"], resources: ["deployments"], verbs: ["get", "create"]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: build, namespace: safe}
rules:
- {apiGroups: [""], resources: ["pods"], verbs: ["create"]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: managers}
subjects:
- {kind: ServiceAccount, name: deployer, namespace: shop}
- {kind: ServiceAccount, name: no-namespace-never-matches}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: role-manager}
`
	kubeProdBindings = `{"kind":"RoleBindingList","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{"resourceVersion":"1000"},"items":[
 {"metadata":{"name":"dev-deploy","namespace":"shop"},"roleRef":{"kind":"Role","name":"deploy"},
  "subjects":[{"kind":"Group","apiGroup":"rbac.authorization.k8s.io","name":"corp:developers"}]},
 {"metadata":{"name":"harmless","namespace":"shop"},"roleRef":{"kind":"ClusterRole","name":"looks-harmful-but-is-not"},
  "subjects":[{"kind":"User","name":"bob"}]},
 {"metadata":{"name":"viewers","namespace":"shop"},"roleRef":{"kind":"ClusterRole","name":"view"},
  "subjects":[{"kind":"User","name":"carol"}]},
 {"metadata":{"name":"builders","namespace":"safe"},"roleRef":{"kind":"Role","name":"build"},
  "subjects":[{"kind":"ServiceAccount","name":"builder"}]},
 {"metadata":{"name":"on-call","namespace":"ops"},"roleRef":{"kind":"ClusterRole","name":"shop-extra"},
  "subjects":[{"kind":"User","name":"alice@corp.example"}]}]}`
	kubeProdPods = `{"apiVersion":"v1","kind":"List","items":[
 {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"deployer","namespace":"shop"},"automountServiceAccountToken":false},
 {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"reporter","namespace":"shop"}},
 {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"builder","namespace":"safe"}},
 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"agent-x1","namespace":"shop","ownerReferences":[{"apiVersion":"apps/v1","kind":"DaemonSet","name":"agent","controller":true}]},
  "spec":{"nodeName":"node-a","serviceAccountName":"reporter","hostPID":true,
   "containers":[{"name":"main","args":["--key=` + marker + `"],"securityContext":{"capabilities":{"add":["SYS_PTRACE"],"drop":["ALL"]}}}]},
  "status":{"phase":"Running"}},
 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"roller-1","namespace":"shop"},
  "spec":{"nodeName":"node-a","serviceAccountName":"deployer",
   "containers":[{"name":"main","env":[{"name":"KEY","value":"` + marker + `"}],"volumeMounts":[{"name":"kube-api-access-1","mountPath":"/var/run/secrets/kubernetes.io/serviceaccount"}]}],
   "volumes":[{"name":"kube-api-access-1","projected":{"sources":[{"serviceAccountToken":{"path":"token"}}]}}]},
  "status":{"phase":"Running"}}]}`
	kubeProdPlaces = `{"apiVersion":"v1","kind":"List","items":[
 {"apiVersion":"v1","kind":"Node","metadata":{"name":"node-a"},"spec":{"providerID":"aws:///eu-test-1a/i-0123456789abcdef0"}},
 {"apiVersion":"v1","kind":"Namespace","metadata":{"name":"shop","labels":{"pod-security.kubernetes.io/warn":"restricted"}}},
 {"apiVersion":"v1","kind":"Namespace","metadata":{"name":"safe","labels":{"pod-security.kubernetes.io/enforce":"restricted"}}},
 {"apiVersion":"v1","kind":"Namespace","metadata":{"name":"ops"}}]}`
	kubeProdReviews = `{"kind":"SelfSubjectReview","apiVersion":"authentication.k8s.io/v1","status":{"userInfo":{"username":"alice@corp.example","groups":["corp:developers","system:authenticated"]}}}
{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"namespace":"shop","verb":"create","resource":"pods","subresource":"exec","name":"roller-1"}},
 "status":{"allowed":true,"reason":"` + marker + `"}}
{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"namespace":"ops","verb":"list","resource":"secrets"}},"status":{"allowed":false}}`
)

func TestKubeExports(t *testing.T) {
	var exports []export
	for _, data := range []string{kubeProdReviews, kubeProdPods, kubeProdBindings, kubeProdPlaces, kubeProdRoles} {
		exports = append(exports, export{Origin{Cluster: "prod"}, data})
	}
	g := graphOf(t, collect(t, exports...))

	const alice, node = "k8s:prod:user:alice@corp.example", "k8s:prod:node:node-a"
	deployer, reporter := kubeAccountID("prod", "shop", "deployer"), kubeAccountID("prod", "shop", "reporter")
	agent, roller := kubeWorkloadID("prod", "shop", "DaemonSet", "agent"), kubeWorkloadID("prod", "shop", "Pod", "roller-1")
	developers, start, accounts := "k8s:prod:group:corp:developers", kubeClassID(kubeStart, "shop"), kubeClassID(kubeAccounts, "shop")
	want := []string{
		// From a developer to the administrator, over six edges.
		alice + " [member of] " + developers + " (static_snapshot): the review of the caller names this group",
		developers + " [create or change deployments] " + start + " (static_snapshot): RoleBinding shop/dev-deploy to Role shop/deploy; Role shop/deploy allows create on deployments.apps",
		start + " [serviceAccountName of a new pod] " + accounts + " (static_snapshot): ",
		accounts + " [includes] " + deployer + " (static_snapshot): ",
		deployer + " [bind roles + change bindings] k8s:prod:role:/cluster-admin: (static_snapshot): ClusterRoleBinding managers to ClusterRole role-manager; " +
			"ClusterRole role-manager allows bind on clusterroles.rbac.authorization.k8s.io; ClusterRole role-manager allows create on clusterrolebindings.rbac.authorization.k8s.io",
		"k8s:prod:role:/cluster-admin: [* on *.*] " + kubeAdminOf + " (static_snapshot): ClusterRole cluster-admin; ClusterRole cluster-admin allows * on *.*",
		// What the API server confirms needs no role.
		alice + " [create pods/exec] " + roller + " (verified_by_policy_sim): access review: create on pods/exec named roller-1 in shop is allowed",
		roller + " [service account of a pod] " + deployer + " (static_snapshot): pod shop/roller-1 mounts a token for the API server",
		// What depends on something says on what.
		agent + " [added capability] " + node + " (conditional): pod shop/agent-x1: container main adds SYS_PTRACE; pod shop/agent-x1 runs on node node-a; " +
			"the container runs as root, which its image decides",
		node + " [kubelet of a node] " + deployer + " (static_snapshot): pod shop/roller-1 runs on node node-a",
		"k8s:prod:user:carol [get, list or watch secrets] " + kubeClassID(kubeSecrets, "shop") + " (conditional): RoleBinding shop/viewers to ClusterRole view; " +
			"ClusterRole view allows list on secrets, taken over from ClusterRole shop-extra, if the role, which is not in the exports, is as Kubernetes ships it",
	}
	edges := edgeList(g)
	for _, one := range want {
		if !slices.Contains(edges, one) {
			t.Errorf("missing: %s", one)
		}
	}
	if t.Failed() {
		t.Logf("edges:\n%s", strings.Join(edges, "\n"))
	}

	// What a limit or the API server takes away is said, and is no edge.
	for _, x := range []struct{ from, kind, to, by string }{
		{kubeClassID(kubeStart, "safe"), "new pod without isolation", kubeClassID(kubeNodes, ""), "namespace safe enforces the Pod Security level restricted"},
		{alice, "get, list or watch secrets", kubeClassID(kubeSecrets, "ops"), "access review: list on secrets in ops is denied"},
	} {
		if related(g, x.from, x.kind, x.to) != "" || blockedBy(g, x.from, x.kind, x.to) != x.by {
			t.Errorf("%s [%s] is not blocked: %q", x.from, x.kind, blockedBy(g, x.from, x.kind, x.to))
		}
	}
	for from, reach := range map[string]bool{
		alice: true, reporter: false, agent: true, "k8s:prod:user:bob": false, kubeAccountID("prod", "safe", "builder"): false,
	} {
		if reaches(g, from, kubeAdminOf) != reach {
			t.Errorf("%s reaches the administrator: %v", from, !reach)
		}
	}
	if strings.Contains(strings.Join(edges, "\n"), "no-namespace-never-matches") {
		t.Error("a subject without a namespace matches in a ClusterRoleBinding")
	}
	if related(g, agent, "service account of a pod", reporter) != "" {
		t.Error("a running pod without a token acts as its service account")
	}
	if got := kubeExposed(g); got[kubeOpenPods.title] != 1 || got[kubeHostSpaces.title] != 1 || got[kubeUnlimited.title] != 1 || got[kubeAdmins.title] != 0 || got[kubeDangling.title] != 0 {
		t.Errorf("exposures: %v", got)
	}
	if !g.nodes[g.index[alice]].caller {
		t.Error("the one who made the exports is not marked")
	}
}
