package cloudgraph

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// many repeats a format n times with its number in the place of "#", with commas between.
func many(n int, format string) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strings.ReplaceAll(format, "#", fmt.Sprint(i)))
	}
	return b.String()
}

// allocated gives the MiB that do takes from memory in all.
func allocated(do func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	do()
	runtime.ReadMemStats(&after)
	return (after.TotalAlloc - before.TotalAlloc) >> 20
}

// The decoder looks at a run of blanks again after each read, so a read that gives little makes
// it quadratic.
func TestInputFills(t *testing.T) {
	in := &input{ctx: context.Background(), r: iotest.OneByteReader(strings.NewReader(strings.Repeat(" ", 100))), lim: Limits{}.withDefaults()}
	if n, err := in.Read(make([]byte, 64)); n != 64 || err != nil {
		t.Errorf("%d bytes, %v", n, err)
	}
	if n, err := in.Read(make([]byte, 64)); n != 36 || err != io.EOF {
		t.Errorf("%d bytes, %v", n, err)
	}
}

// stopReader gives everything with its first read, and cancels.
type stopReader struct {
	io.Reader
	cancel func()
}

func (r stopReader) Read(p []byte) (int, error) {
	r.cancel()
	return r.Reader.Read(p)
}

func TestReadStops(t *testing.T) {
	for _, data := range []string{"[" + many(2000, `{"kind":"x"}`) + "]", strings.Repeat("{} ", 2000)} {
		ctx, cancel := context.WithCancel(context.Background())
		src, err := NewCollector(Limits{}).Read(ctx, Origin{}, stopReader{strings.NewReader(data), cancel})
		if !errors.Is(err, context.Canceled) || src.Skipped > 0 {
			t.Errorf("%.20s: %d records after the end, %v", data, src.Skipped, err)
		}
	}
	src := &Source{Records: 1, Skipped: maxRecords - 2}
	c := NewCollector(Limits{})
	if _, err := c.take(&record{raw: []byte("{}"), src: src}, true); err != nil {
		t.Error(err)
	}
	if _, err := c.take(&record{raw: []byte("{}"), src: src}, true); err == nil || !strings.Contains(err.Error(), "records") {
		t.Errorf("no end of the records: %v", err)
	}
}

// A long text that stands once in an export must not be copied for each of its objects.
func TestReadLongTexts(t *testing.T) {
	const n = 400
	long := strings.Repeat("x", 200<<10)
	role := Origin{Subject: awsHomeARN + "role/r"}
	for name, e := range inOrder(map[string]export{
		"kind of a list":      {data: `{"apiVersion":"v1","kind":"` + long + `","items":[` + many(n, `{}`) + `]}`},
		"path of a volume":    {data: `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"volumes":[{"name":"v","hostPath":{"path":"/` + long + `"}}],"containers":[{"name":"c","volumeMounts":[` + many(n, `{"name":"v"}`) + `]}]}}`},
		"operator":            {role, `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"` + long + `":{` + many(n, `"k#":"v"`) + `}}}]}`},
		"kind of a principal": {role, `{"Statement":[{"Effect":"Allow","Action":"*","Principal":{"` + long + `":[` + many(n, `"v#"`) + `]}}]}`},
		"role of profiles":    {data: `{"RoleDetailList":[{"RoleName":"r","Arn":"` + awsHomeARN + "role/" + long + `","InstanceProfileList":[` + many(n, `{"Arn":"`+awsHomeARN+`instance-profile/p#"}`) + `]}]}`},
		"simulated action":    {role, `{"EvaluationResults":[{"EvalActionName":"` + long + `","ResourceSpecificResults":[` + many(n, `{"EvalResourceName":"r#","EvalResourceDecision":"allowed"}`) + `]}]}`},
		"owner of instances":  {data: `{"Reservations":[{"OwnerId":"` + long + `","Instances":[` + many(n, `{"InstanceId":"i-#"}`) + `]}]}`},
		"cluster of pools":    {data: `[{"name":"c","currentMasterVersion":"1","selfLink":"https://container.googleapis.com/v1/projects/p/locations/l/clusters/` + long + `","nodePools":[` + many(n, `{"name":"n#"}`) + `]}]`},
		"tenant":              {data: `[{"id":"/subscriptions/s/resourceGroups/g/providers/Microsoft.Compute/virtualMachines/v","type":"Microsoft.Compute/virtualMachines","identity":{"type":"UserAssigned","tenantId":"` + long + `","userAssignedIdentities":{` + many(n, `"/a/#":{"principalId":"p#"}`) + `}}}]`},
		"group of members":    {data: `[{"id":"` + long + `","groupTypes":[],"members":[` + many(n, `{"id":"m#"}`) + `]}]`},
		"role of members":     {data: `[{"id":"r","roleTemplateId":"` + long + `","members":[` + many(n, `{"id":"m#"}`) + `]}]`},
		"escapes":             {data: `{"a":"` + strings.Repeat("<", 3<<20) + `"}`},
	}) {
		c := NewCollector(Limits{})
		if got := allocated(func() { _, _ = c.Read(context.Background(), e.Origin, strings.NewReader(e.data)) }); got > 40 {
			t.Errorf("%s: %d MiB", name, got)
		}
	}

	// An export can have the same object over and over, and each time what is known is read again.
	for name, data := range map[string]string{
		"group": `[{"id":"g","groupTypes":[],"displayName":"` + long[:30_000] + `"},` +
			many(n, `{"id":"a#","type":"Microsoft.Authorization/roleAssignments","scope":"/","roleDefinitionId":"r","principalId":"g"}`) + `]`,
		"cluster": `{"apiVersion":"v1","kind":"List","items":[` + many(n, `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview","status":{"userInfo":{"username":"u#","groups":["`+long[:1000]+`"]}}}`) + `]}`,
	} {
		c := NewCollector(Limits{KeptBytes: 40_000})
		if _, err := c.Read(context.Background(), Origin{}, strings.NewReader(data)); err != nil || c.left[leftAgain] == 0 {
			t.Errorf("%s: %v, %v", name, c.left, err)
		}
	}
}

func TestLongTextIsLeft(t *testing.T) {
	c := NewCollector(Limits{})
	full, long := strings.Repeat("x", maxText), strings.Repeat("x", maxText+1)
	if !c.put("k", "a", []string{`\"`, full, full}) || c.put("k", "b", []string{`"`, long}) || c.left[leftText] != 1 {
		t.Errorf("%d kept, %v", len(c.entries), c.left)
	}
	for text, want := range map[string]error{full: nil, long: badSnapshot} {
		if err := NewCollector(Limits{}).Restore(context.Background(), strings.NewReader(strings.Replace(coreSnapshot, `"x":1`, `"x":"`+text+`"`, 1))); err != want {
			t.Errorf("%d bytes: %v", len(text), err)
		}
	}
}

// A character that JSON can have as six bytes counts as one.
func TestYAMLWithoutEscapes(t *testing.T) {
	c := NewCollector(Limits{RecordBytes: 1 << 20})
	data := "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: a, namespace: n}\nnote: '" + strings.Repeat("<", 300<<10) + "'\n"
	if src, err := c.Read(context.Background(), Origin{}, strings.NewReader(data)); err != nil || src.Records != 1 {
		t.Errorf("%+v, %v", src, err)
	}
}

// Values that two parties share as a secret are not kept, and the condition stays open.
func TestAWSSharedValues(t *testing.T) {
	for _, key := range []string{"aws:Referer", "aws:userAgent", "sts:ExternalId"} {
		c := NewCollector(Limits{})
		data := `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*","Condition":{"StringEquals":{"` + key + `":"` + marker + `"}}}]}`
		if _, err := c.Read(context.Background(), Origin{Subject: awsHomeARN + "user/u"}, strings.NewReader(data)); err != nil {
			t.Error(err)
		}
		checkKept(t, c)
		if text := saved(t, c); !strings.Contains(text, key) || !strings.Contains(text, `"hidden":true`) {
			t.Errorf("the condition is lost: %s", text)
		}
	}
}

// hostWorlds are records that are small and need very many steps.
var hostWorlds = map[string]func(c *Collector){
	"conditions": func(c *Collector) {
		s := awsStatement{Actions: []string{"*"}, Resources: []string{"*"}}
		for i := range 3000 {
			s.Conditions = append(s.Conditions, awsCondition{Operator: "StringEquals", Key: fmt.Sprint("x:", i), Values: []string{"a"}})
		}
		c.put(kindAWSPolicy, awsHomeARN+"policy/p", awsPolicy{Current: &awsDocument{Statements: []awsStatement{s}}})
		for i := range 5 {
			c.put(kindAWSIdentity, fmt.Sprint(awsHomeARN, "user/u", i), awsIdentity{Attached: []string{awsHomeARN + "policy/p"}})
		}
	},
	"principals of a trust": func(c *Collector) {
		s := awsStatement{Actions: []string{"sts:AssumeRole"}}
		for i := range 500 {
			s.Principals = append(s.Principals, awsPrincipal{"AWS", fmt.Sprintf("%012d", i)})
		}
		c.put(kindAWSIdentity, awsHomeARN+"role/r", awsIdentity{Trust: &awsDocument{Statements: []awsStatement{s}}})
	},
	"guards of many accounts": func(c *Collector) {
		c.put(kindAWSGuard, "p-1", awsGuard{Document: hostStatements(100)})
		for i := range 100 {
			c.put(kindAWSUnit, fmt.Sprintf("%012d", i), awsUnit{Kind: "account", Guards: []string{"p-1"}, Listed: true})
			c.put(kindAWSIdentity, fmt.Sprintf("arn:aws:iam::%012d:user/u", i), awsIdentity{})
		}
	},
	"policy of many users": func(c *Collector) {
		c.put(kindAWSPolicy, awsHomeARN+"policy/p", awsPolicy{Current: hostStatements(100)})
		for i := range 100 {
			c.put(kindAWSIdentity, fmt.Sprint(awsHomeARN, "user/u", i), awsIdentity{Attached: []string{awsHomeARN + "policy/p"}})
		}
	},
	"identity providers of a trust": func(c *Collector) {
		s := awsStatement{Actions: []string{"sts:AssumeRoleWithWebIdentity"}}
		for i := range 300 {
			s.Principals = append(s.Principals, awsPrincipal{"Federated", awsHomeARN + "oidc-provider/x"})
			c.put(kindAWSCluster, fmt.Sprint("arn:aws:eks:eu-west-1:111122223333:cluster/c", i), awsCluster{Issuer: fmt.Sprint("i", i)})
		}
		c.put(kindAWSIdentity, awsHomeARN+"role/r", awsIdentity{Trust: &awsDocument{Statements: []awsStatement{s}}})
	},
	"machines with a deny of their own": func(c *Collector) {
		c.put(kindAzureRole, "r", azureRole{Name: "R", Blocks: []azureBlock{{Actions: []string{"microsoft.authorization/roleassignments/read"}}}})
		c.put(kindAzureDeny, "d", azureDeny{Scope: "/subscriptions/s/resourcegroups/g", Principals: []string{"z"}, Blocks: []azureBlock{{Actions: []string{"*"}}}})
		for i := range 400 {
			c.put(kindAzureGrant, fmt.Sprint("g", i), azureGrant{Scope: "/subscriptions/s", Role: "r", Principal: fmt.Sprint("u", i)})
			c.put(kindAzureRunner, fmt.Sprint("/subscriptions/s/resourcegroups/g/providers/microsoft.compute/virtualmachines/v", i), azureRunner{Kind: azureVM, Principal: "m"})
		}
	},
	"groups in a circle": func(c *Collector) {
		var all []string
		for i := range 150 {
			all = append(all, fmt.Sprintf("group:g%d@corp.example", i))
		}
		for _, g := range all {
			c.put(kindGCPGroup, strings.TrimPrefix(g, "group:"), gcpGroup{Members: all})
		}
		c.put(kindGCPPolicy, "projects/p", gcpPolicy{Bindings: []gcpBinding{{Role: "roles/viewer", Members: all}}})
	},
	"groups of the caller": func(c *Collector) {
		var all []string
		for i := range 4000 {
			all = append(all, fmt.Sprint("g", i))
		}
		c.put(kindKubeCluster, "c", kubeCluster{User: "u", Groups: all})
	},
	"names of roles that may be bound": func(c *Collector) {
		var names []string
		for i := range 100 {
			names = append(names, fmt.Sprint("r", i))
			c.put(kindKubeSpace, fmt.Sprint("c n", i), kubeSpace{})
		}
		c.put(kindKubeRole, "c  b", kubeRole{Rules: []kubeRule{
			{Verbs: []string{"bind"}, Groups: []string{kubeRBAC}, Resources: []string{"clusterroles"}, Names: names},
			{Verbs: []string{"create"}, Groups: []string{kubeRBAC}, Resources: []string{"rolebindings"}}}})
		c.put(kindKubeBinding, "c  b", kubeBinding{Role: "b", Subjects: []kubeSubject{{Kind: "User", Name: "u"}}})
	},
	"namespaces for each pod maker": func(c *Collector) {
		var all []kubeSubject
		for i := range 300 {
			c.put(kindKubeSpace, fmt.Sprint("c n", i), kubeSpace{Enforce: "restricted"})
			all = append(all, kubeSubject{Kind: "User", Name: fmt.Sprint("u", i)})
		}
		c.put(kindKubeRole, "c  r", kubeRole{Rules: []kubeRule{{Verbs: []string{"*"}, Groups: []string{""}, Resources: []string{"pods", "namespaces"}}}})
		c.put(kindKubeBinding, "c  b", kubeBinding{Role: "r", Subjects: all})
	},
}

func hostStatements(n int) *awsDocument {
	doc := &awsDocument{}
	for i := range n {
		doc.Statements = append(doc.Statements, awsStatement{Deny: true, Actions: []string{"iam:*"}, Resources: []string{fmt.Sprint("arn", i)}})
	}
	return doc
}

// hostWork are budgets that these worlds use up when all of their steps count, 100,000 without
// one here.
var hostWork = map[string]int{"groups in a circle": 4_000_000, "groups of the caller": 800_000}

func TestGraphCountsEveryStep(t *testing.T) {
	for name, fill := range hostWorlds {
		c := NewCollector(Limits{Work: cmp.Or(hostWork[name], 100_000)})
		fill(c)
		g := graphOf(t, c)
		if !slices.Contains(g.full, fullWork) {
			t.Errorf("%s: the budget is not used up", name)
		}
	}
}

// Each edge of a subject has its name, and each member of a binding its condition.
func TestGraphLongTexts(t *testing.T) {
	const n = 800
	long := strings.Repeat("x", maxText-1)
	azure, gcp := NewCollector(Limits{}), NewCollector(Limits{})
	azure.put(kindAzureSubject, "u", azureSubject{Kind: "user", Name: long})
	var members []string
	for i := range n {
		azure.put(kindAzureGrant, fmt.Sprint("g", i), azureGrant{Scope: fmt.Sprint("/subscriptions/s", i), Role: "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", Principal: "u"})
		members = append(members, fmt.Sprintf("user:u%d@corp.example", i))
	}
	gcp.put(kindGCPPolicy, "projects/p", gcpPolicy{Bindings: []gcpBinding{{Role: "roles/owner", Members: members, Condition: long}}})
	for c, most := range map[*Collector]uint64{azure: 40, gcp: 100} {
		if got := allocated(func() { _, _ = c.Graph(context.Background()) }); got > most {
			t.Errorf("%d MiB and not %d", got, most)
		}
	}
}
