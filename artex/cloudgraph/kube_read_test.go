package cloudgraph

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// kubeApplied is the annotation that repeats the whole object, with its secrets.
const kubeApplied = `"kubectl.kubernetes.io/last-applied-configuration":"{\"note\":\"` + marker + `\"}"`

const kubePodsJSON = `{"apiVersion":"v1","kind":"List","metadata":{"resourceVersion":""},"items":[
 {"apiVersion":"v1","kind":"ServiceAccount","automountServiceAccountToken":false,"secrets":[{"name":"reporter-token"},{}],
  "metadata":{"name":"reporter","namespace":"shop","uid":"00000000-0000-0000-0000-000000000001",
   "annotations":{"eks.amazonaws.com/role-arn":"arn:aws:iam::111122223333:role/shop-reporter","corp.example/note":"` + marker + `",` + kubeApplied + `}}},
 {"apiVersion":"v1","kind":"Pod",
  "metadata":{"name":"agent-x1","namespace":"shop","labels":{"app":"agent"},
   "annotations":{` + kubeApplied + `},
   "ownerReferences":[{"kind":"Other","name":"one"},{"apiVersion":"apps/v1","kind":"DaemonSet","name":"agent","controller":true},{"apiVersion":"v1","kind":"Node","name":"other"}]},
  "spec":{"nodeName":"node-a","serviceAccountName":"reporter","serviceAccount":"older","hostPID":true,"hostNetwork":true,"hostIPC":true,"hostUsers":false,
   "automountServiceAccountToken":true,"imagePullSecrets":[{"name":"registry"}],
   "securityContext":{"runAsUser":1000,"runAsNonRoot":true,"windowsOptions":{"hostProcess":true,"gmsaCredentialSpec":"` + marker + `"}},
   "containers":[{"name":"main","image":"registry.corp.example/agent:1","command":["` + marker + `"],"args":["--key=` + marker + `"],
     "env":[{"name":"API_KEY","value":"` + marker + `"},{"name":"DB","valueFrom":{"secretKeyRef":{"name":"db","key":"password"}}},
            {"name":"DB2","valueFrom":{"secretKeyRef":{"name":"db","key":"user"}}}],
     "envFrom":[{"secretRef":{"name":"mail"}},{"configMapRef":{"name":"settings"}}],
     "livenessProbe":{"httpGet":{"httpHeaders":[{"name":"Authorization","value":"` + marker + `"}]}},
     "lifecycle":{"preStop":{"exec":{"command":["` + marker + `"]}}},
     "volumeDevices":[{"name":"disk","devicePath":"/dev/xvda"}],
     "securityContext":{"privileged":true,"allowPrivilegeEscalation":false,"capabilities":{"add":["SYS_PTRACE"],"drop":["ALL"]},
       "runAsUser":0,"runAsNonRoot":false,"windowsOptions":{"hostProcess":true}},
     "volumeMounts":[{"name":"logs","mountPath":"/host/log","readOnly":true},{"name":"etc","mountPath":"/host/etc","readOnly":true},{"name":"data","mountPath":"/data"},{"name":"none","mountPath":"/none"},
                     {"name":"kube-api-access-abcde","mountPath":"/var/run/secrets/kubernetes.io/serviceaccount","readOnly":true},{"name":"cloud","mountPath":"/cloud"}]}],
   "initContainers":[{"name":"prepare","volumeMounts":[{"name":"etc","mountPath":"/etc2","subPathExpr":"app/$(POD_NAME)"},
     {"name":"data","mountPath":"/data","subPath":"mysql"},{"name":"archive","mountPath":"/old"},{"name":"tls","mountPath":"/tls"}]}],
   "ephemeralContainers":[{"name":"debug","env":[{"name":"X","value":"` + marker + `"}],"envFrom":[{"secretRef":{"name":"debugging"}}]}],
   "volumes":[{"name":"logs","hostPath":{"path":"/var/log","type":""}},{"name":"etc","hostPath":{"path":"/etc","type":"Directory"}},
     {"name":"spare","hostPath":{"path":"/opt"}},{"name":"none"},
     {"name":"tls","secret":{"secretName":"tls"}},{"name":"data","persistentVolumeClaim":{"claimName":"data"}},
     {"name":"archive","persistentVolumeClaim":{"claimName":"archive","readOnly":true}},
     {"name":"driver","csi":{"driver":"csi.corp.example","volumeAttributes":{"password":"` + marker + `"}}},
     {"name":"flex","flexVolume":{"driver":"x","options":{"password":"` + marker + `"}}},
     {"name":"cloud","projected":{"sources":[{"secret":{"name":"extra"}},{"serviceAccountToken":{"audience":"sts.amazonaws.com","path":"token"}}]}},
     {"name":"kube-api-access-abcde","projected":{"defaultMode":420,"sources":[
       {"serviceAccountToken":{"expirationSeconds":3607,"path":"token"}},{"configMap":{"name":"kube-root-ca.crt"}}]}}]},
  "status":{"phase":"Running","hostIP":"192.0.2.10","containerStatuses":[{"state":{"terminated":{"message":"` + marker + `"}}}]}}
]}`

// The items of this list do not say what they are, and there is more of it.
const kubeBindingsJSON = `{"kind":"RoleBindingList","apiVersion":"rbac.authorization.k8s.io/v1",
 "metadata":{"resourceVersion":"1000","continue":"` + marker + `","remainingItemCount":12},
 "items":[
  {"metadata":{"name":"dev-edit","namespace":"shop","managedFields":[{"manager":"` + marker + `"}]},
   "subjects":[{"kind":"Group","apiGroup":"rbac.authorization.k8s.io","name":"corp:Developers"},
               {"kind":"ServiceAccount","name":"ci","namespace":"build"},{"kind":"ServiceAccount","name":"here"}],
   "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"edit"}},
  {"metadata":{"name":"orphan","namespace":"shop"},
   "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"does-not-exist"}}]}`

const kubeRolesYAML = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: role manager
  labels: {kubernetes.io/bootstrapping: rbac-defaults, a: "1"}
  annotations: {note: ` + marker + `}
rules:
- apiGroups: ["", "rbac.authorization.k8s.io"]
  resources: ["clusterroles"]
  verbs: ["bind"]
  resourceNames: ["cluster-admin", ""]
- nonResourceURLs: ["/metrics"]
  verbs: get
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: monitoring}
aggregationRule:
  clusterRoleSelectors:
  - matchLabels: {corp.example/monitoring: "true"}
    matchExpressions: [{key: tier, operator: In, values: [a, b]}]
  - {}
rules: null
---
# comment-only document follows
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: local}
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: managers, labels: {kubernetes.io/bootstrapping: rbac-defaults}}
subjects:
- {kind: ServiceAccount, name: deployer, namespace: build}
- {kind: ServiceAccount, name: no-namespace-never-matches}
- {kind: User, name: "system:serviceaccount:build:other"}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: role manager}
`

// The same marker as in the other exports, as Kubernetes writes a value.
var kubeSecretsYAML = `apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata:
  name: reporter-token
  namespace: shop
  annotations: {kubernetes.io/service-account.name: reporter}
data: {token: ` + kubeEncoded + `, namespace: c2hvcA==}
---
apiVersion: v1
kind: Secret
metadata:
  name: db
  namespace: shop
  annotations: {kubernetes.io/service-account.name: reporter}
data: {password: ` + kubeEncoded + `}
stringData:
  password: ` + marker + `
  user: ` + marker + `
`

var kubeEncoded = base64.StdEncoding.EncodeToString([]byte(marker))

const kubeWorkloadsYAML = `apiVersion: batch/v1
kind: CronJob
metadata: {name: nightly, namespace: ops, labels: {of: the-job}}
spec:
  schedule: "0 2 * * *"
  jobTemplate:
    spec:
      template:
        metadata:
          labels: {azure.workload.identity/use: "true"}
        spec:
          automountServiceAccountToken: false
          restartPolicy: Never
          initContainers:
          - name: prepare
            image: registry.corp.example/prepare:1
            securityContext: {privileged: true}
          containers:
          - name: main
            env: [{name: KEY, value: ` + marker + `}]
            volumeMounts: [{name: cloud, mountPath: /cloud}]
          volumes:
          - name: cloud
            projected:
              sources:
              - serviceAccountToken: {audience: "api://AzureADTokenExchange", path: token}
---
{apiVersion: apps/v1, kind: ReplicaSet, metadata: {name: old, namespace: ops}, spec: {replicas: 0, template: {spec: {serviceAccount: alias}}}}
---
{apiVersion: apps/v1, kind: Deployment, metadata: {name: web, namespace: ops}, spec: {replicas: 2, template: {spec: {}}}, status: {phase: Running}}
---
{apiVersion: apps/v1, kind: DaemonSet, metadata: {name: agent, namespace: ops}, spec: {template: {spec: {}}}}
---
{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: db, namespace: ops}, spec: {template: {spec: {}}}}
---
{apiVersion: v1, kind: ReplicationController, metadata: {name: rc, namespace: ops}, spec: {template: {spec: {}}}}
---
{apiVersion: batch/v1, kind: Job, metadata: {generateName: once-, namespace: ops}, spec: {template: {spec: {}}}, status: {conditions: [{type: Complete, status: "True"}]}}
---
{apiVersion: batch/v1, kind: Job, metadata: {name: runs, namespace: ops}, spec: {template: {spec: {}}}, status: {conditions: [{type: Failed, status: "False"}]}}
---
{apiVersion: batch/v1, kind: Job, metadata: {name: waits, namespace: ops}, spec: {suspend: true, template: {spec: {}}}}
---
{apiVersion: v1, kind: Pod, metadata: {name: ended, namespace: ops}, spec: {}, status: {phase: Succeeded}}
---
{apiVersion: v1, kind: Pod, metadata: {name: planned, namespace: ops}, spec: {}, status: {}}
`

const kubeInfraJSON = `{"apiVersion":"v1","kind":"List","items":[
 {"apiVersion":"v1","kind":"Node","metadata":{"name":"node-a","annotations":{"note":"` + marker + `"},
   "labels":{"topology.kubernetes.io/zone":"eu-test-1a","cloud.google.com/gke-nodepool":"p1","iam.gke.io/gke-metadata-server-enabled":"true"}},
  "spec":{"providerID":"aws:///eu-test-1a/i-0123456789abcdef0"},
  "status":{"nodeInfo":{"kubeletVersion":"v1.34.2","containerRuntimeVersion":"containerd://2.1.0","operatingSystem":"linux"}}},
 {"apiVersion":"v1","kind":"Node","metadata":{"name":"cp-1","labels":{"node-role.kubernetes.io/control-plane":""}}},
 {"apiVersion":"v1","kind":"Node","metadata":{"name":"cp-2","labels":{"node-role.kubernetes.io/master":""}}},
 {"apiVersion":"v1","kind":"Namespace","metadata":{"name":"shop","labels":{"kubernetes.io/metadata.name":"shop","pod-security.kubernetes.io/warn":"restricted"}}},
 {"apiVersion":"v1","kind":"Namespace","metadata":{"name":"ops","labels":{"pod-security.kubernetes.io/enforce":"baseline"}}},
 {"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"pv-a"},"spec":{"hostPath":{"path":"/data"}}},
 {"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"pv-b"},"spec":{"local":{"path":"/mnt/disk"}}},
 {"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"pv-c"},"spec":{"csi":{"volumeAttributes":{"password":"` + marker + `"}}}},
 {"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"data","namespace":"shop"},"spec":{"volumeName":"pv-a"}},
 {"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"no-metadata","namespace":"shop"},
  "spec":{"podSelector":{"matchLabels":{"app":"agent"}},"policyTypes":["Egress"],
   "egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["169.254.169.254/32"]}}]}]}},
 {"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"x","namespace":"shop"},"spec":{}},
 {"apiVersion":"crd.projectcalico.org/v1","kind":"NetworkPolicy","metadata":{"name":"no-metadata","namespace":"shop"},"spec":{}},
 {"apiVersion":"constraints.gatekeeper.sh/v1beta1","kind":"K8sNoPrivileged","metadata":{"name":"x"}},
 {"apiVersion":"policy/v1","kind":"PodDisruptionBudget","metadata":{"name":"x","namespace":"shop"}},
 {"apiVersion":"v1","kind":"Service","metadata":{"name":"x","namespace":"other"}}]}`

const kubeAuthYAML = `apiVersion: v1
kind: ConfigMap
metadata: {name: aws-auth, namespace: kube-system}
data:
  other: ` + marker + `
  mapRoles: |
    - rolearn: arn:aws:iam::111122223333:role/a/path/node-role
      username: system:node:{{EC2PrivateDNSName}}
      groups: &nodes [system:bootstrappers, system:nodes]
      note: ` + marker + `
    - rolearn: arn:aws:iam::111122223333:role/ops
      username: ops:{{SessionName}}
      groups: [system:masters]
    - username: nobody
  mapUsers: |
    - userarn: arn:aws:iam::111122223333:user/team/alice
      username: alice
`

const kubeReviewJSON = `{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","metadata":{"creationTimestamp":null},
 "spec":{"resourceAttributes":{"namespace":"shop","verb":"create","resource":"pods","subresource":"exec","name":"one"}},
 "status":{"allowed":true,"reason":"` + marker + `"}}`

const kubeAskerJSON = `{"kind":"SelfSubjectReview","apiVersion":"authentication.k8s.io/v1","metadata":{},
 "status":{"userInfo":{"username":"alice@corp.example","groups":["corp:developers","system:authenticated"],"extra":{"credential":["` + marker + `"]}}}}`

const kubeOtherReviewJSON = `{"kind":"LocalSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","metadata":{"namespace":"shop"},
 "spec":{"user":"Bob Smith","groups":["ops"],"extra":{"id":["` + marker + `"]},"resourceAttributes":{"verb":"get","group":"apps","resource":"deployments"}},
 "status":{"allowed":false,"denied":true}}`

func kubeExports() []string {
	return []string{kubePodsJSON, kubeBindingsJSON, kubeRolesYAML, kubeSecretsYAML, kubeWorkloadsYAML, kubeInfraJSON, kubeAuthYAML,
		kubeReviewJSON, kubeAskerJSON, kubeOtherReviewJSON}
}

// kubeRead reads one export and gives what Read says about it.
func kubeRead(t testing.TB, c *Collector, data string) (Source, error) {
	t.Helper()
	src, err := c.Read(context.Background(), Origin{}, strings.NewReader(data))
	text := saved(t, c)
	if strings.Contains(text, kubeEncoded) {
		t.Error("the encoded value of a Secret was kept")
	}
	checkKept(t, c)
	return src, err
}

func kubeSame(t testing.TB, what string, got, want any) {
	t.Helper()
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if !bytes.Equal(g, w) {
		t.Errorf("%s:\n got %s\nwant %s", what, g, w)
	}
}

func kubePtr[T any](v T) *T { return &v }

func TestKubeReadPods(t *testing.T) {
	c := collect(t, export{data: kubePodsJSON})
	kubeSame(t, "account", kept[kubeAccount](t, c, kindKubeAccount, "cluster shop reporter"), kubeAccount{
		Automount: kubePtr(false), UID: "00000000-0000-0000-0000-000000000001",
		Identity: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/shop-reporter"},
	})
	kubeSame(t, "pod", kept[kubeWorkload](t, c, kindKubeWorkload, "cluster shop Pod agent-x1"), kubeWorkload{
		Kind: "Pod", Name: "agent-x1", Owner: "DaemonSet/agent", Account: "reporter", Automount: kubePtr(true), Live: true, Node: "node-a",
		Labels: map[string]string{"app": "agent"}, HostNetwork: true, HostPID: true, HostIPC: true, UserSpace: true,
		RunAsUser: kubePtr(1000), NonRoot: kubePtr(true), HostProcess: true,
		Tokens: []string{"", "sts.amazonaws.com"}, Secrets: []string{"db", "debugging", "extra", "mail", "tls"},
		Containers: []kubeContainer{
			{Name: "main", Privileged: true, Escalation: kubePtr(false), Add: []string{"SYS_PTRACE"}, Drop: []string{"ALL"},
				RunAsUser: kubePtr(0), NonRoot: kubePtr(false), HostProcess: true, Devices: []string{""},
				Mounts: []kubeMount{{Path: "/var/log", ReadOnly: true}, {Path: "/etc", Type: "Directory", ReadOnly: true}, {Claim: "data"}}},
			{Name: "prepare", Init: true, Mounts: []kubeMount{{Path: "/etc/app/$(POD_NAME)", Type: "Directory"}, {Claim: "data", Path: "mysql"}, {Claim: "archive", ReadOnly: true}}},
			{Name: "debug"},
		},
	})
	kubeSame(t, "cluster", kept[kubeCluster](t, c, kindKubeCluster, "cluster"), kubeCluster{Seen: []string{"Pod", "ServiceAccount"}, Spaces: []string{"shop"}})
}

// What has ended for good is not there any more, and a sidecar is no init container.
func TestKubeReadContainers(t *testing.T) {
	c := collect(t, export{data: `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"db-0","namespace":"shop"},
 "spec":{"serviceAccountName":"db","containers":[{"name":"db","volumeMounts":[{"name":"db-token-x1y2z","mountPath":"/var/run/secrets/kubernetes.io/serviceaccount","readOnly":true}]}],
  "initContainers":[{"name":"sysctl"},{"name":"proxy","restartPolicy":"Always"}],
  "ephemeralContainers":[{"name":"old","securityContext":{"privileged":true}},{"name":"new"}],
  "volumes":[{"name":"db-token-x1y2z","secret":{"secretName":"db-token-x1y2z"}}]},
 "status":{"phase":"Running","ephemeralContainerStatuses":[{"name":"old","state":{"terminated":{"exitCode":0,"message":"` + marker + `"}}},{"name":"new","state":{"running":{}}}]}}`})
	kubeSame(t, "pod", kept[kubeWorkload](t, c, kindKubeWorkload, "cluster shop Pod db-0"), kubeWorkload{
		Kind: "Pod", Name: "db-0", Account: "db", Live: true, Tokens: []string{""}, Secrets: []string{"db-token-x1y2z"},
		Containers: []kubeContainer{{Name: "db"}, {Name: "sysctl", Init: true}, {Name: "proxy"}, {Name: "new"}},
	})
	// The same path without a Secret, and a Secret at another path, are no token.
	c = collect(t, export{data: `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"shop"},
 "spec":{"containers":[{"name":"a","volumeMounts":[{"name":"empty","mountPath":"/var/run/secrets/kubernetes.io/serviceaccount"},{"name":"tls","mountPath":"/tls"}]}],
  "volumes":[{"name":"empty","emptyDir":{}},{"name":"tls","secret":{"secretName":"tls"}}]},"status":{"phase":"Running"}}`})
	if got := kept[kubeWorkload](t, c, kindKubeWorkload, "cluster shop Pod p").Tokens; len(got) > 0 {
		t.Errorf("tokens: %q", got)
	}
}

// A container has what is in a volume only when it mounts the volume, and with subPath only what
// is below that.
func TestKubeReadMounted(t *testing.T) {
	const (
		tokens = `{"name":"cloud","projected":{"sources":[{"serviceAccountToken":{"path":"cloud/token","audience":"sts.amazonaws.com"}},{"secret":{"name":"extra"}},{"serviceAccountToken":{"path":"api"}},{"serviceAccountToken":{"path":"vault","audience":"vault"}},{"configMap":{"name":"ca"}}]}}`
		tls    = `{"name":"tls","secret":{"secretName":"tls"}}`
		both   = `"volumes":[` + tokens + `,` + tls + `]`
	)
	mount := func(volume, more string) string {
		return `{"volumeMounts":[{"name":"` + volume + `","mountPath":"/in"` + more + `}]}`
	}
	for _, tt := range []struct {
		name, spec      string
		tokens, secrets []string
	}{
		{"no container mounts them", `"containers":[{"name":"main"}],` + both, nil, nil},
		{"another volume", `"containers":[` + mount("other", "") + `],` + both, nil, nil},
		{"every source of a volume", `"containers":[` + mount("cloud", "") + `],` + both, []string{"", "sts.amazonaws.com", "vault"}, []string{"extra"}},
		{"a Secret", `"containers":[` + mount("tls", "") + `],` + both, nil, []string{"tls"}},
		{"the second container", `"containers":[{"name":"main"},` + mount("tls", "") + `],` + both, nil, []string{"tls"}},
		{"two containers", `"containers":[` + mount("cloud", "") + `,` + mount("cloud", "") + `,` + mount("tls", "") + `],` + both, []string{"", "sts.amazonaws.com", "vault"}, []string{"extra", "tls"}},
		{"an init container", `"containers":[{"name":"main"}],"initContainers":[` + mount("tls", "") + `],` + both, nil, []string{"tls"}},
		{"an ephemeral container", `"containers":[{"name":"main"}],"ephemeralContainers":[` + mount("cloud", "") + `],` + both, []string{"", "sts.amazonaws.com", "vault"}, []string{"extra"}},
		{"one token by subPath", `"containers":[` + mount("cloud", `,"subPath":"vault"`) + `],` + both, []string{"vault"}, []string{"extra"}},
		{"the directory of a token", `"containers":[` + mount("cloud", `,"subPath":"./cloud/"`) + `],` + both, []string{"sts.amazonaws.com"}, []string{"extra"}},
		{"a name that only begins like it", `"containers":[` + mount("cloud", `,"subPath":"clou"`) + `],` + both, nil, []string{"extra"}},
		{"another file", `"containers":[` + mount("cloud", `,"subPath":"ca.crt"`) + `],` + both, nil, []string{"extra"}},
		{"two files in two containers", `"containers":[` + mount("cloud", `,"subPath":"vault"`) + `,` + mount("cloud", `,"subPath":"api"`) + `],` + both, []string{"", "vault"}, []string{"extra"}},
		{"a file and the whole", `"containers":[` + mount("cloud", `,"subPath":"ca.crt"`) + `,` + mount("cloud", "") + `],` + both, []string{"", "sts.amazonaws.com", "vault"}, []string{"extra"}},
		{"the root", `"containers":[` + mount("cloud", `,"subPath":"."`) + `],` + both, []string{"", "sts.amazonaws.com", "vault"}, []string{"extra"}},
		{"a subPath with a variable", `"containers":[` + mount("cloud", `,"subPathExpr":"$(DIR)"`) + `],` + both, []string{"", "sts.amazonaws.com", "vault"}, []string{"extra"}},
		{"variables need no volume", `"containers":[{"env":[{"name":"A","valueFrom":{"secretKeyRef":{"name":"db","key":"a"}}}],"envFrom":[{"secretRef":{"name":"mail"}}]}],` + both, nil, []string{"db", "mail"}},
	} {
		c := collect(t, export{data: `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"shop"},"spec":{` + tt.spec + `},"status":{"phase":"Running"}}`})
		got := kept[kubeWorkload](t, c, kindKubeWorkload, "cluster shop Pod p")
		if !slices.Equal(got.Tokens, tt.tokens) || !slices.Equal(got.Secrets, tt.secrets) {
			t.Errorf("%s: tokens %q, Secrets %q", tt.name, got.Tokens, got.Secrets)
		}
	}
	// So a volume that nobody mounts gives a pod nothing.
	for name, want := range map[string]string{"other": "", "cloud": "static_snapshot"} {
		g := graphOf(t, collect(t, export{Origin{Cluster: "prod"}, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"shop"},
 "spec":{"serviceAccountName":"ci","automountServiceAccountToken":false,"containers":[` + mount(name, "") + `],` + both + `},"status":{"phase":"Running"}}`}))
		if got := related(g, kubeWorkloadID("prod", "shop", "Pod", "p"), "service account of a pod", kubeAccountID("prod", "shop", "ci")); got != want {
			t.Errorf("it mounts %s: %q", name, got)
		}
	}
}

func TestKubeReadWorkloads(t *testing.T) {
	c := collect(t, export{data: kubeWorkloadsYAML})
	kubeSame(t, "cron job", kept[kubeWorkload](t, c, kindKubeWorkload, "cluster ops CronJob nightly"), kubeWorkload{
		Kind: "CronJob", Name: "nightly", Account: "default", Automount: kubePtr(false), Labels: map[string]string{"azure.workload.identity/use": "true"},
		Tokens:     []string{"api://AzureADTokenExchange"},
		Containers: []kubeContainer{{Name: "main"}, {Name: "prepare", Privileged: true, Init: true}},
	})
	for key, want := range map[string]kubeWorkload{
		"ReplicaSet old":           {Account: "alias", Done: true},
		"Deployment web":           {Account: "default"}, // only a pod can be live
		"DaemonSet agent":          {Account: "default"},
		"StatefulSet db":           {Account: "default"},
		"ReplicationController rc": {Account: "default"},
		"Job once-":                {Account: "default", Done: true},
		"Job runs":                 {Account: "default"},
		"Job waits":                {Account: "default", Done: true},
		"Pod ended":                {Account: "default", Done: true, Live: true},
		"Pod planned":              {Account: "default"},
	} {
		want.Kind, want.Name, _ = strings.Cut(key, " ")
		kubeSame(t, key, kept[kubeWorkload](t, c, kindKubeWorkload, "cluster ops "+key), want)
	}
}

func TestKubeReadRBAC(t *testing.T) {
	c := collect(t, export{data: kubeBindingsJSON}, export{data: kubeRolesYAML})
	if !c.Sources[0].Partial || c.Sources[1].Partial || c.Sources[0].Hint != "" || c.Sources[1].Hint != kubeHintSpace {
		t.Errorf("sources: %+v", c.Sources)
	}
	kubeSame(t, "binding", kept[kubeBinding](t, c, kindKubeBinding, "cluster shop dev-edit"), kubeBinding{Role: "edit", Subjects: []kubeSubject{
		{Kind: "Group", Name: "corp:Developers"}, {Kind: "ServiceAccount", Name: "ci", Space: "build"}, {Kind: "ServiceAccount", Name: "here"}}})
	kubeSame(t, "orphan", kept[kubeBinding](t, c, kindKubeBinding, "cluster shop orphan"), kubeBinding{Role: "does-not-exist", OfSpace: true})
	kubeSame(t, "cluster binding", kept[kubeBinding](t, c, kindKubeBinding, "cluster  managers"), kubeBinding{Role: "role manager", Shipped: true, Subjects: []kubeSubject{
		{Kind: "ServiceAccount", Name: "deployer", Space: "build"}, {Kind: "ServiceAccount", Name: "no-namespace-never-matches"},
		{Kind: "User", Name: "system:serviceaccount:build:other"}}})
	// A blank in the name of a role is legal, and split still finds the name.
	kubeSame(t, "parts", split("cluster  role manager", 3), []string{"cluster", "", "role manager"})
	kubeSame(t, "role", kept[kubeRole](t, c, kindKubeRole, "cluster  role manager"), kubeRole{
		Labels: []string{"a=1", "kubernetes.io/bootstrapping=rbac-defaults"}, Rules: []kubeRule{
			{Verbs: []string{"bind"}, Groups: []string{"", "rbac.authorization.k8s.io"}, Resources: []string{"clusterroles"}, Names: []string{"cluster-admin", ""}},
			{Verbs: []string{"get"}},
		}})
	kubeSame(t, "aggregated role", kept[kubeRole](t, c, kindKubeRole, "cluster  monitoring"), kubeRole{Aggregate: []kubeSelector{
		{Labels: map[string]string{"corp.example/monitoring": "true"}, Terms: []kubeTerm{{Key: "tier", Operator: "In", Values: []string{"a", "b"}}}}, {}}})
	kubeSame(t, "role without namespace", kept[kubeRole](t, c, kindKubeRole, "cluster default local"), kubeRole{})
}

func TestKubeReadInfrastructure(t *testing.T) {
	c := collect(t, export{data: kubeInfraJSON}, export{data: kubeSecretsYAML}, export{data: kubeAuthYAML})
	if src := c.Sources[0]; src.Records != 13 || src.Skipped != 2 {
		t.Errorf("source: %+v", src)
	}
	kubeSame(t, "node", kept[kubeNode](t, c, kindKubeNode, "cluster node-a"), kubeNode{
		Provider: "aws:///eu-test-1a/i-0123456789abcdef0", Kubelet: "v1.34.2", Runtime: "containerd://2.1.0",
		Labels: map[string]string{"cloud.google.com/gke-nodepool": "p1", "iam.gke.io/gke-metadata-server-enabled": "true"},
	})
	for _, name := range []string{"cp-1", "cp-2"} {
		kubeSame(t, name, kept[kubeNode](t, c, kindKubeNode, "cluster "+name), kubeNode{Control: true})
	}
	kubeSame(t, "namespaces", load[kubeSpace](c, kindKubeSpace), map[string]kubeSpace{"cluster shop": {}, "cluster ops": {Enforce: "baseline"}})
	kubeSame(t, "volumes", load[kubeVolume](c, kindKubeVolume), map[string]kubeVolume{"cluster pv-a": {"/data"}, "cluster pv-b": {"/mnt/disk"}, "cluster pv-c": {}})
	kubeSame(t, "claim", kept[kubeClaim](t, c, kindKubeClaim, "cluster shop data"), kubeClaim{Volume: "pv-a"})
	kubeSame(t, "network", kept[kubeNetwork](t, c, kindKubeNetwork, "cluster shop no-metadata"), kubeNetwork{
		Pods: kubeSelector{Labels: map[string]string{"app": "agent"}}, Egress: true})
	kubeSame(t, "secrets", load[kubeSecret](c, kindKubeSecret), map[string]kubeSecret{
		"cluster shop reporter-token": {Account: "reporter"}, "cluster shop db": {},
	})
	kubeSame(t, "cluster", kept[kubeCluster](t, c, kindKubeCluster, "cluster"), kubeCluster{
		Seen:      []string{"ConfigMap", "Namespace", "NetworkPolicy", "Node", "PersistentVolume", "PersistentVolumeClaim", "Secret"},
		Spaces:    []string{"kube-system", "shop"},
		Admission: true, Networks: true,
		Mappings: []kubeMapped{
			{"arn:aws:iam::111122223333:role/node-role", "system:node:{{EC2PrivateDNSName}}", []string{"system:bootstrappers", "system:nodes"}, false},
			{"arn:aws:iam::111122223333:role/ops", "ops:{{SessionName}}", []string{"system:masters"}, false},
			{"arn:aws:iam::111122223333:user/team/alice", "alice", nil, true},
		},
	})
}

func TestKubeReadReviews(t *testing.T) {
	reviews := func(c *Collector) []kubeReview {
		var out []kubeReview
		for _, v := range inOrder(load[kubeReview](c, kindKubeReview)) {
			out = append(out, v)
		}
		return out
	}
	want := kubeReview{Self: true, Verb: "create", Resource: "pods/exec", Space: "shop", Name: "one", Allowed: true}

	c := collect(t, export{data: kubeReviewJSON})
	kubeSame(t, "own review", reviews(c), []kubeReview{want})
	if c.Sources[0].Hint != kubeHintAsker {
		t.Errorf("nobody is told to name the subject: %+v", c.Sources[0])
	}

	c = collect(t, export{data: kubeAskerJSON}, export{data: kubeReviewJSON})
	kubeSame(t, "cluster", kept[kubeCluster](t, c, kindKubeCluster, "cluster"), kubeCluster{
		Seen: []string{"SelfSubjectAccessReview", "SelfSubjectReview"}, User: "alice@corp.example", Groups: []string{"corp:developers", "system:authenticated"}})
	if c.Sources[1].Hint != "" {
		t.Errorf("the asker is known: %+v", c.Sources[1])
	}

	want.User = "carol"
	c = collect(t, export{Origin{Subject: "carol"}, kubeReviewJSON}, export{Origin{Subject: "carol"}, strings.Replace(kubeReviewJSON, "true", "false", 1)})
	want.Allowed = false
	kubeSame(t, "the last answer to the same question", reviews(c), []kubeReview{want})
	if c.Sources[0].Hint != "" {
		t.Errorf("the subject is named: %+v", c.Sources[0])
	}

	c = collect(t, export{data: kubeOtherReviewJSON})
	bob := kubeReview{User: "Bob Smith", Groups: []string{"ops"}, Verb: "get", Group: "apps", Resource: "deployments", Space: "shop"}
	kubeSame(t, "review of another user", reviews(c), []kubeReview{bob})
	bob.User = ""
	c = collect(t, export{Origin{Subject: "carol"}, strings.Replace(kubeOtherReviewJSON, `"user":"Bob Smith",`, "", 1)})
	kubeSame(t, "review of a group", reviews(c), []kubeReview{bob})
}

// TestKubeReadReviewUnknown has reviews that do not answer the question that would be kept.
func TestKubeReadReviewUnknown(t *testing.T) {
	const head = `{"kind":"SubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":`
	for name, data := range map[string]string{
		"no answer":       head + `{"user":"a","resourceAttributes":{"verb":"get","resource":"pods"}}}`,
		"odd answer":      head + `{"user":"a","resourceAttributes":{"verb":"get","resource":"pods"}},"status":{"allowed":[]}}`,
		"conditional":     head + `{"user":"a","resourceAttributes":{"verb":"get","resource":"pods"}},"status":{"allowed":false,"conditionalDecision":{}}}`,
		"for a selection": head + `{"user":"a","resourceAttributes":{"verb":"list","resource":"pods","labelSelector":{"rawSelector":"a=b"}}},"status":{"allowed":true}}`,
		"for one field":   head + `{"user":"a","resourceAttributes":{"verb":"list","resource":"pods","fieldSelector":{}}},"status":{"allowed":true}}`,
		"nobody":          head + `{"groups":[],"resourceAttributes":{"verb":"get","resource":"pods"}},"status":{"allowed":true}}`,
		"a URL":           head + `{"user":"a","nonResourceAttributes":{"verb":"get","path":"/metrics"}},"status":{"allowed":true}}`,
	} {
		c := NewCollector(Limits{})
		if src, _ := kubeRead(t, c, data); src.Records != 0 || len(c.entries) != 0 {
			t.Errorf("%s: %+v %s", name, src, saved(t, c))
		}
	}
}

func TestKubeReadEgress(t *testing.T) {
	for spec, want := range map[string]kubeNetwork{
		`{"podSelector":{}}`:                                                                               {},
		`{"policyTypes":["Ingress"],"egress":[{}]}`:                                                        {},
		`{"egress":[{}]}`:                                                                                  {Egress: true, Open: true},
		`{"policyTypes":["Ingress","Egress"]}`:                                                             {Egress: true},
		`{"policyTypes":["Egress"],"egress":null}`:                                                         {Egress: true},
		`{"policyTypes":["Egress"],"egress":"x"}`:                                                          {Egress: true, Open: true},
		`{"egress":[{"to":[]}]}`:                                                                           {Egress: true, Open: true},
		`{"egress":[{"to":[{"podSelector":{}}]}]}`:                                                         {Egress: true},
		`{"egress":[{"to":[{"namespaceSelector":{}}]}]}`:                                                   {Egress: true},
		`{"egress":[{"to":[{"later":{}}]}]}`:                                                               {Egress: true, Open: true},
		`{"egress":[{"ports":[{"port":53}]}]}`:                                                             {Egress: true},
		`{"egress":[{"ports":[{"port":"http"}]}]}`:                                                         {Egress: true, Open: true},
		`{"egress":[{"ports":[{"port":80}]}]}`:                                                             {Egress: true, Open: true},
		`{"egress":[{"ports":[{"port":1,"endPort":99}]}]}`:                                                 {Egress: true, Open: true},
		`{"egress":[{"ports":[{"port":1,"endPort":79}]}]}`:                                                 {Egress: true},
		`{"egress":[{"ports":[{"port":80,"protocol":"UDP"}]}]}`:                                            {Egress: true},
		`{"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]}]}`:                                          {Egress: true},
		`{"egress":[{"to":[{"ipBlock":{"cidr":"169.254.0.0/16"}}]}]}`:                                      {Egress: true, Open: true},
		`{"egress":[{"to":[{"ipBlock":{"cidr":"odd"}}]}]}`:                                                 {Egress: true, Open: true},
		`{"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8","169.254.0.0/16"]}}]}]}`:  {Egress: true},
		`{"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8"]}}]}]}`:                   {Egress: true, Open: true},
		`{"egress":[{"to":[{"podSelector":{}}]},{"to":[{"podSelector":{}},{"ipBlock":{"cidr":"::/0"}}]}]}`: {Egress: true},
		`{"egress":[{"to":[{"podSelector":{}}]},{"to":[{"ipBlock":{"cidr":"169.254.169.254/32"}}]}]}`:      {Egress: true, Open: true},
	} {
		c := collect(t, export{data: `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"n","namespace":"s"},"spec":` + spec + `}`})
		kubeSame(t, spec, kept[kubeNetwork](t, c, kindKubeNetwork, "cluster s n"), want)
	}
}

func TestKubeReadPolicies(t *testing.T) {
	for kind, want := range map[string]kubeCluster{
		"cilium.io/v2 CiliumNetworkPolicy":                                   {Networks: true},
		"crd.projectcalico.org/v1 NetworkPolicy":                             {Networks: true},
		"kyverno.io/v1 ClusterPolicy":                                        {Admission: true},
		"constraints.gatekeeper.sh/v1beta1 K8sNoPrivileged":                  {Admission: true},
		"admissionregistration.k8s.io/v1 ValidatingAdmissionPolicyBinding":   {Admission: true},
		"admissionregistration.k8s.io/v1 ValidatingWebhookConfiguration nil": {},
		"policy/v1 PodDisruptionBudget nil":                                  {},
	} {
		parts := strings.Fields(kind)
		c := NewCollector(Limits{})
		_, err := kubeRead(t, c, `{"apiVersion":"`+parts[0]+`","kind":"`+parts[1]+`","metadata":{"name":"x"}}`)
		if (err != nil) != (len(parts) > 2) {
			t.Errorf("%s: %v", kind, err)
		}
		var got kubeCluster
		c.get(kindKubeCluster, "cluster", &got)
		kubeSame(t, kind, got, want)
	}
}

// TestKubeReadUnknown checks that a value of the wrong type is unknown, and not off.
func TestKubeReadUnknown(t *testing.T) {
	c := collect(t, export{data: `[
	 {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"a","namespace":"s","labels":[]},"automountServiceAccountToken":["false"],"secrets":5},
	 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"s","ownerReferences":{}},"spec":{"automountServiceAccountToken":5,"hostUsers":null,
	   "securityContext":{"runAsUser":"root","runAsNonRoot":{}},"volumes":[7,{"projected":{"sources":[{"serviceAccountToken":3}]}}],
	   "containers":[null,{"name":"c","securityContext":{"allowPrivilegeEscalation":[],"runAsUser":1.5}}]}},
	 {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"r","namespace":"s"},"rules":[{"verbs":{},"apiGroups":"apps"},3]}]`})
	kubeSame(t, "account", kept[kubeAccount](t, c, kindKubeAccount, "cluster s a"), kubeAccount{})
	kubeSame(t, "pod", kept[kubeWorkload](t, c, kindKubeWorkload, "cluster s Pod p"), kubeWorkload{
		Kind: "Pod", Name: "p", Account: "default", Containers: []kubeContainer{{}, {Name: "c"}}})
	kubeSame(t, "role", kept[kubeRole](t, c, kindKubeRole, "cluster s r"), kubeRole{Rules: []kubeRule{{Groups: []string{"apps"}}, {}}})
}

func TestKubeReadRefused(t *testing.T) {
	const binding = `{"metadata":{"name":"b","namespace":"s"},"roleRef":{"kind":"Role","name":"r"}}`
	for name, x := range map[string]struct{ data, want string }{
		"status":       {`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"` + marker + `","reason":"Forbidden","code":403}`, "error message"},
		"table":        {`{"kind":"Table","apiVersion":"meta.k8s.io/v1","columnDefinitions":[],"rows":[{"cells":["` + marker + `"]}]}`, "a table"},
		"watch":        {`{"type":"DELETED","object":{"kind":"Pod","apiVersion":"v1"}}`, "stream of changes"},
		"rules review": {`{"kind":"SelfSubjectRulesReview","apiVersion":"authorization.k8s.io/v1","spec":{},"status":{"resourceRules":[{"verbs":["*"]}],"incomplete":true}}`, "which namespace"},
		"kubeconfig": {"apiVersion: v1\nclusters:\n- cluster: {server: https://api.corp.example, certificate-authority-data: " + marker + "}\n  name: c\n" +
			"kind: Config\nusers:\n- name: u\n  user: {token: " + marker + "}\n", "kubeconfig"},
		"no version":  {`{"kind":"Pod","metadata":{"name":"p"},"spec":{}}`, "none of the known"},
		"another Job": {`{"kind":"Job","apiVersion":"run.googleapis.com/v1","metadata":{"name":"p"},"spec":{"template":{"spec":{}}}}`, "none of the known"},
	} {
		c := NewCollector(Limits{})
		src, err := kubeRead(t, c, x.data)
		if err == nil || !strings.Contains(err.Error(), x.want) || strings.Contains(err.Error()+src.Hint, marker) || len(c.entries) != 0 {
			t.Errorf("%s: %+v %v %s", name, src, err, saved(t, c))
		}
	}
	for data, hint := range map[string]string{
		`{"kind":"Namespace","apiVersion":"v1","metadata":{}}`:                                                                                                             hintNothing,
		`{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":"p","namespace":"s"},"spec":{}}`:                                                                   hintNothing, // no template
		`{"kind":"RoleBindingList","apiVersion":"rbac.authorization.k8s.io/v1","items":[` + strings.Replace(binding, `"s"`, `"s t"`, 1) + `]}`:                             hintNothing,
		`{"kind":"PodList","apiVersion":"v1","items":null}`:                                                                                                                kubeHintEmpty,
		`{"kind":"PodList","apiVersion":"v1","items":[]}`:                                                                                                                  "",
		`{"kind":"ConfigMapList","apiVersion":"v1","items":[{"metadata":{"name":"aws-auth","namespace":"shop"},"data":{"mapRoles":"- rolearn: x","k":"` + marker + `"}}]}`: kubeHintConfigMap,
	} {
		c := NewCollector(Limits{})
		if src, err := kubeRead(t, c, data); err != nil || src.Hint != hint || src.Records != 0 || len(c.entries) != 0 {
			t.Errorf("%s: %+v %v", data, src, err)
		}
	}
	// The kind of a list can stand behind its objects.
	c := collect(t, export{data: `{"items":[` + binding + `],"kind":"RoleBindingList","apiVersion":"rbac.authorization.k8s.io/v1"}`})
	kept[kubeBinding](t, c, kindKubeBinding, "cluster s b")
}

func TestKubeReadMappings(t *testing.T) {
	auth := func(roles string) string {
		raw, _ := json.Marshal(roles)
		return `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"aws-auth","namespace":"kube-system"},"data":{"mapUsers":"- userarn: u","mapRoles":` + string(raw) + `}}`
	}
	bomb := "- &a [x,x,x,x,x,x,x,x,x,x]\n- &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\n- [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
	for name, roles := range map[string]string{
		"not YAML": "a: [" + marker, "aliases": bomb + "- [" + strings.Repeat("*b,", 20) + "]", "too large": strings.Repeat("#", 1<<20+1), "no list": "a: b", "empty": "# nothing",
	} {
		c := collect(t, export{data: auth(roles)})
		kubeSame(t, name, kept[kubeCluster](t, c, kindKubeCluster, "cluster").Mappings, []kubeMapped{{Principal: "u", Users: true}})
		if odd := name != "empty"; odd != (c.left[leftType] > 0) {
			t.Errorf("%s: left out: %v", name, c.left)
		}
	}
}

// The ConfigMap that was read last says who gets in, also when that is nobody. What cannot be
// read says nothing.
func TestKubeReadMappingsAgain(t *testing.T) {
	const role, user = "arn:aws:iam::111122223333:role/ops", "arn:aws:iam::111122223333:user/dana"
	auth := func(data string) string {
		return `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"aws-auth","namespace":"kube-system"}` + data + `}`
	}
	first := auth(`,"data":{"mapRoles":"- {rolearn: '` + role + `', groups: ['system:masters']}","mapUsers":"- {userarn: '` + user + `', groups: ['system:masters']}"}`)
	for _, tt := range []struct {
		name, data  string
		roles, user bool // what is still known
	}{
		{"empty lists", `,"data":{"mapRoles":"[]","mapUsers":"[]"}`, false, false},
		{"empty texts", `,"data":{"mapRoles":"","mapUsers":""}`, false, false},
		{"comments only", `,"data":{"mapRoles":"# none","mapUsers":"# none\n"}`, false, false},
		{"empty values", `,"data":{"mapRoles":null,"mapUsers":null}`, false, false},
		{"another key only", `,"data":{"mapAccounts":"[]"}`, false, false},
		{"empty data", `,"data":{}`, false, false},
		{"no data", ``, false, false},
		{"null data", `,"data":null`, false, false},
		{"data of another type", `,"data":"x"`, true, true},
		{"two broken lists", `,"data":{"mapRoles":"a: [","mapUsers":"a: b"}`, true, true},
		{"lists that are no text", `,"data":{"mapRoles":[],"mapUsers":{}}`, true, true},
		{"entries that say nothing", `,"data":{"mapRoles":"- x","mapUsers":"- {groups: [a]}"}`, true, true},
		{"broken roles and no users", `,"data":{"mapRoles":"a: [","mapUsers":"[]"}`, true, false},
		{"no roles and broken users", `,"data":{"mapRoles":"[]","mapUsers":"a: ["}`, false, true},
		{"broken roles alone", `,"data":{"mapRoles":"a: b"}`, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := collect(t, export{data: first})
			src, err := kubeRead(t, c, auth(tt.data))
			if known := !tt.roles || !tt.user; err != nil || src.Records > 0 != known {
				t.Errorf("%+v, %v", src, err)
			}
			if odd := tt.roles || tt.user; odd != (c.left[leftType] > 0) {
				t.Errorf("left out: %v", c.left)
			}
			var got []string
			for _, m := range kept[kubeCluster](t, c, kindKubeCluster, "cluster").Mappings {
				got = append(got, m.Principal)
			}
			g := graphOf(t, c)
			for principal, want := range map[string]bool{role: tt.roles, user: tt.user} {
				if slices.Contains(got, principal) != want || reaches(g, principal, "k8s:cluster:administrator") != want {
					t.Errorf("%s: want %v, kept %q", principal, want, got)
				}
			}
		})
	}
	// A list that is broken now is replaced as soon as it can be read, and the other one stays.
	c := collect(t, export{data: first}, export{data: auth(`,"data":{"mapRoles":"a: [","mapUsers":"- userarn: u"}`)}, export{data: auth(`,"data":{"mapRoles":"- rolearn: r","mapUsers":"a: ["}`)})
	if got := kept[kubeCluster](t, c, kindKubeCluster, "cluster").Mappings; len(got) != 2 || !slices.ContainsFunc(got, func(m kubeMapped) bool { return m.Principal == "r" }) || !slices.ContainsFunc(got, func(m kubeMapped) bool { return m.Principal == "u" }) {
		t.Errorf("%+v", got)
	}
}

// A cluster with aws-auth runs on EKS, also when nobody is in it: whoever may change it can let
// somebody in.
func TestKubeReadMappingsNobody(t *testing.T) {
	c := collect(t, export{Origin{Cluster: "prod"}, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"aws-auth","namespace":"kube-system"},"data":{"mapRoles":"[]"}}`})
	kubeAt{t, c}.grant("kube-system", "r", kubeAlice, kubeRules("patch", "", "configmaps"))
	if g := graphOf(t, c); related(g, "k8s:prod:user:alice", kubeMapPrincipals.name, kubeAdminOf) != "conditional" {
		t.Errorf("%q", edgeList(g))
	}
}

func TestKubeReadClusters(t *testing.T) {
	c := collect(t, export{Origin{Cluster: "corp prod"}, kubeReviewJSON}, export{Origin{Cluster: "corp prod"}, kubeInfraJSON},
		export{Origin{Cluster: "test"}, kubePodsJSON}, export{Origin{Cluster: "test"}, kubeWorkloadsYAML}, export{Origin{Cluster: "test"}, kubeBindingsJSON})
	kept[kubeNode](t, c, kindKubeNode, "corp-prod node-a")
	kept[kubeWorkload](t, c, kindKubeWorkload, "test shop Pod agent-x1")
	kubeSame(t, "namespaces", kept[kubeCluster](t, c, kindKubeCluster, "test").Spaces, []string{"ops", "shop"})

	// What is known of a cluster goes on after a restart.
	again := NewCollector(Limits{})
	if err := again.Restore(context.Background(), strings.NewReader(saved(t, c))); err != nil {
		t.Fatal(err)
	}
	if _, err := again.Read(context.Background(), Origin{Cluster: "test"}, strings.NewReader(kubeInfraJSON)); err != nil {
		t.Fatal(err)
	}
	if seen := kept[kubeCluster](t, again, kindKubeCluster, "test").Seen; !slices.Contains(seen, "Pod") || !slices.Contains(seen, "Node") {
		t.Errorf("kinds: %v", seen)
	}
}

// TestKubeReadWrongTypes puts values of all types in every place of the exports.
func TestKubeReadWrongTypes(t *testing.T) {
	odd := []any{nil, true, 5, "x", []any{nil, 5, "x", []any{}, map[string]any{}}, map[string]any{}, map[string]any{"name": 5}}
	for _, data := range kubeExports() {
		for _, doc := range kubeDocuments(t, data) {
			var visit func(v any, set func(any))
			visit = func(v any, set func(any)) {
				for _, one := range odd {
					set(one)
					raw, _ := json.Marshal(doc)
					c := NewCollector(Limits{})
					_, _ = c.Read(context.Background(), Origin{}, bytes.NewReader(raw))
					if len(c.entries) > 0 {
						checkKept(t, c)
					}
				}
				set(v)
				switch v := v.(type) {
				case map[string]any:
					for key, value := range v {
						visit(value, func(x any) { v[key] = x })
					}
				case []any:
					for i, value := range v {
						visit(value, func(x any) { v[i] = x })
					}
				}
			}
			for key, value := range doc {
				visit(value, func(x any) { doc[key] = x })
			}
		}
	}
}

// kubeDocuments gives the documents of an export, in which only the first one can be a list.
func kubeDocuments(t testing.TB, data string) []map[string]any {
	t.Helper()
	var out []map[string]any
	c := NewCollector(Limits{})
	c.lists = map[string]bool{}
	c.shapes = []shape{{read: func(_ *Collector, r *record) bool {
		var doc map[string]any
		if err := json.Unmarshal(r.raw, &doc); err != nil {
			t.Fatal(err)
		}
		out = append(out, doc)
		return true
	}}}
	if _, err := c.Read(context.Background(), Origin{}, strings.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestKubeReadHostile(t *testing.T) {
	many := strings.Repeat("{},", 300_000) + "{}"
	half := many[:len(many)/6*3-1]
	parts := strings.Repeat(`{"subPath":"a"},`, 150_000) + `{"subPath":"b"}`
	tokens := strings.Repeat(`{"serviceAccountToken":{"path":"c"}},`, 3000) + "{}"
	start := time.Now()
	for name, data := range map[string]string{
		"containers": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"s"},"spec":{"containers":[` + half + `],"volumes":[` + half + `]}}`,
		"mounts":     `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"s"},"spec":{"containers":[{"volumeMounts":[` + parts + `]}],"volumes":[` + half + `]}}`,
		"parts":      `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"s"},"spec":{"containers":[{"volumeMounts":[` + parts + `]}],"volumes":[{"projected":{"sources":[` + tokens + `]}}]}}`,
		"rules":      `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r"},"rules":[` + many + `]}`,
		"subjects":   `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r"},"subjects":[` + many + `]}`,
	} {
		c := NewCollector(Limits{})
		if _, err := c.Read(context.Background(), Origin{}, strings.NewReader(data)); err != nil || (c.left[kubeLeftMounts] > 0) != (name == "mounts" || name == "parts") {
			t.Errorf("%s: %v, left out: %v", name, err, c.left)
		}
		if text := saved(t, c); len(text) > 5<<19 {
			t.Errorf("%s: %d bytes are kept", name, len(text))
		}
	}
	if took := time.Since(start); took > time.Minute {
		t.Errorf("it took %v", took)
	}
}

// TestKubeReadShapes makes sure that no kind of another provider's format is taken.
func TestKubeReadShapes(t *testing.T) {
	for _, s := range kubeShapes() {
		if (s.read == nil) == (s.refuse == "") || s.when == nil || s.kind == "" {
			t.Errorf("shape: %+v", s)
		}
		if s.when(&record{own: props{"kind": json.RawMessage(`"compute#instance"`), "id": json.RawMessage(`"1"`)}, list: s.list}) {
			t.Errorf("%s takes an instance of Google Cloud", s.kind)
		}
	}
}

func FuzzKubeRead(f *testing.F) {
	for _, data := range kubeExports() {
		f.Add([]byte(data))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c := NewCollector(Limits{FileBytes: 1 << 20})
		src, err := c.Read(context.Background(), Origin{}, bytes.NewReader(data))
		if err != nil && strings.Contains(err.Error(), marker) || strings.Contains(src.Hint, marker) {
			t.Errorf("a secret is shown: %+v %v", src, err)
		}
		again := NewCollector(Limits{})
		text := saved(t, c)
		if err := again.Restore(context.Background(), strings.NewReader(text)); err != nil || saved(t, again) != text {
			t.Errorf("the snapshot does not come back: %v", err)
		}
	})
}

func BenchmarkKubeRead(b *testing.B) {
	list := kubeDocuments(b, kubePodsJSON)[0]["items"].([]any)
	pod := list[1].(map[string]any)
	var data bytes.Buffer
	data.WriteString(`{"apiVersion":"v1","kind":"List","items":[`)
	for i := range 20_000 {
		pod["metadata"].(map[string]any)["name"] = fmt.Sprintf("pod-%d", i)
		pod["metadata"].(map[string]any)["namespace"] = fmt.Sprintf("space-%d", i%1000)
		raw, _ := json.Marshal(pod)
		data.Write(raw)
		data.WriteByte(',')
	}
	data.WriteString(`{}]}`)
	b.SetBytes(int64(data.Len()))
	for b.Loop() {
		c := NewCollector(Limits{})
		if src, err := c.Read(context.Background(), Origin{}, bytes.NewReader(data.Bytes())); err != nil || src.Records != 20_000 {
			b.Fatal(src, err)
		}
	}
}
