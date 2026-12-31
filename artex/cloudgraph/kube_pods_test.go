package cloudgraph

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func (a kubeAt) workload(w kubeWorkload) string {
	a.t.Helper()
	if w.Account == "" {
		w.Account = "default"
	}
	a.put(kindKubeWorkload, w, "shop", w.Kind, w.Name)
	return kubeWorkloadID("prod", "shop", w.Kind, w.Name)
}

func TestKubePodToken(t *testing.T) {
	on, off := true, false
	const name = "service account of a pod"
	deploy := kubeWorkload{Kind: "Deployment", Name: "api", Account: "ci"}
	pod := kubeWorkload{Kind: "Pod", Name: "api", Account: "ci", Live: true}
	with := func(w kubeWorkload, change func(*kubeWorkload)) kubeWorkload { change(&w); return w }
	tests := []struct {
		name    string
		w       kubeWorkload
		account *kubeAccount
		kind    string
		want    string
	}{
		{"nothing is set", deploy, &kubeAccount{}, name, "static_snapshot"},
		{"the account is not known", deploy, nil, name, "conditional"},
		{"the account switches it off", deploy, &kubeAccount{Automount: &off}, name, ""},
		{"the pod counts more, on", with(deploy, func(w *kubeWorkload) { w.Automount = &on }), &kubeAccount{Automount: &off}, name, "static_snapshot"},
		{"the pod counts more, off", with(deploy, func(w *kubeWorkload) { w.Automount = &off }), &kubeAccount{Automount: &on}, name, ""},
		{"a projected token", with(deploy, func(w *kubeWorkload) { w.Automount = &off; w.Tokens = []string{"vault", ""} }), &kubeAccount{}, name, "static_snapshot"},
		{"a token for somebody else", with(deploy, func(w *kubeWorkload) { w.Automount = &off; w.Tokens = []string{"sts.amazonaws.com"} }), &kubeAccount{}, name, ""},
		{"a token for the name of the API server", with(deploy, func(w *kubeWorkload) {
			w.Automount = &off
			w.Tokens = []string{"https://kubernetes.default.svc.cluster.local"}
		}), &kubeAccount{}, "projected service account token", "conditional"},
		{"a running pod with the volume", with(pod, func(w *kubeWorkload) { w.Tokens = []string{""} }), &kubeAccount{Automount: &off}, name, "static_snapshot"},
		{"a running pod without it", pod, &kubeAccount{Automount: &on}, name, ""},
		{"a pod that has ended", with(pod, func(w *kubeWorkload) { w.Tokens = []string{""}; w.Done = true }), &kubeAccount{}, name, ""},
		{"a pod that is only written down", with(pod, func(w *kubeWorkload) { w.Live = false }), &kubeAccount{}, name, "static_snapshot"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := kubeNew(t)
			if tt.account != nil {
				a.put(kindKubeAccount, *tt.account, "shop", "ci")
			}
			from := a.workload(tt.w)
			g := graphOf(t, a.c)
			if got := related(g, from, tt.kind, kubeAccountID("prod", "shop", "ci")); got != tt.want {
				t.Errorf("%q, want %q: %v", got, tt.want, edgeList(g))
			}
		})
	}

	// The token in a Secret can be that of another account.
	a := kubeNew(t)
	a.put(kindKubeSecret, kubeSecret{Account: "robot"}, "shop", "robot-token")
	a.put(kindKubeSecret, kubeSecret{}, "shop", "db")
	from := a.workload(kubeWorkload{Kind: "Pod", Name: "api", Account: "ci", Live: true, Secrets: []string{"db", "robot-token"}})
	g := graphOf(t, a.c)
	if related(g, from, "Secret with a service account token", kubeAccountID("prod", "shop", "robot")) != "static_snapshot" {
		t.Errorf("the token in a Secret is lost: %v", edgeList(g))
	}
}

func TestKubeEscapes(t *testing.T) {
	root, user, yes, off := 0, 1000, true, false
	const sure, perhaps = "static_snapshot", "conditional"
	const added, pathKind = "added capability", "hostPath"
	caps := func(names ...string) kubeWorkload {
		return kubeWorkload{RunAsUser: &root, Containers: []kubeContainer{{Name: "main", Add: names}}}
	}
	mount := func(p string, readOnly bool) kubeWorkload {
		return kubeWorkload{RunAsUser: &root, Containers: []kubeContainer{{Name: "main", Mounts: []kubeMount{{Path: p, ReadOnly: readOnly}}}}}
	}
	claims := func(mounts ...kubeMount) kubeWorkload {
		return kubeWorkload{RunAsUser: &root, Containers: []kubeContainer{{Name: "main", Mounts: mounts}}}
	}
	with := func(w kubeWorkload, change func(*kubeWorkload)) kubeWorkload { change(&w); return w }
	tests := []struct {
		name string
		w    kubeWorkload
		kind string
		want string
	}{
		{"privileged", kubeWorkload{Containers: []kubeContainer{{Name: "a"}, {Name: "b", Privileged: true}}}, "privileged container", sure},
		{"privileged as another user", kubeWorkload{RunAsUser: &user, Containers: []kubeContainer{{Name: "a", Privileged: true}}}, "privileged container", perhaps},
		{"privileged while the pod starts", kubeWorkload{Containers: []kubeContainer{{Name: "a"}, {Name: "b", Privileged: true, Init: true}}}, "privileged container", perhaps},
		{"privileged while the pod starts and after", kubeWorkload{Containers: []kubeContainer{{Name: "a", Privileged: true, Init: true}, {Name: "b", Privileged: true}}}, "privileged container", sure},
		{"privileged in a user namespace", kubeWorkload{UserSpace: true, Containers: []kubeContainer{{Name: "a", Privileged: true}}}, "privileged container", ""},
		{"host process of the pod", kubeWorkload{HostProcess: true, Containers: []kubeContainer{{Name: "a"}}}, "hostProcess container", sure},
		{"host process of a container", kubeWorkload{Containers: []kubeContainer{{Name: "a", HostProcess: true}}}, "hostProcess container", sure},
		{"block device", kubeWorkload{Containers: []kubeContainer{{Name: "a", Devices: []string{""}}}}, "raw block device", perhaps},
		{"block device of a volume elsewhere", kubeWorkload{Containers: []kubeContainer{{Name: "a", Devices: []string{"cloud"}}}}, "raw block device", ""},
		{"block device of a volume on a node", kubeWorkload{Containers: []kubeContainer{{Name: "a", Devices: []string{"data"}}}}, "raw block device", perhaps},
		{"block device by path", kubeWorkload{Containers: []kubeContainer{{Mounts: []kubeMount{{Path: "/dev/sdb", Type: "BlockDevice"}}}}}, "raw block device", perhaps},

		{"SYS_ADMIN", caps("SYS_ADMIN"), added, sure},
		{"SYS_MODULE", caps("SYS_MODULE"), added, sure},
		{"SYS_RAWIO", caps("SYS_RAWIO"), added, perhaps},
		{"ALL", caps("all"), added, sure},
		{"ALL and drop ALL", with(caps("ALL"), func(w *kubeWorkload) { w.Containers[0].Drop = []string{"ALL"} }), added, ""},
		{"drop ALL and add one", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.Containers[0].Drop = []string{"ALL"} }), added, sure},
		{"added and dropped", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.Containers[0].Drop = []string{"SYS_ADMIN"} }), added, ""},
		{"NET_ADMIN and BPF", caps("NET_ADMIN", "BPF"), added, ""},
		{"SYS_PTRACE alone", caps("SYS_PTRACE"), added, ""},
		{"SYS_PTRACE and hostPID", with(caps("SYS_PTRACE"), func(w *kubeWorkload) { w.HostPID = true }), added, sure},
		{"hostPID alone", kubeWorkload{HostPID: true, Containers: []kubeContainer{{Name: "a"}}}, added, ""},
		{"DAC_READ_SEARCH", caps("DAC_READ_SEARCH"), added, perhaps},
		{"DAC_READ_SEARCH with a mount", with(caps("DAC_READ_SEARCH"), func(w *kubeWorkload) { w.Containers[0].Mounts = []kubeMount{{Path: "/data"}} }), added, sure},
		{"in a user namespace", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.UserSpace = true }), added, ""},
		{"the image decides the user", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.RunAsUser = nil }), added, perhaps},
		{"another user", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.RunAsUser = &user }), added, perhaps},
		{"another user who cannot raise rights", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.RunAsUser = &user; w.Containers[0].Escalation = &off }), added, ""},
		{"not root", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.RunAsUser = nil; w.NonRoot = &yes; w.Containers[0].Escalation = &off }), added, ""},
		{"the container counts more than the pod", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.RunAsUser = &user; w.Containers[0].RunAsUser = &root }), added, sure},
		{"the container may be root again", with(caps("SYS_ADMIN"), func(w *kubeWorkload) {
			w.RunAsUser = nil
			w.NonRoot = &yes
			w.Containers[0].NonRoot = &off
			w.Containers[0].Escalation = &off
		}), added, perhaps},
		{"prefix with an unknown runtime", with(caps("CAP_SYS_ADMIN"), func(w *kubeWorkload) { w.Node = "n9" }), added, perhaps},
		{"prefix with containerd", caps("CAP_SYS_ADMIN"), added, ""},
		{"prefix with CRI-O", with(caps("CAP_SYS_ADMIN"), func(w *kubeWorkload) { w.Node = "crio" }), added, sure},

		{"whole disk", mount("/", true), pathKind, sure},
		{"/etc written", mount("/etc/", false), pathKind, sure},
		{"/etc read has the keys of the control plane", mount("/etc", true), pathKind, sure},
		{"below /etc written", mount("/etc/cron.d", false), pathKind, perhaps},
		{"below /etc read", mount("/etc/ssl/certs", true), pathKind, ""},
		{"/etcetera", mount("/etcetera", false), pathKind, ""},
		{"kubelet read", mount("/var/lib/kubelet", true), pathKind, sure},
		{"plugins of the kubelet", mount("/var/lib/kubelet/plugins/x", false), pathKind, ""},
		{"etcd", mount("//var/lib/x/../etcd", true), pathKind, sure},
		{"socket read-only through the link", mount("/var/run/docker.sock", true), pathKind, sure},
		{"directory of a socket", mount("/run/containerd", true), pathKind, sure},
		{"/var/run", mount("/var/run", true), pathKind, sure},
		{"another file in /run", mount("/run/xtables.lock", false), pathKind, ""},
		{"/proc read", mount("/proc", true), pathKind, ""},
		{"/proc written", mount("/proc", false), pathKind, sure},
		{"kernel settings written", mount("/proc/sys/kernel", false), pathKind, sure},
		{"kernel settings read", mount("/proc/sys/kernel", true), pathKind, ""},
		{"network settings written", mount("/proc/sys/net", false), pathKind, ""},
		{"/sys written", mount("/sys", false), pathKind, perhaps},
		{"socket of k3s", mount("/var/run/k3s/containerd/containerd.sock", true), pathKind, sure},
		{"logs written", mount("/var/log", false), pathKind, perhaps},
		{"logs read", mount("/var/log", true), pathKind, ""},
		{"data", mount("/data", false), pathKind, ""},
		{"not as root", with(mount("/", false), func(w *kubeWorkload) { w.RunAsUser = &user }), pathKind, perhaps},
		{"the image decides", with(mount("/", false), func(w *kubeWorkload) { w.RunAsUser = nil }), pathKind, perhaps},
		{"in a user namespace a path still counts", with(mount("/", false), func(w *kubeWorkload) { w.UserSpace = true }), pathKind, sure},
		{"the surest path", with(mount("/etc/cron.d", false), func(w *kubeWorkload) {
			w.Containers[0].Mounts = append(w.Containers[0].Mounts, kubeMount{Path: "/etc"})
		}), pathKind, sure},
		{"the user of the container that mounts it", with(mount("/", false), func(w *kubeWorkload) {
			w.Containers[0].RunAsUser = &user
			w.Containers = append(w.Containers, kubeContainer{Name: "root"})
		}), pathKind, perhaps},
		{"/dev", mount("/dev", true), pathKind, perhaps},
		{"/dev/net/tun", mount("/dev/net/tun", false), pathKind, ""},
		{"the time zone", mount("/etc/localtime", false), pathKind, ""},
		{"a time zone by name", mount("/usr/share/zoneinfo/Europe/Berlin", false), pathKind, ""},
		{"through a claim", claims(kubeMount{Claim: "disk"}), pathKind, sure},
		{"below the path of a claim", claims(kubeMount{Claim: "disk", Path: "app"}), pathKind, perhaps},
		{"through a claim that is read", claims(kubeMount{Claim: "disk", Path: "app", ReadOnly: true}), pathKind, ""},
		{"through a harmless claim", claims(kubeMount{Claim: "data"}, kubeMount{Claim: "gone"}), pathKind, ""},
		{"a claim is no file of the node", with(claims(kubeMount{Claim: "gone"}), func(w *kubeWorkload) { w.Containers[0].Add = []string{"DAC_READ_SEARCH"} }), added, perhaps},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := kubeNew(t)
			a.put(kindKubeNode, kubeNode{Runtime: "containerd://2.1.0"}, "n1")
			a.put(kindKubeNode, kubeNode{Runtime: "cri-o://1.34"}, "crio")
			a.put(kindKubeVolume, kubeVolume{Path: "/etc"}, "pv1")
			a.put(kindKubeVolume, kubeVolume{Path: "/mnt/disks/1"}, "pv2")
			a.put(kindKubeVolume, kubeVolume{}, "pv3")
			a.put(kindKubeClaim, kubeClaim{Volume: "pv1"}, "shop", "disk")
			a.put(kindKubeClaim, kubeClaim{Volume: "pv2"}, "shop", "data")
			a.put(kindKubeClaim, kubeClaim{Volume: "pv3"}, "shop", "cloud")
			w := tt.w
			w.Kind, w.Name, w.Live = "Pod", "p", true
			if w.Node == "" {
				w.Node = "n1"
			}
			from := a.workload(w)
			g := graphOf(t, a.c)
			if got := related(g, from, tt.kind, kubeNodeID("prod", w.Node)); got != tt.want {
				t.Errorf("%q, want %q: %v", got, tt.want, edgeList(g))
			}
		})
	}
}

func TestKubeWhereItRuns(t *testing.T) {
	const name = "privileged container"
	risky := []kubeContainer{{Name: "main", Privileged: true}}
	a := kubeNew(t)
	a.put(kindKubeNode, kubeNode{}, "n1")
	a.put(kindKubeNode, kubeNode{Control: true}, "n2")
	// A Deployment and its ReplicaSets are one workload, and its two pods have what runs.
	api := a.workload(kubeWorkload{Kind: "Deployment", Name: "api", Containers: risky})
	a.workload(kubeWorkload{Kind: "ReplicaSet", Name: "api-1", Owner: "Deployment/api", Containers: risky})
	a.workload(kubeWorkload{Kind: "ReplicaSet", Name: "api-0", Owner: "Deployment/api", Account: "old", Containers: risky, Done: true})
	placed := a.workload(kubeWorkload{Kind: "Pod", Name: "api-1-a", Owner: "ReplicaSet/api-1", Account: "ci", Live: true, Node: "n1", Tokens: []string{""}, Containers: risky})
	waiting := a.workload(kubeWorkload{Kind: "Pod", Name: "api-1-b", Owner: "ReplicaSet/api-1", Account: "ci", Live: true, Containers: risky})
	alone := a.workload(kubeWorkload{Kind: "Pod", Name: "waits", Live: true, Containers: risky})
	template := a.workload(kubeWorkload{Kind: "DaemonSet", Name: "agent", Containers: risky})
	a.workload(kubeWorkload{Kind: "Pod", Name: "job-x", Owner: "Job/nightly", Live: true, Node: "n9"})
	nameless := a.workload(kubeWorkload{Kind: "Pod", Name: "odd", Owner: "Job/", Live: true, Node: "n9"})
	a.workload(kubeWorkload{Kind: "Pod", Name: "static-n2", Owner: "Node/n2", Live: true, Node: "n2"})
	a.grant("", "nodes", "Group:system:nodes", kubeRules("list", "", "secrets"))
	a.grant("", "node", "User:system:node:n1", kubeRules("list", "", "secrets"))
	g := graphOf(t, a.c)

	n1, n2, every := kubeNodeID("prod", "n1"), kubeNodeID("prod", "n2"), kubeClassID(kubeNodes, "")
	job, static := kubeWorkloadID("prod", "shop", "Job", "nightly"), kubeWorkloadID("prod", "shop", "Pod", "static-n2")
	for _, tt := range []struct{ from, kind, to, want string }{
		{api, "pod of a workload", placed, "static_snapshot"},
		{api, "pod of a workload", waiting, "static_snapshot"},
		{placed, name, n1, "static_snapshot"},
		{waiting, name, n1, ""},
		{waiting, name, every, ""},
		{api, name, every, ""},
		{placed, "service account of a pod", kubeAccountID("prod", "shop", "ci"), "static_snapshot"},
		{api, "service account of a pod", kubeAccountID("prod", "shop", "old"), ""},
		{alone, name, n1, ""},
		{alone, name, every, ""},
		{template, name, every, "conditional"},
		{n1, "pod on a node", placed, "static_snapshot"},
		{n1, "pod on a node", api, ""},
		{n1, "kubelet of a node", kubeAccountID("prod", "shop", "ci"), "static_snapshot"},
		{kubeNodeID("prod", "n9"), "pod on a node", job, "static_snapshot"},
		{kubeNodeID("prod", "n9"), "pod on a node", nameless, "static_snapshot"},
		{n2, "pod on a node", static, "static_snapshot"},
		{n2, "kubelet of a node", kubeAccountID("prod", "shop", "default"), ""},
		{n2, "node of the control plane", kubeAdminOf, "static_snapshot"},
		{n1, "node of the control plane", kubeAdminOf, ""},
		{n1, "identity of the kubelet", "k8s:prod:group:system:nodes", "static_snapshot"},
		{n1, "identity of the kubelet", "k8s:prod:user:system:node:n1", "static_snapshot"},
		{n2, "identity of the kubelet", "k8s:prod:user:system:node:n1", ""},
		{every, "includes", n1, "static_snapshot"},
	} {
		if got := related(g, tt.from, tt.kind, tt.to); got != tt.want {
			t.Errorf("%s [%s] %s: %q, want %q", tt.from, tt.kind, tt.to, got, tt.want)
		}
	}
	if got := kubeExposed(g); got[kubeOpenPods.title] != 3 || got[kubeUnlimited.title] != 1 {
		t.Errorf("exposures: %v", got)
	}
}

// The pods of a workload have one program, but not one node, one token or one isolation. Who gets
// into one of them has nothing of the others, and who controls the program has them all.
func TestKubePodsApart(t *testing.T) {
	const program = "pod of a workload"
	risky := []kubeContainer{{Name: "main", Privileged: true}}
	a := kubeNew(t)
	a.put(kindKubeNode, kubeNode{}, "n1")
	a.put(kindKubeNode, kubeNode{Control: true}, "n2")
	a.put(kindKubeSecret, kubeSecret{Account: "robot"}, "shop", "robot-token")
	agent := a.workload(kubeWorkload{Kind: "DaemonSet", Name: "agent", Containers: risky})
	one := a.workload(kubeWorkload{Kind: "Pod", Name: "agent-a", Owner: "DaemonSet/agent", Live: true, Node: "n1"})
	two := a.workload(kubeWorkload{
		Kind: "Pod", Name: "agent-b", Owner: "DaemonSet/agent", Account: "ci", Live: true, Node: "n2", Tokens: []string{""}, Secrets: []string{"robot-token"}, Containers: risky,
	})
	three := a.workload(kubeWorkload{Kind: "Pod", Name: "agent-c", Owner: "DaemonSet/agent", Live: true, Done: true, Node: "n2", Containers: risky})
	a.grant("shop", "exec-a", kubeAlice, kubeRules("create", "", "pods/exec", "agent-a"))
	a.grant("shop", "change-a", "User:dora", kubeRules("patch", "", "pods,pods/ephemeralcontainers", "agent-a"))
	a.grant("", "kubelet-1", "User:erin", kubeRules("get", "", "nodes/proxy", "n1"))
	a.grant("shop", "exec-b", "User:bob", kubeRules("create", "", "pods/exec", "agent-b"))
	a.grant("shop", "exec", "User:carol", kubeRules("create", "", "pods/exec"))
	g := graphOf(t, a.c)

	ci, robot, n1, n2 := kubeAccountID("prod", "shop", "ci"), kubeAccountID("prod", "shop", "robot"), kubeNodeID("prod", "n1"), kubeNodeID("prod", "n2")
	for _, who := range []string{"k8s:prod:user:alice", "k8s:prod:user:dora", "k8s:prod:user:erin", n1, one} {
		if who != one && !reaches(g, who, one) {
			t.Errorf("%s does not reach the first pod", who)
		}
		for _, to := range []string{agent, two, n2, ci, robot, kubeAdminOf} {
			if reaches(g, who, to) {
				t.Errorf("%s reaches %s", who, to)
			}
		}
	}
	for _, who := range []string{"k8s:prod:user:bob", "k8s:prod:user:carol", agent, two} {
		for _, to := range []string{n2, ci, robot, kubeAdminOf} {
			if !reaches(g, who, to) {
				t.Errorf("%s does not reach %s", who, to)
			}
		}
	}
	for _, e := range g.edges { // reaches would go on from the administrator
		if to := g.nodes[e.to].id; to == agent || g.nodes[e.from].id == two && to == one {
			t.Errorf("%s leads to %s", g.nodes[e.from].id, to)
		}
	}
	bridgeCheck(t, "the workload", g, [4]string{agent, program, one, "static_snapshot"}, [4]string{agent, program, two, "static_snapshot"},
		[4]string{agent, program, three, ""}, [4]string{agent, "privileged container", kubeClassID(kubeNodes, ""), ""})
	for id, want := range map[string]start{agent: startWorkload, one: startNone, two: startNone} {
		if n := g.nodes[g.index[id]]; n.id != id || n.start != want {
			t.Errorf("%s: %+v", id, n)
		}
	}
	if got := bridgeExposed(g, &kubeOpenPods); got != "shop/agent" {
		t.Errorf("not isolated: %q", got)
	}
}

// A workload with a single pod is that pod. One that has ended does not count, nor does the
// template next to a pod, and a pod that another pod made is none of its workload.
func TestKubeSinglePod(t *testing.T) {
	risky := []kubeContainer{{Name: "main", Privileged: true}}
	a := kubeNew(t)
	a.put(kindKubeNode, kubeNode{}, "n1")
	api := a.workload(kubeWorkload{Kind: "Deployment", Name: "api", Containers: risky})
	a.workload(kubeWorkload{Kind: "ReplicaSet", Name: "api-1", Owner: "Deployment/api"})
	single := a.workload(kubeWorkload{Kind: "Pod", Name: "api-1-a", Owner: "ReplicaSet/api-1", Account: "ci", Live: true, Node: "n1", Tokens: []string{""}})
	ended := a.workload(kubeWorkload{Kind: "Pod", Name: "api-1-b", Owner: "ReplicaSet/api-1", Live: true, Done: true})
	driver := a.workload(kubeWorkload{Kind: "Pod", Name: "driver", Live: true, Node: "n1"})
	worker := a.workload(kubeWorkload{Kind: "Pod", Name: "worker-1", Owner: "Pod/driver", Live: true, Node: "n1", Containers: risky})
	a.workload(kubeWorkload{Kind: "Pod", Name: "worker-2", Owner: "Pod/driver", Live: true, Node: "n1"})
	planned := a.workload(kubeWorkload{Kind: "DaemonSet", Name: "log", Containers: risky})
	a.workload(kubeWorkload{Kind: "Pod", Name: "log-a", Owner: "DaemonSet/log", Account: "ci", Node: "n1"}) // written down, without a status
	a.workload(kubeWorkload{Kind: "Pod", Name: "db-0", Owner: "StatefulSet/db", Live: true, Node: "n1"})
	written := a.workload(kubeWorkload{Kind: "Pod", Name: "db-1", Owner: "StatefulSet/db", Node: "n1", Containers: risky})
	a.grant("shop", "exec", kubeAlice, kubeRules("create", "", "pods/exec", "api-1-a", "driver"))
	g := graphOf(t, a.c)
	bridgeCheck(t, "one pod", g, [4]string{"k8s:prod:user:alice", "create pods/exec", api, "static_snapshot"}, [4]string{kubeNodeID("prod", "n1"), "pod on a node", api, "static_snapshot"},
		[4]string{api, "service account of a pod", kubeAccountID("prod", "shop", "ci"), "static_snapshot"}, [4]string{api, "privileged container", kubeClassID(kubeNodes, ""), ""},
		[4]string{api, "privileged container", kubeNodeID("prod", "n1"), ""}, [4]string{"k8s:prod:user:alice", "create pods/exec", driver, "static_snapshot"},
		[4]string{worker, "privileged container", kubeNodeID("prod", "n1"), "static_snapshot"}, [4]string{written, "privileged container", kubeNodeID("prod", "n1"), "static_snapshot"},
		[4]string{planned, "service account of a pod", kubeAccountID("prod", "shop", "ci"), "conditional"}, [4]string{planned, "privileged container", kubeClassID(kubeNodes, ""), ""})
	for _, id := range []string{single, ended} {
		if _, ok := g.index[id]; ok {
			t.Errorf("%s stands next to its Deployment", id)
		}
	}
	if reaches(g, driver, worker) || g.nodes[g.index[worker]].start != startWorkload {
		t.Error("a pod that another pod made is taken for one of its workload")
	}
}

// The name of a ReplicaSet is another one after each change of its Deployment. When only the pods are
// exported, they still belong to the Deployment.
func TestKubePodsWithoutReplicaSet(t *testing.T) {
	for _, tt := range []struct {
		name, hash string
		exported   bool // the ReplicaSet
		want       string
	}{
		{"web-api-5c4d7f9b8", "5c4d7f9b8", false, "deployment shop/web-api"},
		{"web-api-5c4d7f9b8", "", false, "replicaset shop/web-api-5c4d7f9b8"},
		{"web-api-5c4d7f9b8", "7d9f8c6b5", false, "replicaset shop/web-api-5c4d7f9b8"},
		{"web-api-", "", false, "replicaset shop/web-api-"},
		{"-5c4d7f9b8", "5c4d7f9b8", false, "replicaset shop/-5c4d7f9b8"},
		{"web-api-5c4d7f9b8", "5c4d7f9b8", true, "replicaset shop/web-api-5c4d7f9b8"}, // it has no owner
	} {
		a := kubeNew(t)
		if tt.exported {
			a.workload(kubeWorkload{Kind: "ReplicaSet", Name: tt.name})
		}
		for i := range 2 {
			a.workload(kubeWorkload{Kind: "Pod", Name: fmt.Sprint("p", i), Owner: "ReplicaSet/" + tt.name, Live: true, Labels: map[string]string{"pod-template-hash": tt.hash}})
		}
		g := graphOf(t, a.c)
		for i := range 2 {
			if of := g.podOf(g.index[kubeWorkloadID("prod", "shop", "Pod", fmt.Sprint("p", i))]); of < 0 || g.nodes[of].kind+" "+g.nodes[of].name != tt.want {
				t.Errorf("%+v: pod %d: %q", tt, i, edgeList(g))
			}
		}
	}
}

// Answers show a workload once, however many pods it has, and find each of its pods.
func TestKubePodsInAnswers(t *testing.T) {
	a := kubeNew(t)
	a.put(kindKubeNode, kubeNode{Control: true}, "n1")
	a.account("shop", "boss")
	a.grant("", "all", "ServiceAccount:shop/boss", kubeRules("*", "*", "*"))
	a.grant("shop", "exec", kubeAlice, kubeRules("create", "", "pods/exec"))
	for i := range 10 {
		for j := range 3 {
			w := kubeWorkload{Kind: "Pod", Name: fmt.Sprintf("podinfo%d-%d", i, j), Owner: fmt.Sprintf("DaemonSet/info%d", i), Account: "boss", Live: true, Tokens: []string{""}}
			if i == 0 && j == 1 {
				w.Node, w.Containers = "n1", []kubeContainer{{Name: "main", Privileged: true}}
			}
			a.workload(w)
		}
	}
	g, ctx := graphOf(t, a.c), context.Background()
	ask := func(what string, got Paths, err error, total int, want string) {
		t.Helper()
		if text := written(got); err != nil || got.Total != total || text != want {
			t.Errorf("%s: %v, %d ways\n%s", what, err, got.Total, text)
		}
	}
	exposed, err := g.Exposed(ctx, Query{Limit: maxPaths})
	ask("all", exposed, err, 11, `daemonset shop/info0 (prod) pod of a workload pod shop/podinfo0-0 (prod) service account of a pod service account shop/boss (prod) = 0 +9
user alice (prod) create pods/exec every pod in shop (prod) includes pod shop/podinfo0-0 (prod) service account of a pod service account shop/boss (prod) = 1`)
	// The step of its three pods is one way, and the node of one of them is another.
	own, err := g.Paths(ctx, Query{From: []string{"shop/info0"}})
	ask("a workload", own, err, 2, `daemonset shop/info0 (prod) pod of a workload pod shop/podinfo0-0 (prod) service account of a pod service account shop/boss (prod) = 0
daemonset shop/info0 (prod) pod of a workload pod shop/podinfo0-1 (prod) privileged container node n1 (prod) kubelet of a node service account shop/boss (prod) = 6`)
	if s := own.Paths[len(own.Paths)-1].Steps; s[0].Of != "daemonset shop/info0 (prod)" || s[1].Of != "" {
		t.Errorf("the workload of a pod: %+v", s)
	}
	one, err := g.Paths(ctx, Query{From: []string{"shop/podinfo0-1"}, Limit: 1})
	ask("a pod", one, err, 2, "pod shop/podinfo0-1 (prod) service account of a pod service account shop/boss (prod) = 0")
	// Who gets into a pod of a workload is an answer to the question about the workload.
	into, err := g.Paths(ctx, Query{From: []string{"alice"}, To: "daemonset shop/info3 (prod)"})
	ask("into a workload", into, err, 1, "user alice (prod) create pods/exec every pod in shop (prod) includes pod shop/podinfo3-2 (prod) = 1")
	if s := into.Paths[0].Steps; s[1].Of != "daemonset shop/info3 (prod)" {
		t.Errorf("the workload of the last pod: %+v", s)
	}
	// The same step of two workloads is two ways, and a pod can be what is asked for.
	two, err := g.Paths(ctx, Query{From: []string{"shop/info1", "shop/info2"}})
	ask("two workloads", two, err, 2, `daemonset shop/info1 (prod) pod of a workload pod shop/podinfo1-0 (prod) service account of a pod service account shop/boss (prod) = 0
daemonset shop/info2 (prod) pod of a workload pod shop/podinfo2-0 (prod) service account of a pod service account shop/boss (prod) = 0`)
	to, err := g.Exposed(ctx, Query{To: "pod shop/podinfo3-1 (prod)", Limit: 1})
	ask("into a pod", to, err, 2, `daemonset shop/info3 (prod) pod of a workload pod shop/podinfo3-1 (prod) = 0`)
	s, err := g.Surface(ctx)
	if err != nil || s.Objects["k8s daemonset"] != 10 || s.Objects["k8s pod"] != 0 {
		t.Errorf("objects: %v, %v", s.Objects, err)
	}
}

// Who gets into a pod of a workload gets into the workload, so its node says so, once for all pods.
func TestKubePodsInNode(t *testing.T) {
	a := kubeNew(t)
	for i := range 3 {
		a.workload(kubeWorkload{Kind: "Pod", Name: fmt.Sprint("web-", i), Owner: "DaemonSet/web", Live: true, Node: fmt.Sprint("n", i/2)})
	}
	a.grant("shop", "all", kubeAlice, kubeRules("create", "", "pods/exec"))
	a.grant("shop", "two", "User:bob", kubeRules("create", "", "pods/exec", "web-1", "web-2"), kubeRules("patch", "", "pods/ephemeralcontainers", "web-1"))
	a.put(kindKubeReview, kubeReview{User: "bob", Verb: "create", Resource: "pods/exec", Name: "web-0", Space: "shop", Allowed: true}, "1")
	g := graphOf(t, a.c)
	for name, want := range map[string]string{
		"daemonset shop/web (prod)": "every pod in shop (prod) includes | node n0 (prod) pod on a node | node n1 (prod) pod on a node | user bob (prod) create pods/exec | user bob (prod) create pods/exec verified_by_policy_sim | user bob (prod) update or patch pods/ephemeralcontainers",
		"pod shop/web-0 (prod)":     "daemonset shop/web (prod) pod of a workload | every pod in shop (prod) includes | node n0 (prod) pod on a node | user bob (prod) create pods/exec verified_by_policy_sim",
	} {
		v, err := g.Node(context.Background(), name, "in", "", 0)
		var got []string
		for _, e := range v.In {
			text := e.Node + " " + e.Edge
			if e.Status == statusVerified.String() {
				text += " " + e.Status
			}
			got = append(got, text)
		}
		slices.Sort(got)
		if text := strings.Join(got, " | "); err != nil || text != want || v.InTotal != len(got) || v.Out != nil {
			t.Errorf("%s: %v, %d: %s", name, err, v.InTotal, text)
		}
	}
}

// A workload that lies on the way of somebody else is not listed by itself, however many pods it
// has: its own way is the rest of the other one. One that goes on in another way is.
func TestKubePodsOnTheWay(t *testing.T) {
	const both = "daemonset shop/web, user bob"
	pod := func(change func(w *kubeWorkload)) kubeWorkload {
		w := kubeWorkload{Kind: "Pod", Owner: "DaemonSet/web", Account: "boss", Live: true, Tokens: []string{""}}
		change(&w)
		return w
	}
	same := pod(func(*kubeWorkload) {})
	noToken := pod(func(w *kubeWorkload) { w.Tokens = nil })
	other := pod(func(w *kubeWorkload) { w.Account = "chief" })
	secret := pod(func(w *kubeWorkload) { w.Tokens, w.Secrets = nil, []string{"token"} })
	root := pod(func(w *kubeWorkload) {
		w.Tokens, w.Node, w.Containers = nil, "n1", []kubeContainer{{Name: "main", Privileged: true}}
	})
	for i, c := range []struct {
		pods []kubeWorkload // web-0 and so on; bob gets into web-0
		more []kubeWorkload
		want string
	}{
		{pods: []kubeWorkload{same}, want: "user bob"},
		{pods: []kubeWorkload{same, same, same}, want: "user bob"},
		{pods: []kubeWorkload{same, noToken}, want: "user bob"},
		{pods: []kubeWorkload{noToken, same}, want: "daemonset shop/web"},
		{pods: []kubeWorkload{other, same}, want: both},
		{pods: []kubeWorkload{same, secret}, want: both},
		{pods: []kubeWorkload{root, same}, want: both},
		// The turn of the workload can come after the one of bob.
		{pods: []kubeWorkload{same, same}, more: []kubeWorkload{{Kind: "Deployment", Name: "db", Account: "chief", Tokens: []string{""}}}, want: "deployment shop/db, user bob"},
	} {
		a := kubeNew(t)
		a.put(kindKubeNode, kubeNode{Control: true}, "n1")
		for _, name := range []string{"boss", "chief"} {
			a.account("shop", name)
			a.grant("", name, "ServiceAccount:shop/"+name, kubeRules("*", "*", "*"))
		}
		a.put(kindKubeSecret, kubeSecret{Account: "boss"}, "shop", "token")
		a.grant("shop", "exec", "User:bob", kubeRules("create", "", "pods/exec", "web-0"))
		for i, w := range c.pods {
			w.Name = fmt.Sprint("web-", i)
			a.workload(w)
		}
		for _, w := range c.more {
			a.workload(w)
		}
		got, err := graphOf(t, a.c).Exposed(context.Background(), Query{})
		var starts []string
		for _, p := range got.Paths {
			starts = append(starts, strings.TrimSuffix(p.Start, " (prod)"))
		}
		slices.Sort(starts)
		if text := strings.Join(starts, ", "); err != nil || text != c.want {
			t.Errorf("%d: %v, %s\n%s", i, err, text, written(got))
		}
	}
}

// Pods get other names and other places all the time. Of ways that are equally short the same one is
// shown, so that a way that is known already does not look like a new one.
func TestKubePodsWithOtherNames(t *testing.T) {
	first := ""
	for i, nodes := range [][3]string{{"n1", "n2", "n3"}, {"n2", "n1", "n3"}, {"n2", "n3", "n1"}, {"n3", "n1", "n2"}, {"n3", "n2", "n1"}, {"n1", "n1", "n2"}} {
		a := kubeNew(t)
		a.put(kindKubeSecret, kubeSecret{Account: "boss"}, "shop", "token")
		a.grant("", "all", "ServiceAccount:shop/boss", kubeRules("*", "*", "*"))
		a.grant("", "proxy", kubeAlice, kubeRules("create", "", "nodes/proxy"))
		for _, name := range []string{"agent", "web"} {
			a.grant("shop", "exec-"+name, "Group:"+name, kubeRules("create", "", "pods/exec"))
			for j, node := range nodes {
				w := kubeWorkload{Kind: "Pod", Name: fmt.Sprint(name, "-", j), Owner: "DaemonSet/" + name, Live: true, Node: node, Secrets: []string{"token"}}
				if name == "agent" {
					w.Secrets, w.Containers = nil, []kubeContainer{{Name: "main", Privileged: true}}
				}
				a.workload(w)
			}
		}
		got, err := graphOf(t, a.c).Exposed(context.Background(), Query{Limit: maxPaths})
		var ways []string
		for _, p := range got.Paths {
			text := p.Start
			for _, s := range p.Steps {
				text += ", " + s.Edge + " to " + cmp.Or(s.Of, s.To)
			}
			ways = append(ways, text)
		}
		text := strings.Join(ways, "\n")
		if first = cmp.Or(first, text); err != nil || text != first || !strings.Contains(text, "daemonset shop/agent (prod), privileged container to node n1 (prod), pod on a node to daemonset shop/web (prod)") ||
			!strings.Contains(text, "every node (prod), includes to node n1 (prod), pod on a node to daemonset shop/web (prod)") {
			t.Errorf("%d: %v\n%s\nat first\n%s", i, err, text, first)
		}
	}
	// The step to the same service account can be another one in each pod.
	first = ""
	for swapped := range 2 {
		a := kubeNew(t)
		a.put(kindKubeSecret, kubeSecret{Account: "boss"}, "shop", "token")
		a.grant("", "all", "ServiceAccount:shop/boss", kubeRules("*", "*", "*"))
		a.workload(kubeWorkload{Kind: "Pod", Name: fmt.Sprint("web-", swapped), Owner: "DaemonSet/web", Account: "boss", Live: true, Tokens: []string{""}})
		a.workload(kubeWorkload{Kind: "Pod", Name: fmt.Sprint("web-", 1-swapped), Owner: "DaemonSet/web", Live: true, Secrets: []string{"token"}})
		got, err := graphOf(t, a.c).Exposed(context.Background(), Query{})
		if err != nil || len(got.Paths) != 1 || got.Paths[0].Steps[1].Edge != cmp.Or(first, got.Paths[0].Steps[1].Edge) {
			t.Fatalf("%v, at first %q\n%s", err, first, written(got))
		}
		first = got.Paths[0].Steps[1].Edge
	}
}

func TestKubePodExposures(t *testing.T) {
	a := kubeNew(t)
	a.workload(kubeWorkload{Kind: "Pod", Name: "a", Live: true, HostNetwork: true, Containers: []kubeContainer{{Add: []string{"NET_ADMIN"}}}})
	a.workload(kubeWorkload{Kind: "Pod", Name: "b", Live: true, HostIPC: true, Containers: []kubeContainer{{Add: []string{"NET_ADMIN"}}, {Add: []string{"BPF"}}}})
	a.workload(kubeWorkload{Kind: "Pod", Name: "c", Live: true, UserSpace: true, Containers: []kubeContainer{{Add: []string{"BPF"}}}})
	a.workload(kubeWorkload{Kind: "Pod", Name: "d", Live: true, Containers: []kubeContainer{{Add: []string{"NET_ADMIN"}}}})
	if got := kubeExposed(graphOf(t, a.c)); got[kubeHostSpaces.title] != 2 || got[kubeKernel.title] != 2 {
		t.Errorf("exposures: %v", got)
	}
}

func TestKubePodSecurity(t *testing.T) {
	const host, claimed, relabel = "new pod without isolation", "new pod with a volume on a node", "patch namespaces + create pods"
	for _, tt := range []struct{ level, host, claimed string }{
		{"", "static_snapshot", ""}, {"privileged", "static_snapshot", ""},
		{"baseline", "", "static_snapshot"}, {"restricted", "", "conditional"}, {"unheard-of", "", "conditional"},
	} {
		a := kubeNew(t)
		ci := a.account("shop", "ci")
		a.put(kindKubeSpace, kubeSpace{Enforce: tt.level}, "shop")
		a.put(kindKubeSecret, kubeSecret{Account: "robot"}, "shop", "robot-token")
		a.put(kindKubeVolume, kubeVolume{Path: "/var/lib/kubelet"}, "pv1")
		a.put(kindKubeClaim, kubeClaim{Volume: "pv1"}, "shop", "disk")
		a.grant("shop", "r", kubeAlice, kubeRules("create", "", "pods"))
		a.grant("shop", "all", "User:bob", kubeRules("*", "*", "*"))
		g := graphOf(t, a.c)
		start, every := kubeClassID(kubeStart, "shop"), kubeClassID(kubeNodes, "")
		if got := related(g, start, host, every); got != tt.host {
			t.Errorf("%q: %q", tt.level, got)
		}
		if got := blockedBy(g, start, host, every); (got == "") != (tt.host != "") || tt.host == "" && !strings.HasSuffix(got, tt.level) {
			t.Errorf("%q is blocked by %q", tt.level, got)
		}
		if got := related(g, start, claimed, every); got != tt.claimed {
			t.Errorf("%q: a claim gives %q", tt.level, got)
		}
		// So does a volume that one makes oneself.
		a.grant("", "volumes", "User:carol", kubeRules("create", "", "persistentvolumes,persistentvolumeclaims"))
		a.grant("shop", "pods", "User:carol", kubeRules("create", "", "pods"))
		if got, want := related(graphOf(t, a.c), "k8s:prod:user:carol", "create persistentvolumes + persistentvolumeclaims + pods", every), cmp.Or(tt.host, tt.claimed); got != want {
			t.Errorf("%q: a new volume gives %q", tt.level, got)
		}
		// The administrator of a namespace can change its level.
		if got := related(g, kubeClassID(kubeControl, "shop"), relabel, every); (got == "") != (tt.host != "") {
			t.Errorf("%q: control of the namespace gives %q", tt.level, got)
		}
		// No level limits service accounts and Secrets.
		for _, to := range []string{ci, kubeAccountID("prod", "shop", "robot")} {
			if !reaches(g, "k8s:prod:user:alice", to) {
				t.Errorf("%q: no way to %s", tt.level, to)
			}
		}
		if related(g, kubeClassID(kubeSecrets, "shop"), "Secret with a service account token", kubeAccountID("prod", "shop", "robot")) == "" {
			t.Errorf("%q: the token of a Secret is lost", tt.level)
		}
	}
}

// Policies that are not evaluated leave open whether a new pod gets the node.
func TestKubeAdmission(t *testing.T) {
	a := kubeNew(t)
	a.put(kindKubeCluster, kubeCluster{Admission: true})
	a.put(kindKubeSpace, kubeSpace{Enforce: "baseline"}, "safe")
	a.put(kindKubeVolume, kubeVolume{Path: "/etc"}, "pv1")
	a.put(kindKubeClaim, kubeClaim{Volume: "pv1"}, "safe", "disk")
	a.grant("", "all", kubeAlice, kubeRules("create", "", "pods,persistentvolumes,persistentvolumeclaims"), kubeRules("patch", "", "namespaces", "safe"))
	a.grant("safe", "own", "User:bob", kubeRules("*", "*", "*"))
	g := graphOf(t, a.c)
	every := kubeClassID(kubeNodes, "")
	for _, x := range [][2]string{
		{kubeClassID(kubeStart, "shop"), ""}, {kubeClassID(kubeStart, "default"), "new pod without isolation"}, {kubeClassID(kubeStart, "safe"), "new pod with a volume on a node"},
		{"k8s:prod:user:alice", "create persistentvolumes + persistentvolumeclaims + pods"}, {"k8s:prod:user:alice", "patch namespaces + create pods"},
		{kubeClassID(kubeControl, "safe"), "patch namespaces + create pods"},
	} {
		if got := related(g, x[0], x[1], every); (got != "conditional") != (x[1] == "") {
			t.Errorf("%s [%s]: %q", x[0], x[1], got)
		}
	}
}

// A pod that is changed is looked at like a new one, a command in it is not.
func TestKubeAdmissionOfChanges(t *testing.T) {
	for _, policies := range []bool{false, true} {
		a := kubeNew(t)
		a.put(kindKubeCluster, kubeCluster{Admission: policies})
		pod := a.workload(kubeWorkload{Kind: "Pod", Name: "web", Live: true, Node: "n1"})
		a.grant("shop", "r", kubeAlice, kubeRules("patch", "", "pods,pods/ephemeralcontainers", "web"), kubeRules("create", "", "pods/exec", "web"))
		changed := map[bool]string{false: "static_snapshot", true: "conditional"}[policies]
		bridgeCheck(t, "alice", graphOf(t, a.c), [4]string{"k8s:prod:user:alice", "update or patch pods", pod, changed},
			[4]string{"k8s:prod:user:alice", "update or patch pods/ephemeralcontainers", pod, changed}, [4]string{"k8s:prod:user:alice", "create pods/exec", pod, "static_snapshot"})
	}
}

// They leave open which service account and which Secret it gets as well, and say so once.
func TestKubeAdmissionOfIdentities(t *testing.T) {
	const why = "the admission policies of the cluster, which were not evaluated, let such a pod in"
	for _, policies := range []bool{false, true} {
		want, status := []string(nil), "static_snapshot"
		if policies {
			want, status = []string{why}, "conditional"
		}
		for _, role := range []kubeRule{kubeRules("create", "", "pods"), kubeRules("create", "apps", "deployments"), kubeRules("*", "*", "*")} {
			a := kubeNew(t)
			a.put(kindKubeCluster, kubeCluster{Seen: []string{"ServiceAccount"}, Admission: policies})
			a.put(kindKubeSpace, kubeSpace{Enforce: "restricted"}, "shop")
			a.account("shop", "boss")
			a.put(kindKubeSecret, kubeSecret{Account: "boss"}, "shop", "boss-token")
			a.grant("", "all", "ServiceAccount:shop/boss", kubeRules("*", "*", "*"))
			a.grant("shop", "r", kubeAlice, role)
			g := graphOf(t, a.c)
			start := kubeClassID(kubeStart, "shop")
			bridgeCheck(t, role.Resources[0], g, [4]string{start, "serviceAccountName of a new pod", kubeClassID(kubeAccounts, "shop"), status},
				[4]string{start, "Secret in a new pod", kubeClassID(kubeSecrets, "shop"), status})
			if role.Verbs[0] == "*" {
				want, status = nil, "static_snapshot" // who controls the namespace needs no pod
			}
			p, err := g.Paths(context.Background(), Query{From: []string{"alice"}, Limit: 1})
			if err != nil || len(p.Paths) != 1 {
				t.Fatalf("%v: %v", err, p)
			}
			var checks []string
			for _, s := range p.Paths[0].Steps {
				checks = append(checks, s.Check...)
			}
			if p.Paths[0].Status != status || !slices.Equal(checks, want) {
				t.Errorf("%v, policies %v: %s, %q", role, policies, p.Paths[0].Status, checks)
			}
			sure, err := g.Paths(context.Background(), Query{From: []string{"alice"}, Complete: true})
			if err != nil || (len(sure.Paths) > 0) != (status == "static_snapshot") {
				t.Errorf("%v, policies %v: complete ways %v, %v", role, policies, written(sure), err)
			}
		}
	}
}

func TestKubeMetadata(t *testing.T) {
	app := map[string]string{"app": "web"}
	all := kubeSelector{}
	tests := []struct {
		name    string
		w       kubeWorkload
		network []kubeNetwork
		want    answer
	}{
		{"no policy", kubeWorkload{Labels: app}, nil, yes},
		{"a policy for incoming traffic", kubeWorkload{Labels: app}, []kubeNetwork{{Pods: all}}, yes},
		{"a policy for all pods", kubeWorkload{Labels: app}, []kubeNetwork{{Pods: all, Egress: true}}, unknown},
		{"a policy for others", kubeWorkload{Labels: app}, []kubeNetwork{{Pods: kubeSelector{Labels: map[string]string{"app": "db"}}, Egress: true}}, yes},
		{"one policy lets it", kubeWorkload{Labels: app}, []kubeNetwork{{Pods: all, Egress: true}, {Pods: kubeSelector{Labels: app}, Egress: true, Open: true}}, yes},
		{"a policy of another plugin", kubeWorkload{Labels: app}, nil, unknown},
		{"one policy lets it, next to a policy of another plugin", kubeWorkload{Labels: app}, []kubeNetwork{{Pods: all, Egress: true, Open: true}}, unknown},
		{"the network of the node", kubeWorkload{Labels: app, HostNetwork: true}, []kubeNetwork{{Pods: all, Egress: true}}, yes},
	}
	for _, tt := range tests {
		a := kubeNew(t)
		for i, n := range tt.network {
			a.put(kindKubeNetwork, n, "shop", string(rune('a'+i)))
		}
		if strings.HasSuffix(tt.name, "a policy of another plugin") {
			a.put(kindKubeCluster, kubeCluster{Networks: true})
		}
		w := tt.w
		w.Kind, w.Name, w.Live, w.Node, w.Tokens = "Pod", "p", true, "n1", []string{"sts.amazonaws.com"}
		id := a.workload(w)
		k := kubeOf(t, a.c)
		if len(k.runs) != 1 {
			t.Fatalf("%s: %d runs", tt.name, len(k.runs))
		}
		run := k.runs[0]
		if run.metadata != tt.want || k.grounds[run.ground].open != (tt.want == unknown) || run.hostNetwork != w.HostNetwork {
			t.Errorf("%s: %+v, %+v", tt.name, run, k.grounds[run.ground])
		}
		if k.nodes[run.node].id != id || k.nodes[run.account].id != kubeAccountID("prod", "shop", "default") || run.host != "n1" || !run.live || !slices.Equal(run.audiences, w.Tokens) {
			t.Errorf("%s: %+v", tt.name, run)
		}
	}
}
