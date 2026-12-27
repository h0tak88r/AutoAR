package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestKubeSandboxE2E drives a real artex-runner deployed by the Helm chart with
// backend=kubernetes, through its HTTP API, and inspects the cluster with kubectl.
// KEEP=1 deploy/helm/test/e2e-k3d.sh leaves a cluster it can run on (namespace
// artex-e2e). Enable with:
//
//	ARTEX_SANDBOX_KUBE_E2E=1
//	ARTEX_RUNNER_TOKEN=...                   (the release's ARTEX_RUNNER_TOKEN)
//	ARTEX_E2E_NAMESPACE=artex
//	ARTEX_E2E_KUBECONTEXT=k3d-artex          (optional)
//	ARTEX_E2E_INTERNET=1                     (optional: test allowed egress to example.com)
//	ARTEX_E2E_HELM_RELEASE=artex             (optional: test sandbox.selinuxLevel changes; runs
//	                                         helm upgrade on this release with this checkout's
//	                                         chart, then restores its level; needs go test
//	                                         -timeout 60m)
func TestKubeSandboxE2E(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_KUBE_E2E") != "1" {
		t.Skip("set ARTEX_SANDBOX_KUBE_E2E=1 (see deploy/helm/test/e2e-k3d.sh)")
	}
	ns := envDefault("ARTEX_E2E_NAMESPACE", "artex")
	kctx := os.Getenv("ARTEX_E2E_KUBECONTEXT")
	kubectl := func(args ...string) (string, error) {
		full := []string{"-n", ns}
		if kctx != "" {
			full = append(full, "--context", kctx)
		}
		out, err := exec.Command("kubectl", append(full, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	// The test owns its port-forward: a forward to a Service is pinned to one pod
	// and dies when that pod does, which the runner-restart case causes.
	const pfPort = "18799"
	var pf *exec.Cmd
	startPF := func() {
		args := []string{"-n", ns, "port-forward", "svc/" + envDefault("ARTEX_E2E_RUNNER_SVC", "artex-runner"), pfPort + ":8789"}
		if kctx != "" {
			args = append([]string{"--context", kctx}, args...)
		}
		pf = exec.Command("kubectl", args...)
		// Read only after Wait, when nothing writes to it any more.
		var stderr strings.Builder
		pf.Stderr = &stderr
		if err := pf.Start(); err != nil {
			t.Fatalf("port-forward: %v", err)
		}
		for i := 0; i < 50; i++ {
			if conn, err := net.DialTimeout("tcp", "127.0.0.1:"+pfPort, 200*time.Millisecond); err == nil {
				err := conn.Close()
				if err != nil {
					t.Logf("error closing port forward: %v", err)
					return
				}
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		_ = pf.Process.Kill()
		_ = pf.Wait()
		t.Fatalf("port-forward did not come up (kubectl %s; check ARTEX_E2E_NAMESPACE, ARTEX_E2E_KUBECONTEXT and ARTEX_E2E_RUNNER_SVC): %s",
			strings.Join(args, " "), strings.TrimSpace(stderr.String()))
	}
	stopPF := func() {
		if pf != nil && pf.Process != nil {
			_ = pf.Process.Kill()
			_ = pf.Wait()
		}
	}
	startPF()
	t.Cleanup(stopPF)

	c := NewClient("http://127.0.0.1:"+pfPort, os.Getenv(EnvRunnerToken))
	ctx := context.Background()

	health, err := c.Health(ctx)
	if err != nil || !health.OK {
		t.Fatalf("runner health = %+v, %v", health, err)
	}

	// A unique task per run; IDs with uppercase and '_' exercise the name hashing.
	taskID := fmt.Sprintf("E2E_task.%d", time.Now().UnixNano())
	h := kubeTaskHash(taskID)
	t.Cleanup(func() { _, _ = c.Delete(context.Background(), taskID) })

	// Pod names carry a generation suffix: find the task's pods by label.
	podOf := func(component string) string {
		out, _ := kubectl("get", "pod", "-l", LabelTaskHash+"="+h+","+LabelComponent+"="+component, "-o", "jsonpath={.items[*].metadata.name}")
		return out
	}

	run := func(t *testing.T, req ExecRequest) ExecResponse {
		t.Helper()
		if req.TimeoutMS == 0 {
			req.TimeoutMS = 60000
		}
		res, err := c.Exec(ctx, taskID, req)
		if err != nil {
			t.Fatalf("exec %v: %v", req.Argv, err)
		}
		return res
	}
	sh := func(t *testing.T, script string) ExecResponse {
		t.Helper()
		return run(t, ExecRequest{Argv: []string{"bash", "-c", script}})
	}

	// execAfterRestart runs argv in the task once the replaced runner answers.
	execAfterRestart := func(argv ...string) (res ExecResponse, err error) {
		stopPF()
		startPF()
		// A failed task setup alone takes minutes: bound the time, not the tries.
		for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(2 * time.Second) {
			res, err = c.Exec(ctx, taskID, ExecRequest{Argv: argv, TimeoutMS: 30000})
			if err == nil || time.Now().After(deadline) {
				return res, err
			}
		}
	}

	t.Run("identity and hardening", func(t *testing.T) {
		res := sh(t, `id -u; id -g; cat /proc/self/status | grep -E '^(NoNewPrivs|CapEff)'`)
		if res.ExitCode != 0 {
			t.Fatalf("%+v", res)
		}
		lines := strings.Fields(res.Stdout)
		if len(lines) < 2 || lines[0] != "10001" || lines[1] != "10001" {
			t.Fatalf("uid/gid = %q", res.Stdout)
		}
		if !regexpMatch(`NoNewPrivs:\s+1`, res.Stdout) {
			t.Errorf("no_new_privs not set: %q", res.Stdout)
		}
		if !regexpMatch(`CapEff:\s+0000000000000000`, res.Stdout) {
			t.Errorf("effective capabilities not empty: %q", res.Stdout)
		}
		if r := sh(t, `touch /etc/x 2>&1; echo rc=$?`); !strings.Contains(r.Stdout, "rc=1") {
			t.Errorf("root filesystem writable: %q", r.Stdout)
		}
		if r := sh(t, `ls /var/run/secrets/kubernetes.io/serviceaccount 2>&1; echo rc=$?`); strings.Contains(r.Stdout, "token") {
			t.Errorf("service account token mounted: %q", r.Stdout)
		}
		if r := sh(t, `env`); strings.Contains(r.Stdout, "KUBERNETES_") || strings.Contains(r.Stdout, "ARTEX_") || strings.Contains(r.Stdout, "ANTHROPIC") {
			t.Errorf("worker env leaks cluster or server values: %q", r.Stdout)
		}
	})

	t.Run("workspace persists and workdir and env apply", func(t *testing.T) {
		if r := sh(t, `mkdir -p sub && echo persisted > sub/f.txt`); r.ExitCode != 0 {
			t.Fatalf("%+v", r)
		}
		r := run(t, ExecRequest{Argv: []string{"bash", "-c", `pwd; cat f.txt; printf '%s' "$WEIRD"`}, Workdir: "/workspace/sub",
			Env: map[string]string{"WEIRD": `a b;$(id) "q"`}})
		if r.ExitCode != 0 || r.Stdout != "/workspace/sub\npersisted\na b;$(id) \"q\"" {
			t.Fatalf("%+v", r)
		}
	})

	t.Run("exit codes, timeout, truncation", func(t *testing.T) {
		if r := sh(t, `exit 7`); r.ExitCode != 7 || r.TimedOut {
			t.Fatalf("%+v", r)
		}
		r := run(t, ExecRequest{Argv: []string{"sleep", "60"}, TimeoutMS: 1500})
		if r.ExitCode != 124 || !r.TimedOut || r.DurationMS > 15000 {
			t.Fatalf("timeout: %+v", r)
		}
		r = sh(t, `head -c 3000000 /dev/zero | tr '\0' A`)
		if len(r.Stdout) != MaxOutputBytes || !r.Truncated {
			t.Fatalf("truncation: len=%d truncated=%v", len(r.Stdout), r.Truncated)
		}
	})

	t.Run("cluster objects", func(t *testing.T) {
		out, err := kubectl("get", "pods,svc,networkpolicy", "-l", LabelTaskHash+"="+h, "-o", "name")
		if err != nil {
			t.Fatal(out)
		}
		for _, want := range []string{"pod/artex-w-" + h, "pod/artex-p-" + h, "service/artex-p-" + h,
			"networkpolicy.networking.k8s.io/artex-w-" + h, "networkpolicy.networking.k8s.io/artex-p-" + h} {
			if !strings.Contains(out, want) {
				t.Errorf("missing %s in:\n%s", want, out)
			}
		}
		out, _ = kubectl("get", "pod", podOf(ComponentWorker), "-o", "jsonpath={.metadata.annotations.artex\\.task}")
		if out != taskID {
			t.Errorf("task annotation = %q", out)
		}
	})

	t.Run("network isolation", func(t *testing.T) {
		lookup := func(args ...string) string {
			out, err := kubectl(args...)
			if err != nil {
				return ""
			}
			return out
		}
		apiIP := lookup("get", "svc", "kubernetes", "-n", "default", "-o", "jsonpath={.spec.clusterIP}")
		panelIP := lookup("get", "svc", "-l", "app.kubernetes.io/component=panel", "-o", "jsonpath={.items[0].spec.clusterIP}")
		pgPod := lookup("get", "pod", "-l", "app.kubernetes.io/component=postgres", "-o", "jsonpath={.items[0].status.podIP}")
		dnsIP := lookup("get", "svc", "kube-dns", "-n", "kube-system", "-o", "jsonpath={.spec.clusterIP}")
		targets := map[string]string{
			"internet": "1.1.1.1:443",
			"kube-api": apiIP + ":443",
			"panel":    panelIP + ":8787",
			"postgres": pgPod + ":5432",
			"kube-dns": dnsIP + ":53",
			"metadata": "169.254.169.254:80",
		}
		for name, addr := range targets {
			if strings.HasPrefix(addr, ":") {
				t.Logf("skip %s: address unknown", name)
				continue
			}
			host, port, _ := strings.Cut(addr, ":")
			// Direct TCP connect, bypassing the proxy: must time out or be refused.
			// Anything else (no timeout binary, failed fork) fails the check.
			r := sh(t, fmt.Sprintf(`e=$(timeout 6 bash -c 'exec 3<>/dev/tcp/%s/%s' 2>&1); echo "rc=$? $e"`, host, port))
			blocked := strings.HasPrefix(r.Stdout, "rc=124 ") || (strings.HasPrefix(r.Stdout, "rc=1 ") &&
				regexpMatch(`Connection refused|No route to host|Network is unreachable`, r.Stdout))
			if !blocked {
				t.Errorf("worker reached %s (%s) directly, or the check could not run: %q", name, addr, r.Stdout)
			}
		}
		// Through the proxy: cluster addresses are refused BY THE PROXY (403), which
		// also proves the worker reaches its proxy (a connect failure would hide it).
		if panelIP != "" {
			r := sh(t, fmt.Sprintf(`curl -s -o /dev/null -w '%%{http_code}' --max-time 10 http://%s:8787/api/health`, panelIP))
			if r.Stdout != "403" {
				t.Errorf("panel via proxy: got %q, want the proxy's 403", r.Stdout)
			}
		}
		// Out-of-scope domain: the proxy answers the CONNECT with 403.
		r := sh(t, `curl -s -o /dev/null -w '%{http_connect}' --max-time 15 https://example.org`)
		if r.Stdout != "403" {
			t.Errorf("out-of-scope CONNECT: got %q, want the proxy's 403", r.Stdout)
		}
		// SOCKS5 path refuses too.
		r = sh(t, `curl -s -o /dev/null -w '%{http_code}' --max-time 15 --socks5-hostname "${ALL_PROXY#socks5h://}" https://example.org; echo " rc=$?"`)
		if strings.HasPrefix(r.Stdout, "200") {
			t.Errorf("out-of-scope host reachable over SOCKS5: %q", r.Stdout)
		}
	})

	t.Run("in-scope egress through proxy", func(t *testing.T) {
		if os.Getenv("ARTEX_E2E_INTERNET") != "1" {
			t.Skip("set ARTEX_E2E_INTERNET=1 to test egress to example.com")
		}
		r := run(t, ExecRequest{Argv: []string{"bash", "-c", `curl -s -o /dev/null -w '%{http_code}' --max-time 20 https://example.com`},
			ScopeDomains: []string{"example.com"}})
		if r.Stdout != "200" {
			t.Fatalf("in-scope request: %+v", r)
		}
		// The proxy logs the decision to the per-task audit file on the volume.
		audit, err := kubectl("exec", podOf(ComponentProxy), "-c", kubeProxyName, "--", "cat", "/audit/egress.jsonl")
		if err != nil || !strings.Contains(audit, "example.com") {
			t.Errorf("proxy decision not logged: %v %q", err, audit)
		}
		// Scope change replaced the proxy; the worker kept its workspace.
		if r := sh(t, `cat sub/f.txt`); r.Stdout != "persisted\n" {
			t.Errorf("workspace lost across scope change: %+v", r)
		}
	})

	t.Run("kill stops running commands", func(t *testing.T) {
		var wg sync.WaitGroup
		var res ExecResponse
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, _ = c.Exec(ctx, taskID, ExecRequest{Argv: []string{"sleep", "300"}, TimeoutMS: 600000})
		}()
		// Kill only once the command runs.
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			if r := sh(t, `pgrep -u 10001 -x sleep || true`); strings.TrimSpace(r.Stdout) != "" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("sleep 300 never started")
			}
		}
		start := time.Now()
		if _, err := c.Kill(ctx, taskID); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatal("exec still running 30s after Kill")
		}
		if res.ExitCode == 0 {
			t.Errorf("killed exec exit code 0: %+v", res)
		}
		t.Logf("kill returned the exec in %s (exit %d)", time.Since(start), res.ExitCode)
		if r := sh(t, `pgrep -u 10001 sleep || echo none`); !strings.Contains(r.Stdout, "none") {
			t.Errorf("sleep survived Kill: %q", r.Stdout)
		}
	})

	t.Run("runner restart recovers tasks", func(t *testing.T) {
		before := podOf(ComponentWorker)
		if out, err := kubectl("rollout", "restart", "deploy", "-l", "app.kubernetes.io/component=runner"); err != nil {
			t.Fatal(out)
		}
		if out, err := kubectl("rollout", "status", "deploy", "-l", "app.kubernetes.io/component=runner", "--timeout=120s"); err != nil {
			t.Fatal(out)
		}
		r, err := execAfterRestart("cat", "sub/f.txt")
		if err != nil || r.Stdout != "persisted\n" {
			t.Fatalf("exec after runner restart: %+v %v", r, err)
		}
		if after := podOf(ComponentWorker); before == "" || before != after {
			t.Errorf("worker pod replaced across runner restart (%s -> %s): recovery did not adopt it", before, podOf(ComponentWorker))
		}
	})

	// The level is changed as an operator does it, with helm upgrade: the
	// admission policy must change with the runner. On a node without SELinux the
	// runtime ignores the level, so only the replacement of the pods is tested.
	// On an SELinux node the process label and /workspace are checked too, but
	// the level is never removed: pods without a shared level may not start there.
	t.Run("SELinux level change replaces adopted pods", func(t *testing.T) {
		release := os.Getenv("ARTEX_E2E_HELM_RELEASE")
		if release == "" {
			t.Skip("set ARTEX_E2E_HELM_RELEASE to test sandbox.selinuxLevel changes with helm upgrade")
		}
		helm := func(args ...string) ([]byte, error) {
			args = append(args, "-n", ns)
			if kctx != "" {
				args = append(args, "--kube-context", kctx)
			}
			cmd := exec.Command("helm", args...)
			var stderr strings.Builder
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				err = fmt.Errorf("helm %s: %w: %s", args[0], err, stderr.String())
			}
			return out, err
		}
		setLevel := func(level string) error {
			_, err := helm("upgrade", release, "../deploy/helm/artex", "--reuse-values", "--wait", "--timeout", "5m",
				"--set-string", "sandbox.selinuxLevel="+strings.ReplaceAll(level, ",", `\,`))
			return err
		}

		// The go test timeout ends the process without running the cleanup that
		// restores the release: do not start without the time for it.
		if d, ok := t.Deadline(); ok && time.Until(d) < 45*time.Minute {
			t.Fatal("not enough time left to change and restore the release: run go test with -timeout 60m")
		}

		out, err := helm("get", "values", release, "--all", "-o", "json")
		if err != nil {
			t.Fatal(err)
		}
		var values struct {
			Sandbox struct {
				SELinuxLevel string `json:"selinuxLevel"`
			} `json:"sandbox"`
		}
		if err := json.Unmarshal(out, &values); err != nil {
			t.Fatalf("helm get values: %v", err)
		}
		original := values.Sandbox.SELinuxLevel
		t.Cleanup(func() {
			if err := setLevel(original); err != nil {
				t.Errorf("restore sandbox.selinuxLevel=%q: %v", original, err)
			}
			stopPF()
			startPF()
		})
		// An SELinux label is user:role:type:level; AppArmor nodes print a profile
		// name here instead.
		processLabel := func(r ExecResponse) (label string, selinux bool) {
			label = strings.Trim(r.Stdout, "\x00\n ")
			return label, strings.Contains(label, ":s0")
		}
		label, selinux := processLabel(sh(t, `cat /proc/self/attr/current`))
		t.Logf("release level %q, worker process label %q", original, label)

		var levels []string
		for _, l := range []string{"s0:c900,c901", "s0:c902,c903", "s0:c904,c905"} {
			if l != original && len(levels) < 2 {
				levels = append(levels, l)
			}
		}
		if !selinux {
			levels = append(levels, "", levels[0]) // removed, then enabled
		}
		current := original
		for _, level := range levels {
			step := fmt.Sprintf("%q -> %q", current, level)
			current = level
			proxy, worker := podOf(ComponentProxy), podOf(ComponentWorker)
			if proxy == "" || worker == "" {
				t.Fatalf("%s: no task pods to adopt (proxy %q, worker %q)", step, proxy, worker)
			}
			if err := setLevel(level); err != nil {
				t.Fatalf("%s: %v", step, err)
			}
			// The upgrade itself must leave the task pods: only then does the
			// next exec test their adoption.
			if p, w := podOf(ComponentProxy), podOf(ComponentWorker); p != proxy || w != worker {
				t.Fatalf("%s: task pods changed before the exec (%s, %s -> %s, %s)", step, proxy, worker, p, w)
			}
			r, err := execAfterRestart("cat", "/proc/self/attr/current")
			if err != nil {
				t.Fatalf("%s: exec after the upgrade: %v", step, err)
			}
			for component, old := range map[string]string{ComponentProxy: proxy, ComponentWorker: worker} {
				name := podOf(component)
				// One name: podOf joins several with a space.
				if name == "" || name == old || strings.Contains(name, " ") {
					t.Errorf("%s: %s pod %q, want one new pod instead of %s", step, component, name, old)
					continue
				}
				got, err := kubectl("get", "pod", name, "-o",
					"jsonpath={.spec.securityContext.seLinuxOptions.level}|{.spec.containers[0].securityContext.seLinuxOptions.level}")
				if want := level + "|" + level; err != nil || got != want {
					t.Errorf("%s: %s pod|container level = %q, %v, want %q", step, component, got, err, want)
				}
			}
			label, _ := processLabel(r)
			t.Logf("%s: worker process label %q", step, label)
			if selinux && !strings.HasSuffix(label, ":"+level) {
				t.Errorf("%s: worker runs as %q, want level %s", step, label, level)
			}
			if r := sh(t, `cat /workspace/sub/f.txt`); r.Stdout != "persisted\n" {
				t.Errorf("%s: workspace not readable after the replacement: %+v", step, r)
			}
		}
	})

	t.Run("delete removes task objects", func(t *testing.T) {
		if _, err := c.Delete(ctx, taskID); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(60 * time.Second)
		for {
			out, _ := kubectl("get", "pods,svc,networkpolicy", "-l", LabelTaskHash+"="+h, "-o", "name")
			if out == "" || strings.Contains(out, "No resources") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("objects left after delete:\n%s", out)
			}
			time.Sleep(2 * time.Second)
		}
	})
}

func envDefault(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func regexpMatch(pattern, s string) bool {
	return regexp.MustCompile(pattern).MatchString(s)
}
