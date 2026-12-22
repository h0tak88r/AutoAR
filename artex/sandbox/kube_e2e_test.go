package sandbox

import (
	"context"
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
// scripts/k3d-e2e.sh sets everything up. Enable with:
//
//	ARTEX_SANDBOX_KUBE_E2E=1
//	ARTEX_RUNNER_TOKEN=...                   (the release's ARTEX_RUNNER_TOKEN)
//	ARTEX_E2E_NAMESPACE=artex
//	ARTEX_E2E_KUBECONTEXT=k3d-artex          (optional)
//	ARTEX_E2E_INTERNET=1                     (optional: test allowed egress to example.com)
func TestKubeSandboxE2E(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_KUBE_E2E") != "1" {
		t.Skip("set ARTEX_SANDBOX_KUBE_E2E=1 (see scripts/k3d-e2e.sh)")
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
		if err := pf.Start(); err != nil {
			t.Fatalf("port-forward: %v", err)
		}
		for i := 0; i < 50; i++ {
			if conn, err := net.DialTimeout("tcp", "127.0.0.1:"+pfPort, 200*time.Millisecond); err == nil {
				conn.Close()
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatal("port-forward did not come up")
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
		stopPF()
		startPF()
		var r ExecResponse
		var err error
		for i := 0; i < 30; i++ {
			r, err = c.Exec(ctx, taskID, ExecRequest{Argv: []string{"cat", "sub/f.txt"}, TimeoutMS: 30000})
			if err == nil {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if err != nil || r.Stdout != "persisted\n" {
			t.Fatalf("exec after runner restart: %+v %v", r, err)
		}
		if after := podOf(ComponentWorker); before == "" || before != after {
			t.Errorf("worker pod replaced across runner restart (%s -> %s): recovery did not adopt it", before, podOf(ComponentWorker))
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
