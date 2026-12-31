package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// With runMainEnv set, the test binary is the runner.
const runMainEnv = "ARTEX_RUNNER_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// serveDocker is a Docker API on a unix socket. It returns the path of the socket.
func serveDocker(t *testing.T, handle http.HandlerFunc) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "artex") // the path of a socket has to be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handle}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func TestParseDNSList(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "comma separated",
			input: "10.21.232.232,10.22.232.232,1.1.1.1",
			want:  []string{"10.21.232.232", "10.22.232.232", "1.1.1.1"},
		},
		{
			name:  "space separated",
			input: "10.21.232.232 10.22.232.232",
			want:  []string{"10.21.232.232", "10.22.232.232"},
		},
		{
			name:  "mixed separators with surrounding whitespace",
			input: "  10.21.232.232 ,  10.22.232.232\t1.1.1.1 ",
			want:  []string{"10.21.232.232", "10.22.232.232", "1.1.1.1"},
		},
		{
			name:  "newline separated",
			input: "10.21.232.232\n10.22.232.232\n",
			want:  []string{"10.21.232.232", "10.22.232.232"},
		},
		{
			name:  "ipv6 addresses",
			input: "2001:db8::1,fd00::53",
			want:  []string{"2001:db8::1", "fd00::53"},
		},
		{
			name:  "empty input",
			input: "",
			want:  nil,
		},
		{
			name:  "only separators and whitespace",
			input: " ,  \t\n ,, ",
			want:  nil,
		},
		{
			name:  "invalid entries dropped with valid kept",
			input: "10.21.232.232,not-an-ip,10.22.232.232",
			want:  []string{"10.21.232.232", "10.22.232.232"},
		},
		{
			name:  "hostnames are not addresses and are dropped",
			input: "dns.corp.example,10.21.232.232",
			want:  []string{"10.21.232.232"},
		},
		{
			name:  "all invalid",
			input: "nope,,still-nope",
			want:  nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseDNSList(tc.input)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseDNSList(%q) = %v, want %v", tc.input, got, tc.want)
			}
			// Every returned entry must be a parseable IP (the contract the
			// Docker daemon will enforce on HostConfig.Dns).
			for _, e := range got {
				if net.ParseIP(e) == nil {
					t.Fatalf("parseDNSList(%q) returned non-IP entry %q", tc.input, e)
				}
			}
		})
	}
}

func TestParseWorkerMemoryMiB(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  int64
	}{
		{name: "unset keeps the backend default", input: "", want: 0},
		{name: "whitespace only keeps the default", input: "   ", want: 0},
		{name: "a MiB value", input: "4096", want: 4096},
		{name: "surrounding whitespace", input: " 4096 ", want: 4096},
		{name: "lower bound", input: "512", want: 512},
		{name: "upper bound", input: "32768", want: 32768},
		{name: "below the lower bound", input: "511", want: 0},
		{name: "above the upper bound", input: "32769", want: 0},
		{name: "zero keeps the default", input: "0", want: 0},
		{name: "negative", input: "-1", want: 0},
		{name: "non-integer", input: "4096.5", want: 0},
		{name: "a size suffix is not a MiB integer", input: "4g", want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseWorkerMemoryMiB(tc.input); got != tc.want {
				t.Fatalf("parseWorkerMemoryMiB(%q) = %d, want %d", tc.input, got, tc.want)
			}
		})
	}
}

func TestParseExtraHosts(t *testing.T) {
	cases := []struct {
		name            string
		input           string
		captureUpstream string
		want            []string
	}{
		{name: "host gateway", input: "host.docker.internal:host-gateway", want: []string{"host.docker.internal:host-gateway"}},
		{name: "ipv4 and ipv6", input: "db.test:192.0.2.10,v6.test:2001:db8::1", want: []string{"db.test:192.0.2.10", "v6.test:2001:db8::1"}},
		{name: "RFC 1123 hostnames", input: "API-v1.Example.COM:192.0.2.30,db:192.0.2.31", want: []string{"API-v1.Example.COM:192.0.2.30", "db:192.0.2.31"}},
		{name: "duplicate hostnames keep the first entry", input: "db.test:192.0.2.30,DB.test:192.0.2.31,good.test:192.0.2.20", want: []string{"db.test:192.0.2.30", "good.test:192.0.2.20"}},
		{name: "mixed separators", input: "one.test:192.0.2.1, two.test:192.0.2.2\nthree.test:host-gateway", want: []string{"one.test:192.0.2.1", "two.test:192.0.2.2", "three.test:host-gateway"}},
		{name: "invalid addresses dropped", input: "missing-colon,empty:,bad.test:not-ip,zone.test:2001:db8::1%eth0,good.test:192.0.2.20", want: []string{"good.test:192.0.2.20"}},
		{name: "invalid hostnames dropped", input: "bad#fragment.test:192.0.2.1,bad/path.test:192.0.2.1,bad_under.test:192.0.2.1,-leading.test:192.0.2.1,trailing-.test:192.0.2.1,double..dot.test:192.0.2.1,trailing.dot.:192.0.2.1,bad\x00.test:192.0.2.1,good.test:192.0.2.20", want: []string{"good.test:192.0.2.20"}},
		{name: "reserved infrastructure names dropped", input: "artex:192.0.2.1,ARTEX:192.0.2.1,artex-runner:192.0.2.1,artex-proxy-t1:192.0.2.1,artex-egress-t1:192.0.2.1,artex-worker-t1:192.0.2.1,artex-mcp-t1:192.0.2.1,good.test:192.0.2.20", want: []string{"good.test:192.0.2.20"}},
		{name: "localhost names dropped", input: "localhost:192.0.2.1,LOCALHOST:192.0.2.1,api.localhost:192.0.2.1,good.test:192.0.2.20", want: []string{"good.test:192.0.2.20"}},
		{name: "configured capture hostname dropped", input: "capture.internal:192.0.2.1,CAPTURE.INTERNAL:192.0.2.2,good.test:192.0.2.20", captureUpstream: "capture.internal:8788", want: []string{"good.test:192.0.2.20"}},
		{name: "absolute capture hostname dropped", input: "capture.internal:192.0.2.1,good.test:192.0.2.20", captureUpstream: "capture.internal.:8788", want: []string{"good.test:192.0.2.20"}},
		{name: "never allowed addresses dropped", input: "loopback.test:127.0.0.1,loopback6.test:::1,unspecified.test:0.0.0.0,unspecified6.test:::,metadata.test:169.254.169.254,mapped.test:::ffff:127.0.0.1,management.test:100.64.0.1,management6.test:fd7a:115c:a1e0::1,good.test:192.0.2.20", want: []string{"good.test:192.0.2.20"}},
		{name: "overlong hostname label", input: strings.Repeat("a", 64) + ".test:192.0.2.1", want: nil},
		{name: "overlong hostname", input: strings.Repeat("a.", 127) + "a:192.0.2.1", want: nil},
		{name: "IP literal as hostname", input: "192.0.2.1:192.0.2.2", want: nil},
		{name: "empty", input: "", want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseExtraHosts(tc.input, tc.captureUpstream); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseExtraHosts(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

// main asks for the token first, so a missing or unexpanded one stops the
// runner before it builds a backend or recovers a container. The refusal
// never repeats the value.
func TestRunnerTokenRefusesAMissingOrUnexpandedToken(t *testing.T) {
	for _, bad := range []string{
		"",
		" \t\n",
		"$(openssl rand -hex 32)",
		"  $(openssl rand -hex 32)\n",
		"${ARTEX_RUNNER_TOKEN_FROM_A_VAULT}",
		"hunter2-$(openssl rand -hex 32)",
	} {
		t.Setenv(sandbox.EnvRunnerToken, bad)
		token, err := runnerToken()
		if err == nil || token != "" {
			t.Errorf("runnerToken() with %q: token %q, error %v; want a refusal and no token", bad, token, err)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, sandbox.EnvRunnerToken) {
			t.Errorf("the refusal of %q does not name %s: %s", bad, sandbox.EnvRunnerToken, msg)
		}
		if value := strings.TrimSpace(bad); value != "" && (strings.Contains(msg, value) ||
			strings.Contains(msg, "hunter2") || strings.Contains(msg, "openssl") || strings.Contains(msg, "VAULT")) {
			t.Errorf("the refusal of %q prints the token: %s", bad, msg)
		}
	}
	for _, ok := range []string{"testtoken", strings.Repeat("0123456789abcdef", 4), "pa$$word"} {
		t.Setenv(sandbox.EnvRunnerToken, "  "+ok+"\n")
		if token, err := runnerToken(); err != nil || token != ok {
			t.Errorf("runnerToken() with %q: token %q, error %v; want the token", ok, token, err)
		}
	}
}

// The runner does not start with an upstream proxy it cannot use, nor with a
// backend that would ignore it: the tasks would connect to targets directly.
func TestBuildBackendUpstreamProxy(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	for _, c := range []struct{ backend, value, refusal string }{
		{"docker", "", ""},
		{"docker", " \t", ""},
		{"docker", "http://op:s3cr3t@proxy.example:3128", ""},
		{"docker", "https://op:s3cr3t@proxy.example:8443", ""},
		{"docker", "socks5://op:s3cr3t@10.0.0.5:1080", ""},
		{"docker", "ftp://op:s3cr3t@proxy.example:3128", "no other scheme"},
		{"docker", "http://op:s3cr3t@proxy.example", "needs a port"},
		{"docker", "http://op:s3cr3t@127.0.0.1:3128", "loopback"},
		{"kubernetes", "http://op:s3cr3t@proxy.example:3128", "not supported by the Kubernetes backend"},
	} {
		t.Setenv(sandbox.EnvRunnerBackend, c.backend)
		t.Setenv(sandbox.EnvEgressUpstreamProxy, c.value)
		_, err := buildBackend()
		switch {
		case c.refusal == "" && err != nil:
			t.Errorf("%s %q: %v", c.backend, c.value, err)
		case c.refusal != "" && (err == nil || !strings.Contains(err.Error(), c.refusal) ||
			!strings.Contains(err.Error(), sandbox.EnvEgressUpstreamProxy) || strings.Contains(err.Error(), "s3cr3t")):
			t.Errorf("%s %q: error %v, want %q and no value", c.backend, c.value, err, c.refusal)
		}
	}
	if s := out.String(); strings.Contains(s, "s3cr3t") || strings.Count(s, "upstream_proxy=true") != 3 || strings.Count(s, "upstream_proxy=false") != 2 {
		t.Errorf("log of the runner:\n%s", s)
	}
}

// The egress proxy of a task gets the value: without it the task would connect to
// targets directly.
func TestRunnerHandsTheUpstreamProxyToTheTaskProxy(t *testing.T) {
	envs := make(chan []string, 1)
	var taskNet map[string]any
	sock := serveDocker(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /networks":
			_, _ = io.WriteString(w, `[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`)
		case "GET /networks/egress-net":
			_, _ = io.WriteString(w, `{}`)
		case "GET /networks/artex-task-n1":
			if taskNet == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(taskNet)
		case "POST /networks/create":
			_ = json.NewDecoder(r.Body).Decode(&taskNet)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"Id":"net"}`)
		case "POST /containers/create":
			if r.URL.Query().Get("name") == "artex-egress-n1" {
				var spec struct{ Env []string }
				_ = json.NewDecoder(r.Body).Decode(&spec)
				envs <- spec.Env
			}
			w.WriteHeader(http.StatusInternalServerError) // the test ends here
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	const value = "socks5://op:s3cr3t@10.0.0.5:1080"
	dir := t.TempDir()
	for k, v := range map[string]string{
		"DOCKER_HOST": "", "DOCKER_SOCK": sock, "KUBERNETES_SERVICE_HOST": "", sandbox.EnvRunnerBackend: "docker",
		sandbox.EnvWorkspaceRoot: dir, sandbox.EnvAuditRoot: dir, sandbox.EnvEgressUpstreamProxy: value,
	} {
		t.Setenv(k, v)
	}
	b, err := buildBackend()
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.Exec(context.Background(), "n1", sandbox.ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
	select {
	case env := <-envs:
		if !slices.Contains(env, sandbox.EnvEgressUpstreamProxy+"="+value) {
			t.Errorf("environment of the egress proxy: %q", env)
		}
	default:
		t.Fatalf("no egress proxy was created: %v", err)
	}
}

// With an upstream proxy the runner does not start next to an egress proxy that it
// could not list or remove. Without one it starts and logs what it always did.
func TestRunnerStartAndTheOldEgressProxies(t *testing.T) {
	const upstream = "http://op:s3cr3t@proxy.example:3128"
	for _, c := range []struct {
		name, value  string
		list, remove int
		starts       bool
		logs         string
	}{
		{"removed", upstream, 200, 204, true, "recovered 1 managed task container(s) by label"},
		{"not removed", upstream, 200, 500, false, "remove container old-proxy: HTTP 500"},
		{"not listed", upstream, 500, 204, false, "list containers HTTP 500"},
		{"not removed", "", 200, 500, true, "recovered 1 managed task container(s) by label"},
		{"not listed", "", 500, 204, true, "startup container recovery warning: "},
	} {
		sock := serveDocker(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "GET /containers/json":
				w.WriteHeader(c.list)
				_ = json.NewEncoder(w).Encode([]any{map[string]any{"Id": "old-proxy", "Labels": map[string]string{
					sandbox.LabelManagedBy: sandbox.ManagedByRunner, sandbox.LabelTask: "t1", sandbox.LabelComponent: sandbox.ComponentProxy}}})
			case "DELETE /containers/old-proxy":
				w.WriteHeader(c.remove)
			case "GET /networks":
				_, _ = io.WriteString(w, `[]`)
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		dir := t.TempDir()
		cmd := exec.CommandContext(ctx, os.Args[0])
		cmd.Env = append(os.Environ(), runMainEnv+"=1", "DOCKER_HOST=", "DOCKER_SOCK="+sock, "ARTEX_RUNNER_ADDR=127.0.0.1:0",
			sandbox.EnvRunnerToken+"=testtoken", sandbox.EnvRunnerBackend+"=docker", sandbox.EnvWorkspaceRoot+"="+dir,
			sandbox.EnvAuditRoot+"="+dir, sandbox.EnvEgressUpstreamProxy+"="+c.value)
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		started := false
		for sc := bufio.NewScanner(stderr); !started && sc.Scan(); {
			out.WriteString(sc.Text() + "\n")
			started = strings.Contains(sc.Text(), "listening on")
		}
		if started {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		refused := strings.Contains(out.String(), "refusing to start with "+sandbox.EnvEgressUpstreamProxy)
		if started != c.starts || refused == c.starts || !started && cmd.ProcessState.ExitCode() != 1 ||
			!strings.Contains(out.String(), c.logs) || strings.Contains(out.String(), "s3cr3t") {
			t.Errorf("%s, setting %q: started %v, %v, log:\n%s", c.name, c.value, started, cmd.ProcessState, out.String())
		}
	}
}

func TestBuildBackendAllowUnisolatedPodmanWarning(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	t.Setenv(sandbox.EnvRunnerBackend, sandbox.BackendDocker)
	t.Setenv(sandbox.EnvEgressUpstreamProxy, "")
	t.Setenv(sandbox.EnvAllowUnisolatedPodmanBridge, "1")
	if _, err := buildBackend(); err != nil {
		t.Fatalf("buildBackend: %v", err)
	}
	if !strings.Contains(out.String(), "WARNING: "+sandbox.EnvAllowUnisolatedPodmanBridge+"=1") {
		t.Fatalf("expected startup warning for %s=1, got:\n%s", sandbox.EnvAllowUnisolatedPodmanBridge, out.String())
	}
}
