package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestValidateExecIDAndCaptureCallToken(t *testing.T) {
	ca, _ := testCert(t, true)
	const validHex = "0123456789abcdef0123456789abcdef"

	req := ExecRequest{
		Argv:    []string{"true"},
		ExecID:  validHex,
		Capture: &ExecCapture{CACertPEM: ca, Token: "token-1", CallToken: validHex},
	}
	if err := ValidateExecRequest(&req); err != nil {
		t.Fatalf("valid exec_id and call_token rejected: %v", err)
	}
	for _, bad := range []string{"short", "ABCDEF0123456789", "0123456789abcdeg", strings.Repeat("a", 65), "0123456789abcdef:extra"} {
		badExec := ExecRequest{Argv: []string{"true"}, ExecID: bad}
		if err := ValidateExecRequest(&badExec); !errors.Is(err, ErrBadRequest) {
			t.Errorf("bad exec_id %q: err = %v, want ErrBadRequest", bad, err)
		}
		badCap := ExecRequest{Argv: []string{"true"}, Capture: &ExecCapture{CACertPEM: ca, Token: "token-1", CallToken: bad}}
		if err := ValidateExecRequest(&badCap); !errors.Is(err, ErrBadRequest) {
			t.Errorf("bad call_token %q: err = %v, want ErrBadRequest", bad, err)
		}
	}
}

func TestWrappedAndKubeExecArgvIncludeExecIDAndCallToken(t *testing.T) {
	const execID = "abcdef0123456789abcdef0123456789"
	const callTok = "1234567890abcdef1234567890abcdef"
	req := ExecRequest{
		Argv:      []string{"bash", "-c", "echo hi"},
		ExecID:    execID,
		TimeoutMS: 5000,
		Capture:   &ExecCapture{Token: "tok", CallToken: callTok},
	}
	dockerArgv := wrappedExecArgv(req, LandlockEnforce)
	if !slices.Contains(dockerArgv, "--exec-id="+execID) {
		t.Fatalf("wrappedExecArgv missing --exec-id: %v", dockerArgv)
	}
	kubeArgv := kubeExecArgv(req, "10.96.0.10", LandlockEnforce)
	if !slices.Contains(kubeArgv, "--exec-id="+execID) {
		t.Fatalf("kubeExecArgv missing --exec-id: %v", kubeArgv)
	}
	wantProxy := "http://" + CallTokenUser + ":" + callTok + "@10.96.0.10:3128"
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if !slices.Contains(kubeArgv, k+"="+wantProxy) {
			t.Fatalf("kubeExecArgv missing %s=%s: %v", k, wantProxy, kubeArgv)
		}
	}
}

func TestRunnerCancelExecEndpointAndClient(t *testing.T) {
	fb := newFakeBackend()
	rs, err := NewRunnerServer("tok-cancel-exec", "test", fb)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	c := NewClient(srv.URL, "tok-cancel-exec")

	const execID = "0123456789abcdef0123456789abcdef"
	if _, err := c.Exec(context.Background(), "task-1", ExecRequest{Argv: []string{"true"}, ExecID: execID}); err != nil {
		t.Fatal(err)
	}
	if err := c.CancelExec(context.Background(), "task-1", execID); err != nil {
		t.Fatalf("CancelExec failed: %v", err)
	}
	if err := c.CancelExec(context.Background(), "task-1", "bad-id"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("CancelExec invalid exec_id err = %v, want ErrBadRequest", err)
	}
	if err := c.CancelExec(context.Background(), "missing-task", execID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CancelExec missing task err = %v, want ErrNotFound", err)
	}
}

func TestDockerBackendCancelExecDoesNotRemoveWorker(t *testing.T) {
	var mu sync.Mutex
	var execCmds [][]string
	var removed []string
	fakeDocker := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/exec"):
			var body struct {
				Cmd []string `json:"Cmd"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			execCmds = append(execCmds, body.Cmd)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-cancel-1"})
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && p == "/exec/exec-cancel-1/json":
			_ = json.NewEncoder(w).Encode(map[string]any{"Running": false, "ExitCode": 0})
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			mu.Lock()
			removed = append(removed, p)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	b, _ := newCaptureBackend(t, fakeDocker, "")
	tc := seedTask(b, "t-cancel", "worker-keep-alive", "proxy-1", "artex-task-t-cancel")
	const execID = "0123456789abcdef0123456789abcdef"
	if err := b.CancelExec(context.Background(), "t-cancel", execID); err != nil {
		t.Fatalf("DockerBackend.CancelExec: %v", err)
	}
	mu.Lock()
	cmds := slices.Clone(execCmds)
	rem := slices.Clone(removed)
	mu.Unlock()
	if len(rem) != 0 {
		t.Fatalf("CancelExec removed container(s): %v", rem)
	}
	if tc.workerID != "worker-keep-alive" {
		t.Fatalf("CancelExec cleared workerID: %q", tc.workerID)
	}
	wantCmd := []string{"/usr/local/bin/artex-exec-wrap", "--kill-exec", execID}
	if len(cmds) != 1 || !slices.Equal(cmds[0], wantCmd) {
		t.Fatalf("CancelExec cmd = %v, want %v", cmds, wantCmd)
	}
}

func TestKubernetesBackendCancelExecDoesNotKillUIDOrDeletePod(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	f.mu.Lock()
	f.objs["pods"]["artex-worker-pod-1"] = map[string]any{
		"metadata": map[string]any{"name": "artex-worker-pod-1", "uid": "uid-1"},
	}
	f.mu.Unlock()
	b.setTask("t-kube-cancel", &kubeTask{
		taskID:    "t-kube-cancel",
		workerPod: "artex-worker-pod-1",
		workerUID: "uid-1",
		proxyIP:   "10.96.0.20",
	})
	const execID = "abcdef0123456789abcdef0123456789"
	if err := b.CancelExec(context.Background(), "t-kube-cancel", execID); err != nil {
		t.Fatalf("KubernetesBackend.CancelExec: %v", err)
	}
	f.mu.Lock()
	execs := slices.Clone(f.execs)
	ops := slices.Clone(f.ops)
	f.mu.Unlock()
	wantCmd := []string{"/usr/local/bin/artex-exec-wrap", "--kill-exec", execID}
	found := false
	for _, argv := range execs {
		if slices.Contains(argv, "--kill-uid") {
			t.Fatalf("CancelExec invoked --kill-uid: %v", argv)
		}
		if slices.Equal(argv, wantCmd) {
			found = true
		}
	}
	if !found {
		t.Fatalf("CancelExec did not run %v: %+v", wantCmd, execs)
	}
	for _, op := range ops {
		if strings.HasPrefix(op, "delete pods/") {
			t.Fatalf("CancelExec deleted pod: %v", ops)
		}
	}
	if kt := b.getTask("t-kube-cancel"); kt == nil || kt.workerPod != "artex-worker-pod-1" {
		t.Fatalf("CancelExec modified worker pod state: %+v", kt)
	}
}
