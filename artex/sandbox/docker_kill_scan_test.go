package sandbox

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"testing"
)

func TestProcScanRequiresCompletedExec(t *testing.T) {
	for _, tc := range []struct {
		name, inspect string
		status, start int
		short, ok     bool
	}{
		{name: "verified exit", inspect: `{"Running":false,"ExitCode":0}`, ok: true},
		{name: "running", inspect: `{"Running":true,"ExitCode":null}`},
		{name: "running with stale exit", inspect: `{"Running":true,"ExitCode":0}`},
		{name: "absent running flag", inspect: `{"ExitCode":0}`},
		{name: "absent exit code", inspect: `{"Running":false}`},
		{name: "unknown exit", inspect: `{"Running":false,"ExitCode":null}`},
		{name: "nonzero exit", inspect: `{"Running":false,"ExitCode":2}`},
		{name: "failed attach", start: 500, inspect: `{"Running":false,"ExitCode":0}`},
		{name: "incomplete stream", short: true, inspect: `{"Running":false,"ExitCode":0}`},
		{name: "failed inspect", status: 500, inspect: `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/containers/worker/exec":
					var c struct {
						User       string
						Privileged bool
						Cmd        []string
					}
					if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
						t.Error(err)
					}
					if c.User != fmt.Sprintf("%d:%d", WorkerUID, WorkerGID) || c.Privileged || !slices.Equal(c.Cmd, []string{"/usr/local/bin/artex-exec-wrap", "--kill-uid", strconv.Itoa(WorkerUID)}) {
						t.Errorf("unexpected scan identity or command: %+v", c)
					}
					fmt.Fprint(w, `{"Id":"scan"}`)
				case "/exec/scan/start":
					if tc.short {
						w.Header().Set("Content-Length", "8")
						fmt.Fprint(w, "x")
					} else if tc.start != 0 {
						w.WriteHeader(tc.start)
					}
				case "/exec/scan/json":
					if tc.status != 0 {
						w.WriteHeader(tc.status)
					}
					fmt.Fprint(w, tc.inspect)
				default:
					http.NotFound(w, r)
				}
			}))
			if err := b.killWorkerByProcScan(t.Context(), "worker"); (err == nil) != tc.ok {
				t.Errorf("expected success %t, got %v", tc.ok, err)
			}
		})
	}
}
