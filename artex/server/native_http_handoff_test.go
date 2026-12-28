package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

// Use independent records for the tester (recorded responses), the defender
// (receiver logs) and the task (a PostgreSQL archive). All three clients send
// identical requests; the unrelated client's copied UA must stay a candidate.
func TestNativeHTTPDefenderHandoff(t *testing.T) {
	skipWithoutDSN(t)
	python, err := exec.LookPath("python")
	if err != nil {
		python, err = exec.LookPath("python3")
		if err != nil {
			t.Skip("Python is required for the offline handoff checker")
		}
	}
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	previous := egress.CurrentProfile()
	egress.SetProfile(egress.Profile{Name: "off"})
	t.Cleanup(func() { egress.SetProfile(previous) })

	s := newNativeReceiptTestServer(t)
	events := make(chan map[string]any, 3)
	var serial atomic.Uint32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := fmt.Sprintf("local-%d", serial.Add(1))
		events <- map[string]any{"source": "local-receiver", "origin": "http://" + r.Host,
			"time": time.Now().UTC(), "request_id": id, "method": r.Method, "target": r.URL.RequestURI(),
			"user_agent_values": r.Header.Values("User-Agent"), "action": "Block"}
		w.Header().Set("X-Request-ID", id)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(target.Close)
	nextReceiverEvent := func() map[string]any {
		t.Helper()
		select {
		case event := <-events:
			return event
		default:
			t.Fatal("completed request is absent from the local receiver log")
			return nil
		}
	}
	const path = "/audit?item=%2F"
	spec := httpExec{URL: target.URL + path, UseRecordingProxy: true, Headers: map[string]string{"User-Agent": assessmentTestUA}}
	dir := t.TempDir()
	writeJSON := func(name string, data any) string {
		t.Helper()
		dst := filepath.Join(dir, name)
		if err := os.WriteFile(dst, execJSON(t, data), 0600); err != nil {
			t.Fatal(err)
		}
		return dst
	}
	start := time.Now().UTC()
	tr := s.m.Traffic()
	seen := make(map[string]bool)
	wantTasks := make(map[string]string)
	var requests, receiverRows []map[string]any
	var manifests []string
	for range 2 {
		task, err := pg.CreateTask("local handoff", "", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
		taskID := strconv.FormatInt(task.ID, 10)
		store := pg.Exploration(task.ExplorationID)
		ctx := nativeReceiptTestContext(taskID, func(a db.Activity) {
			if _, err := store.AppendActivity(a); err != nil {
				t.Error(err)
			}
		})
		runAssessmentHTTPTool(t, s, ctx, spec)
		receiverRows = append(receiverRows, nextReceiverEvent())
		rows, err := tr.Search("", 0, 10)
		if err != nil || len(rows) != len(seen)+1 {
			t.Fatalf("recorder has %d exchanges after send, error %v", len(rows), err)
		}
		for _, row := range rows {
			if seen[row.ID] {
				continue
			}
			seen[row.ID] = true
			_, response, err := tr.Get(row.ID)
			if err != nil {
				t.Fatal(err)
			}
			_, headerBlock, ok := strings.Cut(response, "\n")
			if !ok {
				t.Fatal("missing recorded response")
			}
			headers, err := textproto.NewReader(bufio.NewReader(strings.NewReader(headerBlock))).ReadMIMEHeader()
			if err != nil || len(headers.Values("X-Request-ID")) != 1 {
				t.Fatalf("missing public ID in recorded response: %v", err)
			}
			id := headers.Get("X-Request-ID")
			requests = append(requests, map[string]any{"request_id": id, "method": "GET", "target": path})
			wantTasks[id] = taskID
		}
		snapshot, err := pg.SnapshotTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		manifests = append(manifests, "--task-manifest", writeJSON(taskID+".json", snapshot))
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, spec.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", assessmentTestUA)
	proxy, err := url.Parse(tr.PanelProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	independent := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 5 * time.Second}
	t.Cleanup(independent.CloseIdleConnections)
	resp, err := independent.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	receiverRows = append(receiverRows, nextReceiverEvent())
	run := map[string]any{"source": "local-receiver", "origin": target.URL, "start_utc": start,
		"end_utc": time.Now().UTC(), "expected_user_agent": assessmentTestUA, "requests": requests}
	args := []string{filepath.Join("..", "scripts", "assessment_waf_check.py"), writeJSON("run.json", run),
		writeJSON("events.json", receiverRows), "--check-required-ua"}
	out, err := exec.CommandContext(t.Context(), python, append(args, manifests...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("offline checker: %v\n%s", err, out)
	}
	var report struct {
		Counts map[string]int
		Native struct {
			Matches []struct {
				ID   string `json:"request_id"`
				Task string `json:"task_id"`
			}
		} `json:"native_http_observations"`
		UA struct{ Counts map[string]int } `json:"required_ua"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatal(err)
	}
	if report.Counts["corroborated"] != 2 || report.Counts["candidate"] != 1 ||
		report.UA.Counts["exact"] != 2 || len(report.Native.Matches) != 2 {
		t.Fatalf("unexpected defender report: %s", out)
	}
	for _, match := range report.Native.Matches {
		if match.Task == "" || wantTasks[match.ID] != match.Task {
			t.Fatalf("unexpected native task for %s: %q", match.ID, match.Task)
		}
		delete(wantTasks, match.ID)
	}
}
