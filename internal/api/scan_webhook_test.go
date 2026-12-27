package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// An address without a name needs no lookup, and nothing is ever sent there:
// the tests keep the messages to themselves.
const testScanWebhook = "https://8.8.8.8/hook/1/abc"

func quietScanWebhooks(t *testing.T) {
	t.Helper()
	was := utils.ScanWebhook
	t.Cleanup(func() { utils.ScanWebhook = was })
	utils.ScanWebhook = func(string) string { return "" }
}

func webhookOf(t *testing.T, scanID string) string {
	t.Helper()
	hook, err := db.ScanWebhook(scanID)
	if err != nil {
		t.Fatal(err)
	}
	return hook
}

func TestTemplateScanKeepsItsWebhook(t *testing.T) {
	ran, next := pauseSweep(t)
	quietScanWebhooks(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/run", apiRunGlobalNuclei)
	r.POST("/scans/:id/rescan", apiRescan)
	post := func(path string, body map[string]any) (int, map[string]any) {
		w := req(t, r, http.MethodPost, path, "", body)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	run := func(path string, body map[string]any, key string) string {
		code, out := post(path, body)
		id, _ := out[key].(string)
		if code != http.StatusOK || id == "" {
			t.Fatalf("%s: %d %v", path, code, out)
		}
		if raw, _ := json.Marshal(out); strings.Contains(string(raw), "8.8.8.8") {
			t.Errorf("%s shows the webhook: %s", path, raw)
		}
		for i := 0; i < 3; i++ {
			batch(t, ran)
			next <- struct{}{}
		}
		waitFor(t, "the sweep to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
		return id
	}

	first := run("/run", map[string]any{"template": pauseTestTemplate, "webhook": " " + testScanWebhook + " "}, "scan_id")
	if got := webhookOf(t, first); got != testScanWebhook {
		t.Fatalf("stored webhook %q", got)
	}
	again := run("/scans/"+first+"/rescan", nil, "new_scan_id")
	if got := webhookOf(t, again); got != testScanWebhook {
		t.Fatalf("a rescan keeps it, got %q", got)
	}
	plain := run("/run", map[string]any{"template": pauseTestTemplate}, "scan_id")
	if got := webhookOf(t, plain); got != "" {
		t.Fatalf("a scan without one has %q", got)
	}
	if rec, _ := db.GetScan(first); strings.Contains(mcpJSON(rec), "8.8.8.8") {
		t.Error("the scan's row carries the webhook")
	}
	if err := db.DeleteScan(first); err != nil {
		t.Fatal(err)
	}
	if got := webhookOf(t, first); got != "" {
		t.Error("it stays after its scan was deleted")
	}

	for _, bad := range []string{"http://8.8.8.8/hook", "https://127.0.0.1/hook", "https://10.0.0.8/hook", "hook", "https://8.8.8.8/[redacted]", "https://8.8.8.8/" + strings.Repeat("a", scanWebhookMax)} {
		if code, out := post("/run", map[string]any{"template": pauseTestTemplate, "webhook": bad}); code != http.StatusBadRequest {
			t.Errorf("%.40s was accepted: %v", bad, out)
		}
	}
}

func TestAgentsWebhookForAScan(t *testing.T) {
	withTestDB(t)
	quietScanWebhooks(t)
	got := ""
	was := mcpLaunchTargeted
	t.Cleanup(func() { mcpLaunchTargeted = was })
	mcpLaunchTargeted = func(_, _ string, _ int, _, _, webhook string) (string, string, error) {
		got = webhook
		return "scan-x", "started", nil
	}
	say := func(args map[string]any) string {
		return mcpCallTool("run_scan", args)["content"].([]map[string]any)[0]["text"].(string)
	}
	out := say(map[string]any{"type": "nuclei", "template": pauseTestTemplate, "hosts": "acme", "webhook": testScanWebhook})
	if got != testScanWebhook || strings.Contains(out, "8.8.8.8") {
		t.Fatalf("webhook %q, answer %s", got, out)
	}
	for _, args := range []map[string]any{
		{"type": "subdomains", "target": "example.com", "webhook": testScanWebhook},
		{"type": "nuclei", "target": "example.com", "webhook": testScanWebhook},
		{"type": "pipeline", "corpus": true, "webhook": testScanWebhook},
	} {
		if out := say(args); !strings.Contains(out, "only for type=nuclei") {
			t.Errorf("%v: %s", args, out)
		}
	}
}

// An agent sees that a schedule has a webhook, and an update that does not name it keeps it.
func TestAgentsUpdateKeepsTheWebhookOfASchedule(t *testing.T) {
	withTestDB(t)
	s, at := &db.ScanSchedule{}, "03:00"
	if err := saveSchedule(s, scheduleEdit{scanType: "nuclei", At: &at,
		Payload: json.RawMessage(mcpJSON(map[string]any{"template": pauseTestTemplate, "webhook": testScanWebhook}))}, "alice", true); err != nil {
		t.Fatal(err)
	}
	say := func(args map[string]any) string {
		return mcpCallTool("schedules", args)["content"].([]map[string]any)[0]["text"].(string)
	}
	hook := func() string {
		got, err := db.GetScanSchedule(s.ID)
		if err != nil || got == nil {
			t.Fatal(got, err)
		}
		return scheduleWebhook(got.Body)
	}
	if out := say(map[string]any{"action": "list"}); !strings.Contains(out, "https://8.8.8.8/[redacted]") || strings.Contains(out, "/hook/") {
		t.Errorf("list: %s", out)
	}
	change := map[string]any{"action": "update", "id": float64(s.ID), "type": "nuclei", "template": pauseTestTemplate, "hosts": "acme"}
	if out := say(change); hook() != testScanWebhook {
		t.Errorf("the update took it away: %s", out)
	}
	change["webhook"] = ""
	if out := say(change); hook() != "" {
		t.Errorf("it cannot be taken away: %s", out)
	}
	if out := say(map[string]any{"action": "add", "type": "cves", "at": at, "webhook": testScanWebhook}); !strings.Contains(out, "only for type=nuclei") {
		t.Errorf("cves: %s", out)
	}
}

func TestScheduleHidesAndKeepsItsWebhook(t *testing.T) {
	withTestDB(t)
	at := "03:00"
	body := func(template, hook string) json.RawMessage {
		return json.RawMessage(mcpJSON(map[string]any{"template": template, "webhook": hook}))
	}
	stored := func(id int64) *db.ScanSchedule {
		t.Helper()
		s, err := db.GetScanSchedule(id)
		if err != nil || s == nil {
			t.Fatal(s, err)
		}
		return s
	}
	for _, e := range []scheduleEdit{
		{Endpoint: routeTemplate, Payload: body(pauseTestTemplate, testScanWebhook), At: &at},
		{scanType: "nuclei", Payload: body(pauseTestTemplate, testScanWebhook), At: &at},
	} {
		s := &db.ScanSchedule{}
		if err := saveSchedule(s, e, "alice", true); err != nil {
			t.Fatal(err)
		}
		shown := mcpJSON(viewSchedule(stored(s.ID)))
		if strings.Contains(shown, "/hook/") || !strings.Contains(shown, "https://8.8.8.8/[redacted]") {
			t.Errorf("shown as %s", shown)
		}
		if got := scheduleWebhook(stored(s.ID).Body); got != testScanWebhook {
			t.Fatalf("stored %q", got)
		}

		// An edit brings back what the page was shown.
		s, e.At = stored(s.ID), nil
		e.Payload = body(goodAITemplate, "https://8.8.8.8/[redacted]")
		if err := saveSchedule(s, e, "alice", true); err != nil {
			t.Fatal(err)
		}
		if got := stored(s.ID); scheduleWebhook(got.Body) != testScanWebhook || !strings.Contains(string(got.Body), "acme,lfi") {
			t.Errorf("after an edit: %s", got.Body)
		}
		s, e.Payload = stored(s.ID), body(goodAITemplate, "https://8.8.4.4/[redacted]")
		if err := saveSchedule(s, e, "alice", true); err == nil {
			t.Error("a masked address of another webhook was accepted")
		}
		s, e.Payload = stored(s.ID), body(goodAITemplate, "")
		if err := saveSchedule(s, e, "alice", true); err != nil || scheduleWebhook(stored(s.ID).Body) != "" {
			t.Errorf("it cannot be taken away: %v", err)
		}
	}
}

func TestScheduleRunsWithoutADeadWebhook(t *testing.T) {
	withTestDB(t)
	bodies := []string{}
	was := scheduleRoutes[routeTemplate]
	t.Cleanup(func() { scheduleRoutes[routeTemplate] = was })
	scheduleRoutes[routeTemplate] = func(c *gin.Context) {
		raw, _ := c.GetRawData()
		bodies = append(bodies, string(raw))
		c.JSON(http.StatusOK, gin.H{"scan_id": "scan-1"})
	}
	run := func(hook string) string {
		_, note, _ := launchSchedule(&db.ScanSchedule{Kind: scheduleKindRoute, Scan: routeTemplate, RunAs: "alice",
			Body: json.RawMessage(mcpJSON(map[string]any{"template": "x.yaml", "webhook": hook}))})
		return note
	}
	if note := run(testScanWebhook); note != "" || !strings.Contains(bodies[0], testScanWebhook) {
		t.Fatalf("%q %v", note, bodies)
	}
	if note := run("https://127.0.0.1/hook"); !strings.Contains(note, "without its webhook") || strings.Contains(bodies[1], "127.0.0.1") || !strings.Contains(bodies[1], "x.yaml") {
		t.Fatalf("%q %v", note, bodies)
	}
}

// The findings of a finished scan go to its own webhook, also when the findings
// channel has no place of its own. Here the address is a private one, so the
// sender refuses it and says so.
func TestFindingsOfAScanGoToItsWebhook(t *testing.T) {
	withTestDB(t)
	for _, k := range utils.DiscordEnvKeys() {
		t.Setenv(k, "")
	}
	was, wasFailed := utils.ScanWebhook, utils.ScanWebhookFailed
	t.Cleanup(func() { utils.ScanWebhook, utils.ScanWebhookFailed = was, wasFailed })
	refused := make(chan string, 1)
	utils.ScanWebhook = func(string) string { return "https://127.0.0.1:1/hook" }
	utils.ScanWebhookFailed = func(id string, err error, kept bool) { refused <- fmt.Sprintf("%s %v %v", id, kept, err) }

	if err := db.CreateScan(&db.ScanRecord{ScanID: "scan-own", ScanType: "nuclei", Target: "acme.com", Status: "completed", StartedAt: time.Now(), LastUpdate: time.Now()}); err != nil {
		t.Fatal(err)
	}
	hit := `{"template-id":"env","info":{"name":"Exposed .env","severity":"high"},"type":"http","host":"https://app.acme.com","matched-at":"https://app.acme.com/.env"}` + "\n"
	if err := db.AppendScanArtifact(&db.ScanArtifact{ScanID: "scan-own", FileName: "nuclei-results.jsonl", LocalPath: writeScanFile(t, "scan-own", "nuclei-results.jsonl", hit), Module: "nuclei"}); err != nil {
		t.Fatal(err)
	}
	runScanImport(scanImport{ScanID: "scan-own", Finished: true})
	select {
	case got := <-refused:
		if !strings.HasPrefix(got, "scan-own false ") || !strings.Contains(got, "non-public") {
			t.Fatal(got)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("nothing was sent to the scan's webhook")
	}
}
