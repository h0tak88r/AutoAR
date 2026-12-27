package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// sent is a request the hunt recorded and did not attach to its finding.
func (e *fakeEngine) sent(id, method, path string, status int, at time.Time, answer string) {
	if e.exchanges == nil {
		e.exchanges = map[string]map[string]any{}
	}
	e.exchanges[id] = map[string]any{"ts": at.Unix(), "req": method + " " + path + " HTTP/1.1\r\nHost: app.acme.example\r\n\r\n",
		"resp": fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n\r\n%s", status, http.StatusText(status), answer)}
	e.recorded = slices.Insert(e.recorded, 0, map[string]any{"id": id, "method": method, "url": "https://app.acme.example" + path, "status": status, "ts": at.Format(time.RFC3339)})
}

// A hunt reads an invoice three times, changes it as somebody else, and attaches neither a read
// from before nor a refusal. Both are in what it recorded.
func TestReportGetsWhatTheHuntRecorded(t *testing.T) {
	e, id := writeupFinding(t)
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	kept := e.traffic["1"]["bindings"].([]any)[1:3] // the change and the read after it
	kept[0].(map[string]any)["snapshot"].(map[string]any)["source_traffic_id"] = "1764580000-50"
	e.traffic["1"]["bindings"] = kept
	e.sent("1764570000-10", "GET", "/v1/invoices/inv_7", 200, start, `{"id":"inv_7","title":"very first"}`)
	e.sent("1764570100-11", "GET", "/v1/invoices/inv_70", 200, start, `{"id":"inv_70","title":"another one"}`)
	e.sent("1764570200-12", "GET", "/v1/invoices/inv_7", 200, start, `{"id":"inv_7","title":"just before"}`)
	e.sent("1764570300-13", "PUT", "/v1/invoices/inv_7", 403, start, `<html><title>Attention Required!</title>captcha</html>`)
	e.sent("1764570200-14", "PUT", "/v1/invoices/inv_7", 403, start, `{"error":"viewers cannot edit"}`)
	e.sent("1764580000-51", "GET", "/v1/invoices/inv_7", 200, start, `{"id":"inv_7","title":"after it"}`)
	e.recorded[1], e.recorded[2] = e.recorded[2], e.recorded[1] // the page of the firewall is tried first
	seen := writeupAI(t)
	w := nextWriteup(t, id, db.WriteupWrite)
	q := (*seen)[0]
	for want, there := range map[string]bool{"just before": true, "viewers cannot edit": true, "very first": false, "another one": false, "after it": false, "Attention Required": false} {
		if strings.Contains(q, want) != there {
			t.Errorf("%q in the question: %v", want, !there)
		}
	}
	if !w.Ready {
		t.Errorf("%s: %s", w.Verdict, writeupMissing(id))
	}
	if len(e.asked) != 0 {
		t.Errorf("asked for what is there: %v", e.asked)
	}
}

// What nobody recorded goes to the hunt as one short question, once for each kind of proof.
func TestReportAsksTheHuntForWhatIsMissing(t *testing.T) {
	e, id := writeupFinding(t)
	fixes := `{"verdict":"NEEDS FIXES","major":[{"issue":"Nothing shows the title of the invoice before the PUT.","fix":"Read the invoice first, then change it.","by":"operator"},` +
		`{"issue":"The program wants a phone number.","by":"operator"},{"issue":"The impact comes too late.","fix":"State it before the request.","by":"report"}]}`
	writeupAI(t, fixes, fixes, fixes, fixes, fixes, fixes)
	e.fail["POST /api/autoar/finding-question"] = http.StatusConflict // paused
	nextWriteup(t, id, db.WriteupWrite)
	if len(e.asked) != 0 {
		t.Fatalf("asked: %v", e.asked)
	}
	delete(e.fail, "POST /api/autoar/finding-question")
	for range 2 {
		if err := askWriteup(id, db.WriteupCheck, true); err != nil {
			t.Fatal(err)
		}
		nextWriteup(t, id, db.WriteupCheck)
	}
	if len(e.asked) != 1 || e.asked[0]["finding"] != 1.0 || e.asked[0]["created"] != "2026-12-01T10:00:01Z" || e.asked[0]["question"] != gapQuestions[gapBefore] {
		t.Fatalf("asked: %v", e.asked)
	}
}

func TestReportGaps(t *testing.T) {
	operator := func(text string) writeup.Issue { return writeup.Issue{Issue: text, By: "operator"} }
	gate := writeup.Point{Key: "requests", By: "operator", Fix: "There is no control request. Send the same request without a session, and add it as evidence."}
	for _, c := range []struct {
		res  writeup.Result
		want []string
	}{
		{writeup.Result{Verdict: writeup.Ready, Major: []writeup.Issue{operator("No control.")}}, nil},
		{writeup.Result{Verdict: writeup.NeedsFix, Points: []writeup.Point{gate}, Major: []writeup.Issue{{Issue: gate.Fix, By: "operator"}}}, []string{gapControl}},
		{writeup.Result{Verdict: writeup.NeedsFix, Major: []writeup.Issue{operator("The original state of the object is not shown."), operator("The denial of the low role is not clear: 403 on another path."), operator("Nobody read it after the update.")}},
			[]string{gapBefore, gapControl, gapReadback}},
		{writeup.Result{Verdict: writeup.NeedsFix, Points: []writeup.Point{{Key: "requests", By: "operator", Fix: "No captured request and response shows the bug itself. Send the request again and add it as evidence."}}}, []string{gapProof}},
		{writeup.Result{Verdict: writeup.NeedsFix, Major: []writeup.Issue{operator("No test account is saved for this host."), {Issue: "The control is not named in the steps.", By: "report"}}}, nil},
	} {
		if got := reportGaps(c.res); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.res.Major, got, c.want)
		}
	}
}
