package traffic

import (
	"regexp"
	"strings"
	"testing"
)

// A body over the inline limit is stored as a preview plus a blob, and Get
// ends that side with the "@blob sha256:<hash>" pointer traffic_blob reads.
// traffic_get clips each side for the model; the clip must keep the pointer,
// or the rest of the body cannot be reached.
func TestTrafficGetKeepsBlobPointer(t *testing.T) {
	tr, _ := openTraffic(t)
	reqBody := []byte(strings.Repeat("q", 300*1024))
	respBody := []byte(strings.Repeat("A", 300*1024))
	tr.record(newFlow("h.example", "POST", "/dump.sql", reqBody, respBody, withRespType("text/plain")))
	id := onlyExchangeID(t, tr)
	req, resp, err := tr.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	ptr := regexp.MustCompile(`@blob sha256:[0-9a-f]{64}`)
	reqPtr, respPtr := ptr.FindString(req), ptr.FindString(resp)
	if reqPtr == "" || respPtr == "" {
		t.Fatalf("fixture: want both sides spilled, got request pointer %q, response pointer %q", reqPtr, respPtr)
	}
	out := toolText(t, tr, "traffic_get", `{"id":"`+id+`"}`)
	if !strings.Contains(out, respPtr) {
		t.Errorf("traffic_get drops the response blob pointer %s (output %d bytes)", respPtr, len(out))
	}
	if !strings.Contains(out, reqPtr) {
		t.Errorf("traffic_get drops the request blob pointer %s (output %d bytes)", reqPtr, len(out))
	}
	if strings.Contains(out, "traffic file tree") {
		t.Errorf("traffic_get still points at the traffic file tree for a spilled body")
	}
	if len(out) > 8000 {
		t.Errorf("traffic_get output is %d bytes, want it still clipped", len(out))
	}
}
