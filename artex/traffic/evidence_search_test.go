package traffic

import (
	"strings"
	"testing"
	"time"
)

// ResponseContaining matches only the response side, inside the time window:
// a line that appears only in a request, or a capture outside the window, must
// not classify a fact as target-authored (#124 row 1, step 3).
func TestResponseContaining(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	tr.record(newFlow("target.example", "GET", "/login",
		[]byte("request-only-marker-abc"),
		[]byte(`<html><body>welcome, internal only</body></html>`)))
	id := onlyExchangeID(t, tr)

	now := time.Now().Unix()
	got, ok, err := tr.ResponseContaining([]string{"internal only"}, now-60, now+60)
	if err != nil || !ok || got != id {
		t.Fatalf("response match = %q, %v, %v; want %q, true", got, ok, err, id)
	}
	if _, ok, err := tr.ResponseContaining([]string{"request-only-marker-abc"}, now-60, now+60); err != nil || ok {
		t.Fatalf("request-side match: ok=%v err=%v, want false", ok, err)
	}
	if _, ok, err := tr.ResponseContaining([]string{"internal only"}, now+600, now+900); err != nil || ok {
		t.Fatalf("out-of-window match: ok=%v err=%v, want false", ok, err)
	}
	if _, ok, err := tr.ResponseContaining([]string{"never recorded anywhere"}, now-60, now+60); err != nil || ok {
		t.Fatalf("absent match: ok=%v err=%v, want false", ok, err)
	}
	var nilStore *Traffic
	if _, ok, err := nilStore.ResponseContaining([]string{"internal only"}, now-60, now+60); err != nil || ok {
		t.Fatalf("nil store: ok=%v err=%v, want false", ok, err)
	}
}

// A body over the inline limit spills to the blob store and Get returns only
// its preview, while the index covers the whole body up to maxIndexBody. A
// line past the preview must still match.
func TestResponseContainingMatchesSpilledBody(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	line := "root:x:0:0:root:/root:/bin/bash"
	body := []byte(strings.Repeat("x", 20*1024) + "\n" + line + "\n" + strings.Repeat("y", 300*1024))
	from := time.Now().Unix() - 5
	tr.record(newFlow("h.example", "GET", "/etc", nil, body, withRespType("text/plain")))
	want := onlyExchangeID(t, tr)
	if _, resp, err := tr.Get(want); err != nil || strings.Contains(resp, line) {
		t.Fatalf("fixture: want a spilled body whose preview lacks the line (err=%v)", err)
	}
	got, ok, err := tr.ResponseContaining([]string{line}, from, time.Now().Unix()+5)
	if err != nil || !ok || got != want {
		t.Fatalf("ResponseContaining = (%q, %v, %v), want (%q, true, nil)", got, ok, err, want)
	}
}
