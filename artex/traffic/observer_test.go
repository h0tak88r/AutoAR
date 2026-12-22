package traffic

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

func exchangeCount(t *testing.T, tr *Traffic) int {
	t.Helper()
	var n int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The observer gets each exchange recorded for a task, under the id it was
// stored with, as copies it may keep: a decoded body prefix and the headers.
func TestObserverSeesRecordedTaskExchanges(t *testing.T) {
	tr, _ := openTraffic(t)
	var seen []Observed
	tr.SetObserver(func(o Observed) { seen = append(seen, o) })

	u, err := url.Parse("http://task.example:8080/users/123?verbose=1")
	if err != nil {
		t.Fatal(err)
	}
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	if _, err := zw.Write([]byte(`{"id":123,"name":"alice"}`)); err != nil {
		t.Fatal(err)
	}
	zw.Close()
	reqHeader := http.Header{"Authorization": {"Bearer token"}}
	reqBody := []byte("q=1")
	respHeader := http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}}
	tr.recordViews(requestView{method: "POST", url: u, proto: "HTTP/1.1", header: reqHeader, body: reqBody},
		responseView{status: 200, header: respHeader, body: zipped.Bytes()}, nil, "42", 0)

	if len(seen) != 1 {
		t.Fatalf("observer called %d times, want 1", len(seen))
	}
	o := seen[0]
	if o.ID == "" || o.ID != onlyExchangeID(t, tr) {
		t.Fatalf("observed id %q, stored id %q", o.ID, onlyExchangeID(t, tr))
	}
	if o.TaskID != "42" || o.Method != "POST" || o.Host != "task.example:8080" || o.Template != "/users/{id}" ||
		o.URL != u.String() || o.Status != 200 {
		t.Fatalf("observed = %+v", o)
	}
	if string(o.RespBody) != `{"id":123,"name":"alice"}` || string(o.ReqBody) != "q=1" {
		t.Fatalf("bodies = %q, %q", o.ReqBody, o.RespBody)
	}
	// The observer keeps what it got: the proxy goes on using its own.
	reqHeader.Set("Authorization", "changed")
	respHeader.Set("Content-Type", "changed")
	reqBody[0] = 'X'
	if o.ReqHeader.Get("Authorization") != "Bearer token" || o.RespHeader.Get("Content-Type") != "application/json" || string(o.ReqBody) != "q=1" {
		t.Fatalf("the observer shares memory with the capture path: %+v", o)
	}

	big := []byte(strings.Repeat("a", maxObservedBody+100))
	tr.recordViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{}, body: big}, nil, "42", 0)
	if len(seen) != 2 || len(seen[1].RespBody) != maxObservedBody {
		t.Fatalf("a large body was handed over as %d bytes, want %d", len(seen[len(seen)-1].RespBody), maxObservedBody)
	}
}

// What is recorded without a task, or is not the request the target
// answered, is stored and not observed.
func TestObserverSkipsWhatItCannotRead(t *testing.T) {
	tr, _ := openTraffic(t)
	calls := 0
	tr.SetObserver(func(Observed) { calls++ })
	u, err := url.Parse("http://task.example/")
	if err != nil {
		t.Fatal(err)
	}
	rq := requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}}
	rs := responseView{status: 200, header: http.Header{}}

	tr.recordViews(rq, rs, nil, "", 0) // panel traffic: no task
	lost := rq
	lost.unavailable = true
	tr.recordViews(lost, rs, nil, "42", 0)
	tr.recordViews(rq, rs, []rewrite.TraceLine{{Phase: rewrite.PhaseResponse, RuleID: 4, Field: "body", Outcome: rewrite.OutcomeApplied}}, "42", 0)
	if got := exchangeCount(t, tr); got != 3 || calls != 0 {
		t.Fatalf("%d exchanges stored, observer called %d times; want 3 and 0", got, calls)
	}

	// A rule that looked at the exchange and left it alone does not hide it.
	tr.recordViews(rq, rs, []rewrite.TraceLine{{Phase: rewrite.PhaseResponse, RuleID: 4, Field: "body", Outcome: "skipped"}}, "42", 0)
	if calls != 1 {
		t.Fatalf("an exchange no rule changed was observed %d times, want 1", calls)
	}
	tr.SetObserver(nil)
	tr.recordViews(rq, rs, nil, "42", 0)
	if got := exchangeCount(t, tr); got != 5 || calls != 1 {
		t.Fatalf("after the observer left: %d exchanges, %d calls", got, calls)
	}
}
