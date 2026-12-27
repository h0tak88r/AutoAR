package traffic

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestProxyCapturesPolicyProvenanceAtRequestStart(t *testing.T) {
	tr, _, proxyURL := startProxy(t)

	var rev atomic.Uint64
	tr.SetPolicyStart(func(taskID string) db.ConstraintPolicySnapshot {
		if taskID != "42" {
			return db.ConstraintPolicySnapshot{}
		}
		return db.ConstraintPolicySnapshot{
			ExplorationID: 7,
			Revision:      rev.Load(),
			StartedAt:     time.Now(),
			Valid:         true,
		}
	})

	// Origin waits until the test simulates an operator adding a deny constraint
	// while the request is already in flight awaiting its response.
	reached := make(chan struct{})
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(reached)
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(origin.Close)

	client := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "42", false))
	done := make(chan error, 1)
	go func() {
		resp, err := client.Get(origin.URL + "/slow")
		if err != nil {
			done <- err
			return
		}
		resp.Body.Close()
		done <- nil
	}()

	<-reached
	// Advance constraint revision while request is awaiting response.
	inFlightTime := time.Now()
	rev.Store(1)
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("proxied GET failed: %v", err)
	}

	var id string
	var ts int64
	if err := tr.DB().QueryRow(`SELECT id, ts FROM exchanges WHERE task_id='42' ORDER BY rowid DESC LIMIT 1`).Scan(&id, &ts); err != nil {
		t.Fatal(err)
	}
	snap, ok := tr.ExchangePolicyStart(id)
	if !ok || !snap.Valid {
		t.Fatalf("missing request-start provenance for proxied exchange %s", id)
	}
	if snap.Revision != 0 {
		t.Fatalf("provenance captured post-start revision %d, want pre-start revision 0", snap.Revision)
	}
	if snap.StartedAt.After(inFlightTime) {
		t.Fatalf("provenance StartedAt %v is after in-flight mutation %v (capture ts=%d)", snap.StartedAt, inFlightTime, ts)
	}
}

func TestWirePolicyStartProvenanceIsNeverFabricated(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	// 1. Without caller-supplied PolicyStart, RecordWireExchange must NOT fabricate provenance.
	noProvID, err := tr.RecordWireExchange(WireExchange{
		TaskID:       "42",
		Method:       "GET",
		URL:          "https://app.test/a",
		Status:       200,
		RequestHead:  []byte("GET /a HTTP/1.1\r\nHost: app.test\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\n\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tr.ExchangePolicyStart(noProvID); ok {
		t.Fatal("provenance was fabricated when PolicyStart was omitted")
	}

	// 2. With caller-supplied PolicyStart, the pre-start revision is preserved.
	start := db.ConstraintPolicySnapshot{ExplorationID: 7, Revision: 3, StartedAt: time.Now().Add(-2 * time.Second), Valid: true}
	withProvID, err := tr.RecordWireExchange(WireExchange{
		TaskID:       "42",
		PolicyStart:  &start,
		Method:       "GET",
		URL:          "https://app.test/b",
		Status:       200,
		RequestHead:  []byte("GET /b HTTP/1.1\r\nHost: app.test\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\n\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := tr.ExchangePolicyStart(withProvID)
	if !ok || got.Revision != 3 || got.ExplorationID != 7 {
		t.Fatalf("unexpected stored provenance: ok=%v got=%+v", ok, got)
	}

	// 3. Incomplete exchanges do not store provenance.
	incompleteID, err := tr.RecordWireExchange(WireExchange{
		TaskID:       "42",
		PolicyStart:  &start,
		Method:       "GET",
		URL:          "https://app.test/c",
		Status:       200,
		RequestHead:  []byte("GET /c HTTP/1.1\r\nHost: app.test\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\n\r\n"),
		Incomplete:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tr.ExchangePolicyStart(incompleteID); ok {
		t.Fatal("incomplete exchange stored policy provenance")
	}

	// 4. Overwriting an ID with an invalid snapshot clears any stale entry.
	tr.recordPolicyStart(withProvID, db.ConstraintPolicySnapshot{})
	if _, ok := tr.ExchangePolicyStart(withProvID); ok {
		t.Fatal("stale provenance survived invalid overwrite")
	}

	// 5. Ring eviction fails closed when capacity is exceeded.
	for i := range maxPolicyStartEntries + 5 {
		tr.recordPolicyStart("ring-"+strconv.Itoa(i), start)
	}
	if _, ok := tr.ExchangePolicyStart("ring-0"); ok {
		t.Fatal("oldest ring entry was not evicted")
	}
	if _, ok := tr.ExchangePolicyStart("ring-" + strconv.Itoa(maxPolicyStartEntries+4)); !ok {
		t.Fatal("newest ring entry missing")
	}
}
