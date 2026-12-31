package traffic

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// randomText is n bytes of words from a vocabulary of the size a page has, so that
// the trigram index has about as much to do as for one.
func randomText(n int) string {
	r := rand.New(rand.NewPCG(1, 2))
	words := make([]string, 2000)
	for i := range words {
		w := make([]byte, 2+r.IntN(8))
		for j := range w {
			w[j] = byte('a' + r.IntN(26))
		}
		words[i] = string(w)
	}
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(words[r.IntN(len(words))])
		b.WriteByte(' ')
	}
	return b.String()[:n]
}

// loadBody is the response body of exchange i: small, larger than a full-text
// batch, or spilled to a blob, half of those with content that repeats.
func loadBody(i int) []byte {
	body := fmt.Appendf(nil, "marker%06dz ", i)
	switch i % 10 {
	case 3:
		body = append(body, bytes.Repeat([]byte("medium "), 100<<10/7)...)
	case 6:
		body = append(body, bytes.Repeat([]byte{0}, maxInlineBody)...)
	case 9:
		body = bytes.Repeat([]byte{0, 1}, maxInlineBody)
	}
	return body
}

// Proxied requests, wire exchanges, searches, deletes of another host and the
// blob collector at the same time: an exchange can be read, with its exact
// bodies, as soon as the client has its response or the caller its id. In the
// end none is missing, and the index holds each kept exchange once.
func TestRecordingUnderLoad(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var i int
		fmt.Sscanf(r.URL.Path, "/item/%d", &i)
		w.Header().Set("Content-Type", "text/plain")
		w.Write(loadBody(i))
	}))
	t.Cleanup(target.Close)
	tr, _, _ := startProxy(t)
	client := proxyClient(t, tr, tr.PanelProxyURL())
	defer client.CloseIdleConnections()

	readBack := func(id string, want []byte) error {
		return tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
			got, err := io.ReadAll(e.Response)
			if err == nil && !bytes.Equal(got, want) {
				err = fmt.Errorf("body of %d bytes, want %d", len(got), len(want))
			}
			return err
		})
	}
	const recorders, each = 6, 25
	var recording, background sync.WaitGroup
	var ids sync.Map
	for r := range recorders {
		recording.Go(func() { // through the proxy
			for n := range each {
				i := r*each + n
				url := fmt.Sprintf("%s/item/%d", target.URL, i)
				resp, err := client.Get(url)
				if err != nil {
					t.Error(err)
					return
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || !bytes.Equal(body, loadBody(i)) {
					t.Errorf("client got %d bytes, %v", len(body), err)
				}
				var id string
				if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE url=?`, url).Scan(&id); err != nil {
					t.Errorf("%s after its response: %v", url, err)
					continue
				}
				if _, dup := ids.LoadOrStore(id, true); dup {
					t.Errorf("id %s given twice", id)
				}
				if err := readBack(id, body); err != nil {
					t.Error(err)
				}
			}
		})
		recording.Go(func() { // wire tools, every fifth on the host that gets deleted
			for n := range each {
				i := (recorders+r)*each + n
				host := "wire.example"
				if n%5 == 0 {
					host = "gone.example"
				}
				id, err := tr.RecordWireExchange(WireExchange{Method: "GET", URL: fmt.Sprintf("http://%s/item/%d", host, i), Status: 200,
					ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"), ResponseBody: loadBody(i)})
				if err != nil {
					t.Error(err)
					continue
				}
				if _, dup := ids.LoadOrStore(id, true); dup {
					t.Errorf("id %s given twice", id)
				}
				if host != "gone.example" {
					if err := readBack(id, loadBody(i)); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
	stop := make(chan struct{})
	for _, f := range []func() error{
		func() error { _, err := tr.DeleteHostsExact([]string{"gone.example"}); return err },
		func() error { tr.wmu.Lock(); defer tr.wmu.Unlock(); return tr.gcBlobs() },
		func() error { _, err := tr.query("", "", "marker000001z", 0, 10); return err },
	} {
		background.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					if err := f(); err != nil {
						t.Error(err)
						return
					}
				}
			}
		})
	}
	recording.Wait()
	close(stop)
	background.Wait()
	if _, err := tr.DeleteHostsExact([]string{"gone.example"}); err != nil {
		t.Fatal(err)
	}
	tr.reaping.Wait()
	tr.ftsq.wait()

	const kept = recorders*each*2 - recorders*each/5
	for table, want := range map[string]int{"exchanges": kept, "exchange_bodies": kept, "ex_fts": kept, "ex_fts_pending": 0} {
		if n := countRows(t, tr, table); n != want {
			t.Errorf("%s has %d rows, want %d", table, n, want)
		}
	}
	for i := range recorders * each * 2 {
		if i%10 == 9 || i%10 == 6 { // binary bodies are not indexed
			continue
		}
		want := 1
		if i >= recorders*each && i%5 == 0 {
			want = 0
		}
		if got, err := tr.query("", "", fmt.Sprintf("marker%06dz", i), 0, 10); err != nil || len(got) != want {
			t.Errorf("exchange %d: %d search results, %v; want %d", i, len(got), err, want)
		}
	}
	if _, staged := blobFiles(t, tr.dir); len(staged) != 0 {
		t.Errorf("staged files left: %v", staged)
	}
}

// BenchmarkRecordParallel is the time a response waits for its recording while
// other responses are recorded and the full-text queue runs. indexed-us/op
// includes the time the queue needs to catch up. Run it with TMPDIR on a real
// disk: a memory file system hides the cost of a commit.
func BenchmarkRecordParallel(b *testing.B) {
	text := randomText(1 << 20)
	for _, body := range []struct {
		name string
		size int
		ct   string
	}{{"1KiB", 1 << 10, "text/html"}, {"64KiB", 64 << 10, "text/html"}, {"blob512KiB", 512 << 10, "application/octet-stream"}} {
		for _, recorders := range []int{1, 8, 32} {
			b.Run(fmt.Sprintf("%s/recorders=%d", body.name, recorders), func(b *testing.B) {
				tr, err := Open(b.TempDir(), "127.0.0.1:0")
				if err != nil {
					b.Fatal(err)
				}
				defer tr.Close()
				waits := make([]time.Duration, b.N)
				var next atomic.Int64
				var wg sync.WaitGroup
				b.ResetTimer()
				began := time.Now()
				for range recorders {
					wg.Go(func() {
						for i := int(next.Add(1)) - 1; i < b.N; i = int(next.Add(1)) - 1 {
							at := i * 61 % (len(text) - body.size)
							f := newFlow("app.example", "GET", fmt.Sprintf("/item/%d", i), nil, []byte(text[at:at+body.size]), withRespType(body.ct))
							start := time.Now()
							tr.record(f)
							waits[i] = time.Since(start)
						}
					})
				}
				wg.Wait()
				b.StopTimer()
				if tr.ftsq != nil {
					tr.ftsq.wait()
				}
				b.ReportMetric(float64(time.Since(began).Microseconds())/float64(b.N), "indexed-us/op")
				if n, err := tr.Count(); err != nil || n != b.N {
					b.Fatalf("recorded %d exchanges, %v; want %d", n, err, b.N)
				}
				slices.Sort(waits)
				b.ReportMetric(float64(waits[len(waits)/2].Microseconds()), "p50-us")
				b.ReportMetric(float64(waits[len(waits)*99/100].Microseconds()), "p99-us")
			})
		}
	}
}
