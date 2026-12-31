package traffic

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"
)

func secFTSRowsMatching(t *testing.T, tr *Traffic, text string) int {
	t.Helper()
	var n int
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts WHERE ex_fts MATCH ?`, ftsQuote(text)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func secPendingRowsMatching(t *testing.T, tr *Traffic, text string) int {
	t.Helper()
	var n int
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending WHERE content LIKE ?`, "%"+text+"%").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Replacing an exchange under a colliding exchange ID must purge the prior
// exchange's ex_fts and ex_fts_pending rows across all four INSERT OR REPLACE
// paths (record, RecordExternal, recordStreamStart, RecordWireExchange) so
// deleted text can never survive DeleteAll or attach to a later rowid.
func TestReplacedExchangeLeavesNoOrphanFTS(t *testing.T) {
	paths := []struct {
		name  string
		write func(tr *Traffic, host, path, secret string)
	}{
		{
			name: "record",
			write: func(tr *Traffic, host, path, secret string) {
				tr.record(newFlow(host, http.MethodGet, path, nil, []byte(secret)))
			},
		},
		{
			name: "RecordExternal",
			write: func(tr *Traffic, host, path, secret string) {
				if err := tr.RecordExternal(ExternalExchange{
					Method:       http.MethodGet,
					URL:          "http://" + host + path,
					Status:       http.StatusOK,
					ResponseBody: secret,
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "recordStreamStart",
			write: func(tr *Traffic, host, path, secret string) {
				u, _ := url.Parse("http://" + host + path)
				rq := requestView{
					method: http.MethodGet,
					url:    u,
					proto:  "HTTP/1.1",
					header: http.Header{"X-Marker": {secret}},
				}
				if _, err := tr.recordStreamStart(rq, responseView{}, "websocket", nil, ""); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "RecordWireExchange",
			write: func(tr *Traffic, host, path, secret string) {
				_, err := tr.RecordWireExchange(WireExchange{
					Method:       http.MethodGet,
					URL:          "http://" + host + path,
					Status:       http.StatusOK,
					RequestHead:  []byte("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
					ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"),
					ResponseBody: []byte(secret),
				})
				if err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, mode := range []string{"indexed", "pending"} {
		for _, tc := range paths {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				tr, _ := openTraffic(t)
				if tr.ftsq == nil {
					t.Skip("no full-text index in this build")
				}
				if mode == "pending" {
					// Stop the background indexer so the replaced exchange sits in ex_fts_pending.
					tr.ftsq.close()
				}

				var oldSecret string
				collided := false
				for attempt := 0; attempt < 10 && !collided; attempt++ {
					oldSecret = fmt.Sprintf("old-secret-marker-%s-%s-%d", mode, tc.name, attempt)
					if _, _, err := tr.DeleteAll(); err != nil {
						t.Fatal(err)
					}
					// Always seed via record() in pending mode so ex_fts_pending is populated,
					// or via the path under test in indexed mode.
					if mode == "pending" {
						tr.record(newFlow("old.example", http.MethodGet, "/login", nil, []byte(oldSecret)))
					} else {
						tc.write(tr, "old.example", "/login", oldSecret)
						tr.ftsq.wait()
					}
					tr.seq.Add(-1)
					tc.write(tr, "new.example", "/home", "clean-replacement-body")
					if mode == "indexed" {
						tr.ftsq.wait()
					}
					n, err := tr.Count()
					if err != nil {
						t.Fatal(err)
					}
					collided = n == 1
				}
				if !collided {
					t.Skip("could not force an exchange ID collision within one second")
				}

				if n := secFTSRowsMatching(t, tr, oldSecret); n != 0 {
					t.Fatalf("after replacement, ex_fts still holds %d row(s) for %q", n, oldSecret)
				}
				if n := secPendingRowsMatching(t, tr, oldSecret); n != 0 {
					t.Fatalf("after replacement, ex_fts_pending still holds %d row(s) for %q", n, oldSecret)
				}

				if _, _, err := tr.DeleteAll(); err != nil {
					t.Fatal(err)
				}
				if n := secFTSRowsMatching(t, tr, oldSecret); n != 0 {
					t.Fatalf("after DeleteAll, ex_fts still holds %d row(s) for %q", n, oldSecret)
				}
				if n := secPendingRowsMatching(t, tr, oldSecret); n != 0 {
					t.Fatalf("after DeleteAll, ex_fts_pending still holds %d row(s) for %q", n, oldSecret)
				}

				if mode == "indexed" {
					tr.ftsq.close()
				}
				tr.record(newFlow("other.example", http.MethodGet, "/unrelated", nil, []byte("nothing in common")))
				got, err := tr.query("", "", oldSecret, 0, 10)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != 0 {
					t.Fatalf("body search for replaced secret %q matched %d unrelated exchange(s): %+v", oldSecret, len(got), got[0])
				}
			})
		}
	}
}
