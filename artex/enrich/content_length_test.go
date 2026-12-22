package enrich

import (
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestDoHTTPRecordsFullContentLength(t *testing.T) {
	as := stubAssetStore(t)
	large := strings.Repeat("x", 3<<20)

	for _, tc := range []struct {
		name  string
		serve func(http.ResponseWriter)
		want  int64
	}{
		{"declared length over the read cap", func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", strconv.Itoa(len(large)))
			_, _ = w.Write([]byte(large))
		}, int64(len(large))},
		{"small body", func(w http.ResponseWriter) {
			_, _ = w.Write([]byte("hello"))
		}, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := probeContentLength(t, as, nil, tc.serve)
			if got == nil || *got != tc.want {
				t.Fatalf("content_length = %s, want %d", lengthText(got), tc.want)
			}
		})
	}
}

func probeContentLength(t *testing.T, as *db.AssetStore, known *int64, serve func(http.ResponseWriter)) *int64 {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { serve(w) }))
	t.Cleanup(ts.Close)

	id, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: ts.URL, ContentLength: known})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{id}) })

	e := &Engine{as: as, client: ts.Client()}
	e.doHTTP(context.Background(), id, ts.URL)

	got, err := as.GetByIDs([]int64{id})
	if err != nil || len(got) != 1 {
		t.Fatalf("read asset %d: %v (%d rows)", id, err, len(got))
	}
	if got[0].StatusCode == nil {
		t.Fatal("the probe recorded nothing")
	}
	return got[0].ContentLength
}

func lengthText(n *int64) string {
	if n == nil {
		return "unset"
	}
	return strconv.FormatInt(*n, 10)
}

func TestDoHTTPUnknownContentLengthKeepsKnownSize(t *testing.T) {
	as := stubAssetStore(t)
	known := int64(5 << 20)

	for name, serve := range map[string]func(http.ResponseWriter){
		"chunked body over the read cap": func(w http.ResponseWriter) {
			_ = http.NewResponseController(w).Flush()
			_, _ = w.Write([]byte(strings.Repeat("x", 3<<20)))
		},
		"compressed body over the read cap": func(w http.ResponseWriter) {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(strings.Repeat("x", 3<<20)))
			_ = gz.Close()
		},
		"chunked body cut by the server": func(w http.ResponseWriter) {
			_, _ = w.Write([]byte("partial"))
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := probeContentLength(t, as, &known, serve); got == nil || *got != known {
				t.Errorf("content_length = %s, want the known %d", lengthText(got), known)
			}
			if got := probeContentLength(t, as, nil, serve); got != nil {
				t.Errorf("content_length = %s, want unset", lengthText(got))
			}
		})
	}
}
