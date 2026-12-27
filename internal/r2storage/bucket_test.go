package r2storage

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Only an object that is really absent counts as absent.
func TestGetTellsAbsentFromUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code, status := "AccessDenied", http.StatusForbidden
		if r.URL.Path == "/results/absent" {
			code, status = "NoSuchKey", http.StatusNotFound
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("<Error><Code>" + code + "</Code><Message>m</Message></Error>"))
	}))
	defer srv.Close()
	b := &Bucket{name: "results", client: s3.New(s3.Options{
		BaseEndpoint: aws.String(srv.URL), Region: "auto", UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider("id", "x", ""),
	})}
	if _, err := b.Get(t.Context(), "absent"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an absent object: %v", err)
	}
	if _, err := b.Get(t.Context(), "refused"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused object: %v", err)
	}
}

// partStore is an object store that takes at most limit bytes in one request.
type partStore struct {
	t       *testing.T
	limit   int64
	refuse  string // the number of a part that is refused
	mu      sync.Mutex
	parts   map[string][]byte
	objects map[string][]byte
	kind    string
	calls   map[string]int
}

func (s *partStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		s.t.Error(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := r.URL.Query()
	part, upload := q.Get("partNumber"), q.Get("uploadId")
	call := r.Method
	switch {
	case q.Has("uploads"):
		call += " uploads"
	case part != "":
		call += " part"
	case upload != "":
		call += " upload"
	}
	s.calls[call]++
	for name := range r.Header {
		if strings.HasPrefix(name, "X-Amz-Checksum") || strings.HasPrefix(name, "X-Amz-Sdk-Checksum") {
			if part != "" || upload != "" || q.Has("uploads") {
				s.t.Errorf("%s has the checksum %s", call, name)
			}
		}
	}
	w.Header().Set("Content-Type", "application/xml")
	if int64(len(body)) > s.limit || part != "" && part == s.refuse {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "<Error><Code>EntityTooLarge</Code><Message>too large</Message></Error>")
		return
	}
	switch call {
	case "PUT":
		s.objects[r.URL.Path], s.kind = body, r.Header.Get("Content-Type")
	case "POST uploads":
		s.kind = r.Header.Get("Content-Type")
		_, _ = io.WriteString(w, "<InitiateMultipartUploadResult><UploadId>one</UploadId></InitiateMultipartUploadResult>")
	case "PUT part":
		s.parts[part] = body
		w.Header().Set("ETag", `"`+part+`"`)
	case "POST upload":
		var done struct {
			Part []struct{ PartNumber, ETag string }
		}
		if err := xml.Unmarshal(body, &done); err != nil {
			s.t.Error(err)
		}
		var all []byte
		for i, p := range done.Part {
			if p.PartNumber != fmt.Sprint(i+1) || strings.Trim(p.ETag, `"`) != p.PartNumber {
				s.t.Errorf("part %d is said to be %+v", i+1, p)
			}
			all = append(all, s.parts[p.PartNumber]...)
		}
		s.objects[r.URL.Path] = all
		_, _ = io.WriteString(w, "<CompleteMultipartUploadResult><ETag>all</ETag></CompleteMultipartUploadResult>")
	case "DELETE upload":
		clear(s.parts)
		w.WriteHeader(http.StatusNoContent)
	default:
		s.t.Errorf("%s %s", r.Method, r.URL)
	}
}

// A backup that is too large for one request is sent in parts: the store takes it, and it
// is the same file.
func TestPutSendsALargeFileInParts(t *testing.T) {
	const mb = 1 << 20
	whole, part := putWhole, putPart
	putWhole, putPart = 5*mb, 5*mb
	defer func() { putWhole, putPart = whole, part }()
	s := &partStore{t: t, limit: 5 * mb, parts: map[string][]byte{}, objects: map[string][]byte{}, calls: map[string]int{}}
	srv := httptest.NewServer(s)
	defer srv.Close()
	b := &Bucket{name: "backups", client: s3.New(s3.Options{
		BaseEndpoint: aws.String(srv.URL), Region: "auto", UsePathStyle: true, RetryMaxAttempts: 1,
		Credentials: credentials.NewStaticCredentialsProvider("id", "x", ""),
	})}
	put := func(size int) ([]byte, error) {
		t.Helper()
		data := make([]byte, size)
		rand.New(rand.NewSource(int64(size))).Read(data)
		path := filepath.Join(t.TempDir(), "a.dump")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		clear(s.calls)
		return data, b.Put(t.Context(), "db/a.dump", f, int64(size), "application/octet-stream")
	}
	for _, c := range []struct {
		size  int
		calls string
	}{
		{5 * mb, "map[PUT:1]"},
		{5*mb + 1, "map[POST upload:1 POST uploads:1 PUT part:2]"},
		{17 * mb, "map[POST upload:1 POST uploads:1 PUT part:4]"},
	} {
		s.kind = ""
		data, err := put(c.size)
		if err != nil {
			t.Errorf("%d bytes: %v", c.size, err)
		}
		if got := s.objects["/backups/db/a.dump"]; !bytes.Equal(got, data) {
			t.Errorf("%d bytes: the store has %d others", c.size, len(got))
		}
		if fmt.Sprint(s.calls) != c.calls || s.kind != "application/octet-stream" {
			t.Errorf("%d bytes: %v, sent as %q", c.size, s.calls, s.kind)
		}
	}
	s.refuse = "2"
	if _, err := put(17 * mb); err == nil || s.calls["DELETE upload"] != 1 || s.calls["POST upload"] != 0 || len(s.parts) != 0 {
		t.Errorf("a refused part: %v, %v, %d parts are left", err, s.calls, len(s.parts))
	}
}
