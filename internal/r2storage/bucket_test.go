package r2storage

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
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
