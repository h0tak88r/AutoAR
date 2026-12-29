package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWebhookContentTypeOverridesNonCanonicalHeader(t *testing.T) {
	t.Parallel()
	var gotCT, gotCustom string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotCustom = r.Header.Get("X-Custom")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := map[string]any{
		"url":          srv.URL,
		"method":       http.MethodPost,
		"content_type": "application/vnd.artex+json",
		"headers": map[string]any{
			"content-type": "application/json",
			"CONTENT-TYPE": "text/plain",
			"X-Custom":     "kept",
		},
	}
	for i := range 25 {
		gotCT, gotCustom = "", ""
		if _, err := (webhookChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
			t.Fatalf("attempt %d: Send failed: %v", i, err)
		}
		if gotCT != "application/vnd.artex+json" {
			t.Fatalf("attempt %d: Content-Type = %q, want %q", i, gotCT, "application/vnd.artex+json")
		}
		if gotCustom != "kept" {
			t.Fatalf("attempt %d: X-Custom = %q, want %q", i, gotCustom, "kept")
		}
	}
}
