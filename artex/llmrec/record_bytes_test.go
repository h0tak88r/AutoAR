package llmrec

import (
	"context"
	"errors"
	"io"
	"iter"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
)

// wireProvider mirrors body into the call's raw capture, as the HTTP transport does.
type wireProvider struct {
	completeProvider
	body string
	err  error // ends the stream when set
}

func (p wireProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		rc := CaptureFrom(ctx).TeeResponse(200, io.NopCloser(strings.NewReader(p.body)))
		_, _ = io.Copy(io.Discard, rc)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, p.err)
	}
}

func TestRecordKeptWhenWireBytesAreNotPostgresText(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	for name, provider := range map[string]wireProvider{
		// The capture cap falls inside the three bytes of "中".
		"rune cut at the capture cap": {body: strings.Repeat("a", maxAttemptBody-1) + "中"},
		"latin-1 error page":          {body: "<h1>Erreur \xe9</h1>"},
		"nul byte":                    {body: "data: a\x00b\n\n"},
		// Provider errors quote the response body.
		"latin-1 error message": {err: errors.New("status 502: Erreur \xe9")},
	} {
		t.Run(name, func(t *testing.T) {
			profile := "wire-bytes-" + uuid.NewString()
			defer func() {
				_, _ = pg.Exec(`DELETE FROM llm_records WHERE profile_name=$1`, profile)
				_, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
			}()
			r := Wrap(provider, pg, "fixture", profile, "", "", nil)
			for _, err := range r.Stream(t.Context(), llm.CompletionRequest{}) {
				if err != nil && provider.err == nil {
					t.Fatal(err)
				}
			}
			var count int
			if err := pg.QueryRow(`SELECT count(*) FROM llm_records WHERE profile_name=$1`, profile).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 1 {
				t.Fatalf("llm_records rows = %d, want 1", count)
			}
		})
	}
}
