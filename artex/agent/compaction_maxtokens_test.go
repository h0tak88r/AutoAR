package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// Regression for #1413: the compaction summary's output cap follows a larger
// profile cap, so thinking that counts against max_tokens leaves room for it.
func TestCompactorCompressMaxTokensFollowsLargerProfileCap(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		profile func() int
		window  int
		want    float64
	}{
		{"no resolver", nil, 0, 8192},
		{"profile sets no cap", func() int { return 0 }, 200000, 8192},
		{"profile sets no cap, small window", func() int { return 0 }, 16384, 4096},
		{"profile sets no cap, tiny window", func() int { return 0 }, 4096, 1500},
		{"tiny profile cap", func() int { return 1000 }, 200000, 1500},
		{"smaller profile cap", func() int { return 4000 }, 200000, 4000},
		{"larger profile cap", func() int { return 20000 }, 16384, 20000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu  sync.Mutex
				got any
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				var m map[string]any
				_ = json.Unmarshal(raw, &m)
				mu.Lock()
				got = m["max_tokens"]
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"Consolidated summary (#10,#11)."}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":6}}`))
			}))
			defer srv.Close()

			prov, err := llm.NewProvider(llm.Config{
				Format:  llm.FormatAnthropic,
				BaseURL: srv.URL,
				APIKey:  "test-key",
				Model:   "claude-sonnet-5-5",
			})
			if err != nil {
				t.Fatal(err)
			}

			c := NewCompactor(prov, "claude-sonnet-5-5")
			if tc.profile != nil {
				c.SetMaxTokens(tc.profile)
			}
			if tc.window > 0 {
				c.SetWindow(func() int { return tc.window })
			}
			g, b, nodes := sampleCompactionInputs()
			if _, err := c.compress(context.Background(), g, b, nodes); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if got != tc.want {
				t.Fatalf("max_tokens = %v, want %v", got, tc.want)
			}
		})
	}
}
