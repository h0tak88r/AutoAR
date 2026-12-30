package traffic

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// The part of a page that a condition changes can come after a long menu.
func TestDiffBlindBooleanOracleOnLongPages(t *testing.T) {
	t.Parallel()
	var menu, words strings.Builder
	for i := range 300 {
		fmt.Fprintf(&menu, "<li>menu item number %d with text</li>\n", i)
	}
	for i := range 1600 {
		fmt.Fprintf(&words, "word%d ", i)
	}
	rows := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "result-%d\n", i)
		}
		return b.String()
	}
	html := func(s string) string { return "<html><body><ul>" + menu.String() + "</ul>" + s + "</body></html>" }
	for _, c := range []struct{ name, contentType, yes, no string }{
		{"other tags", "text/html", html(strings.Repeat("<tr><td>product in stock</td></tr>", 200)), html("<p>No results</p>")},
		{"other words in the same tags", "text/html", html("<pre>" + rows(400) + "</pre>"), html("<pre>No results</pre>")},
		// The same number of lines and words, so only the words differ.
		{"plain text", "text/plain", words.String() + rows(400), words.String() + strings.ReplaceAll(rows(400), "result", "nothing")},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			seed := func(body string) string {
				return seedFlowExchange(t, tr, "GET", "https://app.test/search?q=x", nil, nil, 200,
					http.Header{"Content-Type": {c.contentType}}, []byte(body), 30)
			}
			diff := func(falseBody string) *BlindBooleanOracle {
				res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{
					BaselineIDs: []string{seed(c.yes), seed(c.yes)},
					ProbeIDs:    []string{seed(c.yes)},
					FalseIDs:    []string{seed(falseBody)},
				})
				if err != nil || res.Boolean == nil {
					t.Fatalf("%+v, %v", res, err)
				}
				return res.Boolean
			}
			if got := diff(c.no); !got.BooleanBlindAnomaly {
				t.Errorf("the false page differs, but no split was found: %+v", got)
			}
			if got := diff(c.yes); got.BooleanBlindAnomaly {
				t.Errorf("a split between equal pages: %+v", got)
			}
		})
	}
}
