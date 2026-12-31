package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// The notification settings allow summaries of up to 4000 characters or no
// limit at all, while WeCom takes 4096 bytes. The link must survive the cut.
func TestMarkdownTruncationKeepsLinks(t *testing.T) {
	t.Parallel()
	const url = "https://artex.example/function/findings/detail?id=42"
	for name, summary := range map[string]string{
		"ascii": strings.Repeat("a", 5000),
		"cjk":   strings.Repeat("漏", 1500),
	} {
		t.Run(name, func(t *testing.T) {
			m := Message{
				Limits: &Limits{SummaryRunes: 0, AssetsShown: 3},
				Items:  []Item{{Severity: "high", Name: "SQL injection", Summary: summary, DetailURL: url}},
			}
			got, kept := markdownBody(m, weComMarkdownLimit)
			if kept != 1 {
				t.Fatalf("kept = %d, want 1", kept)
			}
			if len(got) > weComMarkdownLimit {
				t.Fatalf("body is %d bytes, limit %d", len(got), weComMarkdownLimit)
			}
			if !utf8.ValidString(got) {
				t.Error("the cut split a character")
			}
			if !strings.HasSuffix(got, "\n[View details]("+url+")\n") {
				t.Fatalf("detail link lost, body ends with %q", got[max(0, len(got)-80):])
			}
		})
	}
}

// public_base_url may hold spaces and parentheses in its path. Verbatim, they
// end the link destination early or stop it from being a link.
func TestMarkdownLinkDestinationsAreEncoded(t *testing.T) {
	t.Parallel()
	const suffix = "/function/findings/detail?id=42"
	for _, tc := range []struct{ name, base, want string }{
		{"closing parenthesis", "https://artex.example/edition)2026", "https://artex.example/edition%292026"},
		{"parentheses", "https://artex.example/edition(2026)", "https://artex.example/edition%282026%29"},
		{"space", "https://artex.example/edition 2026", "https://artex.example/edition%202026"},
		{"backslash", `https://artex.example/a\-b`, "https://artex.example/a%5C-b"},
		{"named entity", "https://artex.example/edition&copy;2026", "https://artex.example/edition&copy%3B2026"},
		{"numeric entity", "https://artex.example/a&#169;b", "https://artex.example/a&#169%3Bb"},
		{"query separator", "https://artex.example/?a=1&copy=2", "https://artex.example/?a=1&copy=2"},
		{"already encoded", "https://artex.example/a%20b%29c", "https://artex.example/a%20b%29c"},
	} {
		// The long summary checks that the encoded length is what gets budgeted.
		for size, summary := range map[string]string{"short": "a", "cut": strings.Repeat("a", 5000)} {
			t.Run(tc.name+"/"+size, func(t *testing.T) {
				item := Item{Severity: "high", Name: "SQL injection", Summary: summary, DetailURL: tc.base + suffix}
				single := Message{Limits: &Limits{SummaryRunes: 0, AssetsShown: 3}, Items: []Item{item}}
				batch := Message{Batch: true, HomeURL: tc.base, Items: []Item{item, item}}
				end := "\n"
				if size == "cut" {
					// Packing always keeps the first item, so a long one has to be cut.
					item.Name = strings.Repeat("a", 5000)
					batch.Items = []Item{item}
					end = "…\n"
				}
				for _, c := range []struct {
					m    Message
					link string
				}{
					{single, end + "[View details](" + tc.want + suffix + ")\n"},
					{batch, end + "[View all on the platform](" + tc.want + ")\n"},
				} {
					got, _ := markdownBody(c.m, weComMarkdownLimit)
					if len(got) > weComMarkdownLimit {
						t.Errorf("body is %d bytes, limit %d", len(got), weComMarkdownLimit)
					}
					if !strings.HasSuffix(got, c.link) {
						t.Errorf("want link %q, body ends with %q", c.link, got[max(0, len(got)-120):])
					}
				}
			})
		}
	}
}

func TestMarkdownOmitsOversizedLink(t *testing.T) {
	t.Parallel()
	// The URL fits on its own, but not once its parentheses are encoded.
	url := "https://artex.example/" + strings.Repeat("(x)", 600)
	for _, m := range []Message{singleMsg(), batchMsg(20)} {
		m.Items[0].DetailURL, m.HomeURL = url, url
		got, kept := markdownBody(m, weComMarkdownLimit)
		m.Items[0].DetailURL, m.HomeURL = "", ""
		want, count := markdownBody(m, weComMarkdownLimit)
		if got != want || kept != count {
			t.Errorf("batch=%t: oversized link changed the body or item count (%d, want %d)", m.Batch, kept, count)
		}
	}
}

// The link is only given up when the message has to be cut.
func TestMarkdownKeepsLongLinkWhenMessageFits(t *testing.T) {
	t.Parallel()
	url := "https://artex.example/" + strings.Repeat("x", 3760)
	single := Message{Items: []Item{{Severity: "high", Name: "SQL injection", Summary: "short", DetailURL: url}}}
	batch := Message{Batch: true, HomeURL: url, Items: []Item{{Severity: "high", Name: "SQL injection"}, {Severity: "low", Name: "Banner"}}}
	for _, m := range []Message{single, batch} {
		got, kept := markdownBody(m, weComMarkdownLimit)
		want, _ := markdownBody(m, 0)
		if len(want) > weComMarkdownLimit {
			t.Fatalf("batch=%t: message is %d bytes and does not fit", m.Batch, len(want))
		}
		if got != want || kept != len(m.Items) || !strings.Contains(got, "]("+url+")") {
			t.Errorf("batch=%t: kept %d items, %d bytes, want the whole message of %d bytes", m.Batch, kept, len(got), len(want))
		}
	}
}

// Without the oversized link the digest gets the whole limit, not the limit
// minus the reserve.
func TestMarkdownDigestFillsLimitWithoutOversizedLink(t *testing.T) {
	t.Parallel()
	m := batchMsg(20)
	m.HomeURL = ""
	body, _ := markdownBody(m, 0)
	m.Items[0].Name += strings.Repeat("a", weComMarkdownLimit-len(body))
	want, _ := markdownBody(m, 0)
	if len(want) != weComMarkdownLimit {
		t.Fatalf("digest is %d bytes, want exactly %d", len(want), weComMarkdownLimit)
	}
	m.HomeURL = "https://artex.example/" + strings.Repeat("x", weComMarkdownLimit)
	if got, kept := markdownBody(m, weComMarkdownLimit); got != want || kept != len(m.Items) {
		t.Errorf("at the limit: kept %d of %d items, %d bytes, want %d", kept, len(m.Items), len(got), len(want))
	}

	m.Items[0].Name += "a"
	if got, kept := markdownBody(m, weComMarkdownLimit); len(got) > weComMarkdownLimit || kept >= len(m.Items) {
		t.Errorf("one byte over: kept %d of %d items, %d bytes", kept, len(m.Items), len(got))
	}
}
