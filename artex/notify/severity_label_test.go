package notify

import (
	"strings"
	"testing"
)

// TestSeverityLabelTable pins the label of every severity, including "info"
// (same emoji style as the others) and the empty severity, which has no label.
func TestSeverityLabelTable(t *testing.T) {
	cases := map[string]string{
		"critical": "🔴 Critical",
		"high":     "🟠 High",
		"medium":   "🟡 Medium",
		"low":      "🔵 Low",
		"info":     "⚪ Info",
		"":         "",
		"  ":       "",
		"weird":    "weird", // unknown severities are echoed, never invented
	}
	for sev, want := range cases {
		if got := SeverityLabel(sev); got != want {
			t.Errorf("SeverityLabel(%q) = %q, want %q", sev, got, want)
		}
	}
}

// TestTitleWithoutSeverityHasNoEmptyBrackets covers the shared title and the
// item lines of every channel: a finding without severity renders as its bare
// name (no "[] name", no leading " · "), an unknown severity keeps its raw
// value, and info gets its labelled form like the other severities.
func TestTitleWithoutSeverityHasNoEmptyBrackets(t *testing.T) {
	const name = "Exposed debug endpoint"
	lim := Limits{SummaryRunes: DefaultMaxSummaryRunes, AssetsShown: DefaultMaxAssetsShown}
	cases := []struct {
		sev        string
		wantTitle  string // markdownTitle, shared by DingTalk/WeCom/Slack/Telegram/Email
		wantPrefix string // label + separator in the item lines; "" = no label at all
	}{
		{"", name, ""},
		{"weird", "[weird] " + name, "weird · "},
		{"info", "[⚪ Info] " + name, "⚪ Info · "},
		{"high", "[🟠 High] " + name, "🟠 High · "},
	}
	for _, c := range cases {
		it := Item{Severity: c.sev, Name: name, Summary: "s"}
		single := Message{Items: []Item{it}}

		if got := markdownTitle(single); got != c.wantTitle {
			t.Errorf("sev %q: markdownTitle = %q, want %q", c.sev, got, c.wantTitle)
		}
		if got := htmlTitle(single); got != c.wantTitle {
			t.Errorf("sev %q: email subject = %q, want %q", c.sev, got, c.wantTitle)
		}

		esc := markdownText(name, 0)
		lines := map[string][2]string{
			"slack digest":    {slackBatchLine(it, 1, lim), "1. " + c.wantPrefix + name},
			"telegram digest": {telegramBatchLine(it, 1, lim), "1. " + c.wantPrefix + name},
			"feishu single":   {strings.SplitN(feishuItemLines(it, lim), "\n", 2)[0], "**" + c.wantPrefix + esc + "**"},
			"feishu digest":   {feishuBatchLine(it, 1, lim), "**1. " + c.wantPrefix + esc + "**"},
		}
		var b strings.Builder
		writeItem(&b, it, "1. ", false, lim)
		lines["markdown digest"] = [2]string{strings.SplitN(b.String(), "\n", 2)[0], "1. **" + c.wantPrefix + esc + "**"}
		for where, gw := range lines {
			if !strings.HasPrefix(gw[0], gw[1]) {
				t.Errorf("sev %q: %s line = %q, want prefix %q", c.sev, where, gw[0], gw[1])
			}
		}

		html := htmlItem(it, true, lim)
		heading := htmlEscape(name)
		if c.wantPrefix != "" {
			heading = htmlEscape(strings.TrimSuffix(c.wantPrefix, " · ")) + " &middot; " + heading
		}
		wantHTML := `<div style="font-weight:600;">` + heading + `</div>`
		if !strings.Contains(html, wantHTML) {
			t.Errorf("sev %q: email item heading missing %q in %q", c.sev, wantHTML, html)
		}

		for _, s := range []string{markdownTitle(single), html} {
			if strings.Contains(s, "[]") || strings.Contains(s, "[ ]") {
				t.Errorf("sev %q: empty brackets rendered: %q", c.sev, s)
			}
		}
	}
}

// TestDigestCountsListInfo checks that the digest header counts info findings
// with their label, like the other severities.
func TestDigestCountsListInfo(t *testing.T) {
	m := Message{Batch: true, Items: []Item{{Severity: "info", Name: "a"}, {Severity: "high", Name: "b"}}}
	body, _ := markdownBody(m, 0)
	if !strings.Contains(body, "🟠 High 1 · ⚪ Info 1") {
		t.Fatalf("markdown digest header should list High then Info, got:\n%s", body)
	}
	if html := htmlBody(m, 0); !strings.Contains(html, "⚪ Info 1") {
		t.Fatalf("email digest header should list Info, got:\n%s", html)
	}
}

// TestMarkdownSeverityLabelIsEscaped covers a severity the model sent as free
// text. On the Markdown channels (DingTalk, WeCom, Feishu) an unknown severity
// is echoed as its label, so it must be escaped like the title: otherwise a
// severity such as "[critical](https://evil.example)" renders as a link.
func TestMarkdownSeverityLabelIsEscaped(t *testing.T) {
	const sev = "[critical](https://evil.example) **x**"
	lim := Limits{SummaryRunes: DefaultMaxSummaryRunes, AssetsShown: DefaultMaxAssetsShown}
	it := Item{Severity: sev, Name: "n", Summary: "s"}
	var b strings.Builder
	writeItem(&b, it, "", true, lim)
	var d strings.Builder
	writeItem(&d, it, "1. ", false, lim)
	outs := map[string]string{
		"markdown single": b.String(),
		"markdown digest": d.String(),
		"feishu single":   feishuItemLines(it, lim),
		"feishu digest":   feishuBatchLine(it, 1, lim),
	}
	for name, out := range outs {
		if strings.Contains(out, "[critical](") || strings.Contains(out, "**x**") {
			t.Errorf("%s: severity label is not escaped: %q", name, out)
		}
		if !strings.Contains(out, markdownText(sev, 0)) {
			t.Errorf("%s: escaped severity label missing: %q", name, out)
		}
	}
}

// TestMarkdownTitleSingleLinesUnknownSeverity ensures an unknown free-text
// severity with embedded newlines cannot break out of single-line title
// contexts such as Slack's *title* mrkdwn span.
func TestMarkdownTitleSingleLinesUnknownSeverity(t *testing.T) {
	m := Message{Items: []Item{{Severity: "high\n*Status change*: Fake", Name: "Exposed endpoint"}}}
	title := markdownTitle(m)
	if strings.ContainsAny(title, "\r\n") {
		t.Fatalf("markdownTitle contains newline: %q", title)
	}
	slack, _ := slackText(m)
	firstLine := strings.SplitN(slack, "\n", 2)[0]
	if !strings.HasPrefix(firstLine, "*") || !strings.HasSuffix(firstLine, "*") {
		t.Fatalf("Slack title line is not a single bold span: %q", firstLine)
	}
	if strings.Contains(slack, "\n*Status change*:") {
		t.Fatalf("newline in severity injected a forged Slack field line: %q", slack)
	}
}
