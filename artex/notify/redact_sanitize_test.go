package notify

import (
	"strings"
	"testing"
)

// A finding summary is captured target text. Rendered as-is, a credential in it
// goes out to Slack, Feishu, SMTP or a webhook verbatim; scrubbed first, it does
// not. The unsanitized render is asserted too, so the test fails if the leak
// ever stops being real and the scrub becomes dead weight.
func TestSanitizeKeepsCredentialsOutOfRenderedChannels(t *testing.T) {
	t.Parallel()
	// Assembled at runtime: a literal token in a test file is still a token to a
	// secret scanner, and the alert it files lands on the commit.
	session := strings.Repeat("9f2a", 8)
	bearer := "Bearer " + session
	cookie := "session=" + strings.Repeat("8f2a", 8)
	openAI := strings.Join([]string{"sk-", "proj-", strings.Repeat("9aBcD", 8)}, "")
	summary := "login response: Authorization: " + bearer + "; Set-Cookie: " + cookie + "; key " + openAI
	msg := Message{Items: []Item{{
		FindingID: 7,
		Name:      "Credential echoed at /api/login (" + openAI + ")",
		VulnClass: "info_disclosure",
		Severity:  "high",
		Summary:   summary,
		Assets:    []string{"https://user:pw@example.test/"},
	}}}

	unsanitizedMD, _ := markdownBody(msg, 0)
	unsanitizedHTML := htmlBody(msg, 0)
	for _, leaked := range []string{session, openAI} {
		if !strings.Contains(unsanitizedMD, leaked) || !strings.Contains(unsanitizedHTML, leaked) {
			t.Fatalf("the raw message no longer leaks %q; the scrub below is not covering a real leak", leaked)
		}
	}

	clean := Sanitize(msg)
	cleanMD, _ := markdownBody(clean, 0)
	for name, out := range map[string]string{
		"markdown": cleanMD,
		"html":     htmlBody(clean, 0),
	} {
		for _, leaked := range []string{session, openAI, strings.Repeat("8f2a", 8), "user:pw@"} {
			if strings.Contains(out, leaked) {
				t.Fatalf("%s render still carries %q:\n%s", name, leaked, out)
			}
		}
		if !strings.Contains(out, "REDACTED") {
			t.Fatalf("%s render carries no redaction marker:\n%s", name, out)
		}
	}
}

// Severity is free text from the model and an unknown value is echoed as the
// label, so it reaches both the Markdown title and the webhook payload as
// written. A credential there has to be scrubbed like any other finding text.
func TestSanitizeKeepsCredentialsOutOfTheSeverityLabel(t *testing.T) {
	t.Parallel()
	session := strings.Repeat("9f2a", 8)
	msg := Message{Items: []Item{{
		FindingID: 21,
		Name:      "Verbose error page",
		VulnClass: "info_disclosure",
		Severity:  "high Bearer " + session,
		Summary:   "the stack trace is returned",
	}}}
	title, _ := markdownBody(msg, 0)
	if !strings.Contains(title, session) {
		t.Fatalf("the raw severity no longer reaches the markdown body; the scrub below is not covering a real leak: %s", title)
	}
	clean := Sanitize(msg)
	if strings.Contains(clean.Items[0].Severity, session) {
		t.Fatalf("Sanitize left the credential in Severity: %q", clean.Items[0].Severity)
	}
	cleanMD, _ := markdownBody(clean, 0)
	if strings.Contains(cleanMD, session) {
		t.Fatalf("markdown body still carries the severity credential: %s", cleanMD)
	}
	body, err := renderWebhookBody("", clean)
	if err != nil {
		t.Fatalf("render webhook body: %v", err)
	}
	if strings.Contains(body, session) {
		t.Fatalf("webhook payload still carries the severity credential: %s", body)
	}
}

// The scrub must not touch the parts of a message that carry no target text.
func TestSanitizeKeepsTheMessageShape(t *testing.T) {
	t.Parallel()
	msg := Message{Items: []Item{{
		FindingID: 11,
		Name:      "Reflected XSS in search",
		VulnClass: "xss",
		Severity:  "medium",
		Summary:   "the q parameter is echoed unescaped",
		Assets:    []string{"example.test"},
		DetailURL: "https://artex.example/findings/11",
	}}, Batch: true, WindowMinutes: 30}
	out := Sanitize(msg)
	if out.Items[0].Name != msg.Items[0].Name || out.Items[0].Summary != msg.Items[0].Summary ||
		out.Items[0].Assets[0] != "example.test" || out.Items[0].FindingID != 11 ||
		out.Items[0].DetailURL != msg.Items[0].DetailURL || !out.Batch || out.WindowMinutes != 30 {
		t.Fatalf("sanitize rewrote a credential-free message: %+v", out)
	}
	if len(msg.Items) != 1 || msg.Items[0].Summary != "the q parameter is echoed unescaped" {
		t.Fatalf("sanitize mutated its input: %+v", msg)
	}
}
