package api

// remediationFor turns a finding into a remediation draft: the bug class, a
// human fix description, and a suggested patch/diff stub.
//
// The draft is built ONLY from the finding's own fields (title, module,
// template id, host, matched URL) — it never invents facts about the target.
// The fix guidance is standard remediation for the inferred class and the patch
// is an explicitly-labelled STUB for the maintainer to adapt, not a verified
// change. When the class can't be inferred the draft stays generic and says so.

import (
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// remediationFor returns (class, summary-markdown, patch-stub).
func remediationFor(f *db.Finding) (class, summary, patch string) {
	class = fixPRClassify(f)
	tmpl, ok := fixPRTemplates[class]
	if !ok {
		tmpl = fixPRTemplates["generic"]
	}
	summary = fixPRSummary(f, class, tmpl)
	patch = tmpl.patch
	return class, summary, patch
}

type fixPRTemplate struct {
	label string   // human name of the class
	fix   []string // remediation steps
	patch string   // suggested patch/diff STUB
}

// fixPRClassify infers the bug class from the finding's module/template/title.
// It is intentionally conservative: an unrecognised finding gets "generic".
func fixPRClassify(f *db.Finding) string {
	if f == nil {
		return "generic"
	}
	hay := strings.ToLower(strings.Join([]string{f.Title, f.Module, f.TemplateID, f.CVE}, " "))
	// Ordered so the more specific class wins.
	for _, c := range []struct {
		class string
		keys  []string
	}{
		{"idor", []string{"idor", "bola", "bfla", "object reference", "broken access", "broken object level"}},
		{"sqli", []string{"sqli", "sql injection", "sql-injection"}},
		{"xss", []string{"xss", "cross-site scripting", "cross site scripting"}},
		{"ssrf", []string{"ssrf", "server-side request", "server side request"}},
		{"rce", []string{"rce", "remote code", "command injection", "command-injection", "deserial"}},
		{"xxe", []string{"xxe", "xml external entity"}},
		{"csrf", []string{"csrf", "cross-site request", "cross site request"}},
		{"open-redirect", []string{"open redirect", "open-redirect", "redirect"}},
		{"secret-leak", []string{"secret", "api key", "api-key", "token leak", "credential", "hardcoded", "exposed key"}},
		{"cors", []string{"cors", "access-control-allow-origin"}},
		{"takeover", []string{"takeover", "dangling", "subdomain takeover"}},
		{"auth", []string{"auth bypass", "authentication bypass", "jwt", "session", "privilege escalation", "default login", "default credential"}},
		{"headers", []string{"security header", "missing header", "csp", "hsts", "x-frame", "clickjack"}},
	} {
		for _, k := range c.keys {
			if strings.Contains(hay, k) {
				return c.class
			}
		}
	}
	return "generic"
}

// fixPRSummary renders the fix description from the finding and the class
// template. It is prefixed with an honesty banner.
func fixPRSummary(f *db.Finding, class string, tmpl fixPRTemplate) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Remediation draft (%s).** This is an auto-generated starting point for the maintainer to review and adapt — not a verified fix. It is built from the finding's metadata only and makes no claim about the target's internals.\n\n", tmpl.label)

	if f != nil {
		fmt.Fprintf(&b, "Finding: #%d — %s\n", f.ID, strings.TrimSpace(firstNonEmptyStr(f.Title, "(untitled)")))
		if f.Host != "" {
			fmt.Fprintf(&b, "Host: %s\n", f.Host)
		}
		if f.MatchedAt != "" {
			fmt.Fprintf(&b, "Location: %s\n", f.MatchedAt)
		}
		b.WriteString("\n")
	}

	b.WriteString("### Suggested fix\n\n")
	for _, step := range tmpl.fix {
		fmt.Fprintf(&b, "- %s\n", step)
	}
	b.WriteString("\n_Verify the change against the finding's proof-of-concept before shipping._")
	return b.String()
}

// fixPRTemplates holds the per-class remediation guidance and patch stubs.
var fixPRTemplates = map[string]fixPRTemplate{
	"idor": {
		label: "IDOR / broken object-level authorization",
		fix: []string{
			"Enforce an ownership/authorization check on the server for every object id, keyed to the authenticated principal — never trust an id supplied by the client as proof of access.",
			"Apply the check in a shared middleware/guard so every sibling route (`/export`, `/delete`, `/share`, …) is covered, not just the one that was reported.",
			"Return 404 (not 403) for objects the caller may not see, so existence is not leaked.",
		},
		patch: `--- a/handlers/resource.go
+++ b/handlers/resource.go
@@ func GetResource(ctx, id) {
-    resource := store.Get(id)
-    return resource
+    resource := store.Get(id)
+    if resource == nil || resource.OwnerID != ctx.UserID {
+        return NotFound() // do not reveal existence
+    }
+    return resource
 }`,
	},
	"sqli": {
		label: "SQL injection",
		fix: []string{
			"Replace string-built SQL with parameterized queries / prepared statements; bind every user-supplied value as a parameter.",
			"Where structure (column, ORDER BY) must vary, map user input through a fixed allowlist rather than interpolating it.",
			"Run the database account with least privilege so an injection cannot read unrelated tables.",
		},
		patch: `--- a/db/query.go
+++ b/db/query.go
@@
-    q := "SELECT * FROM users WHERE email = '" + email + "'"
-    rows, _ := db.Query(q)
+    rows, _ := db.Query("SELECT * FROM users WHERE email = ?", email)`,
	},
	"xss": {
		label: "Cross-site scripting",
		fix: []string{
			"Context-encode all untrusted output (HTML, attribute, JS, URL) at render time; prefer the framework's auto-escaping and avoid raw/`dangerouslySetInnerHTML`-style sinks.",
			"Sanitize rich text server-side with a vetted allowlist sanitizer.",
			"Add a restrictive `Content-Security-Policy` as defense-in-depth (not a substitute for encoding).",
		},
		patch: `--- a/views/profile.tmpl
+++ b/views/profile.tmpl
@@
-  <div>{{ .Bio | raw }}</div>
+  <div>{{ .Bio }}</div>   {{/* auto-escaped; sanitize rich text server-side */}}`,
	},
	"ssrf": {
		label: "Server-side request forgery",
		fix: []string{
			"Validate user-supplied URLs against an allowlist of schemes/hosts; resolve the DNS name and reject private, loopback, link-local and cloud-metadata ranges before connecting.",
			"Disable redirects on the fetch, or re-validate the target after each redirect.",
			"Block IMDS (169.254.169.254) at the egress layer and prefer IMDSv2.",
		},
		patch: `--- a/fetch/urlfetch.go
+++ b/fetch/urlfetch.go
@@
-    resp, err := http.Get(userURL)
+    if err := validatePublicURL(userURL); err != nil { // scheme + resolved-IP allowlist
+        return nil, err
+    }
+    resp, err := safeClient.Get(userURL) // redirects disabled / re-validated`,
	},
	"rce": {
		label: "Remote code / command injection",
		fix: []string{
			"Never pass user input to a shell; call executables directly with an argument vector and no shell interpretation.",
			"For deserialization, use a safe format / allowlisted types; never deserialize untrusted data into arbitrary classes.",
			"Drop privileges and sandbox the worker that handles untrusted input.",
		},
		patch: `--- a/jobs/convert.go
+++ b/jobs/convert.go
@@
-    exec.Command("sh", "-c", "convert "+userFile+" out.png").Run()
+    exec.Command("convert", userFile, "out.png").Run() // no shell, argv only`,
	},
	"xxe": {
		label: "XML external entity",
		fix: []string{
			"Disable external entity and DTD processing in the XML parser (`FEATURE_SECURE_PROCESSING`, no `DOCTYPE`).",
			"Prefer a data format without entities (JSON) where the XML is not required.",
		},
		patch: `--- a/parse/xml.go
+++ b/parse/xml.go
@@
-    dec := xml.NewDecoder(r)
+    dec := xml.NewDecoder(r)
+    dec.Entity = map[string]string{}  // no custom entities
+    dec.Strict = true                 // reject DTDs / external entities`,
	},
	"csrf": {
		label: "Cross-site request forgery",
		fix: []string{
			"Require an unpredictable, per-session CSRF token on every state-changing request and verify it server-side.",
			"Set session cookies `SameSite=Lax` (or `Strict`) and `Secure`.",
		},
		patch: `--- a/middleware/csrf.go
+++ b/middleware/csrf.go
@@
-    // state-changing route, no token check
+    if !csrf.Valid(r.FormValue("csrf_token"), session) {
+        return Forbidden()
+    }`,
	},
	"open-redirect": {
		label: "Open redirect",
		fix: []string{
			"Resolve redirect targets against an allowlist of paths/hosts; reject absolute URLs to other origins.",
			"Prefer relative paths and a mapping table of named destinations over echoing a `next`/`returnTo` URL.",
		},
		patch: `--- a/auth/redirect.go
+++ b/auth/redirect.go
@@
-    http.Redirect(w, r, r.URL.Query().Get("next"), 302)
+    next := r.URL.Query().Get("next")
+    if !isAllowedRelativePath(next) { next = "/" }
+    http.Redirect(w, r, next, 302)`,
	},
	"secret-leak": {
		label: "Exposed secret / credential",
		fix: []string{
			"Rotate the exposed credential immediately and invalidate the old value.",
			"Remove the secret from the artifact (bundle, repo, response) and load it from a secret store / environment at runtime.",
			"Add a secret scanner (gitleaks/trufflehog) to CI so a leak cannot ship again.",
		},
		patch: `--- a/config.js
+++ b/config.js
@@
-  const API_KEY = "REDACTED-live-key";
+  const API_KEY = process.env.API_KEY; // load from the environment / secret store`,
	},
	"cors": {
		label: "CORS misconfiguration",
		fix: []string{
			"Reflect `Access-Control-Allow-Origin` only for origins on a server-side allowlist; never reflect arbitrary origins while `Allow-Credentials: true`.",
			"Never pair `Allow-Credentials: true` with `Origin: *` or with a reflected `null` origin.",
		},
		patch: `--- a/middleware/cors.go
+++ b/middleware/cors.go
@@
-    w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
-    w.Header().Set("Access-Control-Allow-Credentials", "true")
+    if allowedOrigins[r.Header.Get("Origin")] {
+        w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
+        w.Header().Set("Access-Control-Allow-Credentials", "true")
+    }`,
	},
	"takeover": {
		label: "Subdomain takeover",
		fix: []string{
			"Remove the dangling DNS record pointing at the unclaimed provider, or re-claim the resource on that provider.",
			"Add monitoring that flags CNAMEs resolving to decommissioned services.",
		},
		patch: `# DNS change (not a code patch)
- app.example.com.  CNAME  unclaimed-bucket.s3.amazonaws.com.   ; dangling — remove or re-claim`,
	},
	"auth": {
		label: "Authentication / authorization weakness",
		fix: []string{
			"Verify the session/JWT server-side on every request: check signature with a pinned algorithm, and validate `exp`, `iss` and `aud`; reject `alg=none`.",
			"Enforce authorization (role/tenant) on the server for each action — never from a client-sent flag.",
			"Remove any default or shared credentials and require step-up for sensitive changes.",
		},
		patch: `--- a/auth/jwt.go
+++ b/auth/jwt.go
@@
-    tok, _ := jwt.Parse(raw, keyFn)            // accepts any alg
+    tok, err := jwt.Parse(raw, keyFn, jwt.WithValidMethods([]string{"RS256"}))
+    if err != nil || !tok.Valid { return Unauthorized() }`,
	},
	"headers": {
		label: "Missing security hardening header",
		fix: []string{
			"Add the missing hardening headers at the edge/app (CSP, HSTS, X-Content-Type-Options, X-Frame-Options/`frame-ancestors`).",
			"Treat this as hardening/defense-in-depth; confirm there is a concrete exploited impact before filing it as more than informational.",
		},
		patch: `--- a/middleware/headers.go
+++ b/middleware/headers.go
@@
+    w.Header().Set("Content-Security-Policy", "default-src 'self'")
+    w.Header().Set("X-Content-Type-Options", "nosniff")
+    w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")`,
	},
	"generic": {
		label: "generic",
		fix: []string{
			"Identify the untrusted input and the sink it reaches, then validate/encode at the boundary and enforce authorization server-side.",
			"Add a regression test that replays the finding's proof-of-concept and fails until the fix lands.",
		},
		patch: `# No class-specific stub could be inferred from this finding's metadata.
# Add the fix at the handler that processes the reported input, then a test
# that replays the PoC in the finding's evidence.`,
	},
}
