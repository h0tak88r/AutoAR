package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// A credential written into a custom HTTP tool's url was not treated as a
// stored secret: the fixed-origin rule did not apply to it, the console showed
// it in clear, and https://api.example.com@evil.example resolved to
// evil.example while reading like the host it is not.
func TestCustomHTTPToolRefusesCredentialInURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		exec       map[string]any
		saysHeader bool
	}{
		// A userinfo the parser can read: refused, and the message says where
		// the credential belongs.
		{exec: map[string]any{"url": "https://user:S3CRETVALUE9@api.example.com/x"}, saysHeader: true},
		{exec: map[string]any{"url": "https://api.example.com@evil.example/x", "headers": map[string]any{"X-Api-Key": "k"}}, saysHeader: true},
		{exec: map[string]any{"url": "https://user@api.example.com/x"}, saysHeader: true},
		// A network-path reference has an authority too, and the same credential.
		{exec: map[string]any{"url": "//svc:S3CRETVALUE9@api.example.com/v1"}, saysHeader: true},
		{exec: map[string]any{"url": "{scheme}://svc:S3CRETVALUE9@api.example.com/v1"}, saysHeader: true},
		// Partial scheme templates also carry an authority with userinfo.
		{exec: map[string]any{"url": "http{s}://svc:S3CRETVALUE9@{host}/c"}, saysHeader: true},
		{exec: map[string]any{"url": "{proto}s://svc:S3CRETVALUE9@api.example.com/v1"}, saysHeader: true},
		// A host parameter makes the url unparseable: refused as a URL, which
		// it has to be, since nothing downstream can render it.
		{exec: map[string]any{"url": "https://user:S3CRETVALUE9@{host}/x"}},
	} {
		err := validateHTTPToolExec(tc.exec)
		if err == nil {
			t.Errorf("validateHTTPToolExec(%v) accepted a url that carries a user", tc.exec["url"])
			continue
		}
		if tc.saysHeader && !strings.Contains(err.Error(), "header") {
			t.Errorf("validateHTTPToolExec(%v) = %q, want it to say where the credential belongs", tc.exec["url"], err)
		}
	}
	// An ordinary tool, with and without stored headers, is unchanged. A "://"
	// inside a query is not an authority, so it is not a credential either.
	for _, exec := range []map[string]any{
		{"url": "https://api.example.com/v1/items"},
		{"url": "https://api.example.com/v1/{id}", "headers": map[string]any{"X-Api-Key": "k"}},
		{"url": "{base}/v1?next=https://user@other.example"},
	} {
		if err := validateHTTPToolExec(exec); err != nil {
			t.Errorf("validateHTTPToolExec(%v) = %v, want nil", exec["url"], err)
		}
	}
}

// The same url is a stored secret for a row saved before the refusal, so the
// fixed-origin rule applies to it.
func TestCustomHTTPToolUserinfoCountsAsAStoredSecret(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"https://user:S3CRETVALUE9@api.example.com/x",
		"http{s}://svc:S3CRETVALUE9@{host}/c",
		"{proto}s://svc:S3CRETVALUE9@api.example.com/v1",
	} {
		var spec httpExec
		spec.URL = raw
		if !httpToolHasSecrets(spec) {
			t.Fatalf("url %q is not counted as a stored secret", raw)
		}
	}
	var spec httpExec
	spec.URL = "https://api.example.com/x"
	if httpToolHasSecrets(spec) {
		t.Fatal("a plain url is counted as a stored secret")
	}
}

// The console never shows the password of a row stored before the refusal.
func TestMaskToolExecHidesTheURLPassword(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(map[string]any{
		"url":    "https://svc:S3CRETVALUE9@api.example.com/v1",
		"method": "GET",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := string(maskToolExec(raw))
	if strings.Contains(out, "S3CRETVALUE9") {
		t.Fatalf("maskToolExec kept the password: %s", out)
	}
	for _, keep := range []string{"svc", "api.example.com", "/v1"} {
		if !strings.Contains(out, keep) {
			t.Errorf("maskToolExec lost %q: %s", keep, out)
		}
	}
	// A url without a password comes back exactly as stored.
	plain, _ := json.Marshal(map[string]any{"url": "https://api.example.com/v1"})
	if got := string(maskToolExec(plain)); !strings.Contains(got, "https://api.example.com/v1") {
		t.Errorf("maskToolExec changed a plain url: %s", got)
	}
}

// A legacy row can carry a host template, which url.Parse rejects, and a path
// parameter, which a parsed url would re-encode. Both used to defeat the mask:
// the password stayed readable in the tools list, and the url the editor handed
// back no longer substituted {id}.
func TestMaskURLUserinfoPasswordKeepsTheTemplateIntact(t *testing.T) {
	t.Parallel()
	const secret = "S3CRETVALUE9"
	cases := []struct {
		name string
		in   string
		want string
		// keepSecret marks a case whose text is deliberately left alone: a "://"
		// inside a query is template text, not an authority, so the mask does not
		// touch it.
		keepSecret bool
	}{
		{
			name: "host template that does not parse",
			in:   "https://svc:" + secret + "@{host}/v1",
			want: "https://svc:" + maskedSecret("url") + "@{host}/v1",
		},
		{
			name: "path parameter stays a parameter",
			in:   "https://svc:" + secret + "@api.example.com/v1/{id}",
			want: "https://svc:" + maskedSecret("url") + "@api.example.com/v1/{id}",
		},
		{
			name: "query and fragment survive",
			in:   "https://svc:" + secret + "@api.example.com/v1?x=1#f",
			want: "https://svc:" + maskedSecret("url") + "@api.example.com/v1?x=1#f",
		},
		{
			name: "bare token userinfo without colon is masked",
			in:   "https://TOKEN" + secret + "@api.example.com/v1",
			want: "https://" + maskedSecret("url") + "@api.example.com/v1",
		},
		{
			name: "a scheme template still has an authority",
			in:   "{scheme}://svc:" + secret + "@api.example.com/v1",
			want: "{scheme}://svc:" + maskedSecret("url") + "@api.example.com/v1",
		},
		{
			name: "partial scheme template http{s} still masks password",
			in:   "http{s}://svc:" + secret + "@{host}/c",
			want: "http{s}://svc:" + maskedSecret("url") + "@{host}/c",
		},
		{
			name: "partial scheme template {proto}s still masks password",
			in:   "{proto}s://svc:" + secret + "@api.example.com/v1",
			want: "{proto}s://svc:" + maskedSecret("url") + "@api.example.com/v1",
		},
		{
			name: "a network-path reference still has an authority",
			in:   "//svc:" + secret + "@api.example.com/v1",
			want: "//svc:" + maskedSecret("url") + "@api.example.com/v1",
		},
		{
			name: "a network-path url with a scheme inside its query",
			in:   "//svc:" + secret + "@api.example.com/v1?next=https://other.example",
			want: "//svc:" + maskedSecret("url") + "@api.example.com/v1?next=https://other.example",
		},
		{
			name:       "a :// inside a query is not an authority",
			in:         "{base}/v1?next=https://svc:" + secret + "@other.example",
			want:       "{base}/v1?next=https://svc:" + secret + "@other.example",
			keepSecret: true,
		},
		{
			name: "no userinfo at all",
			in:   "https://api.example.com/v1",
			want: "https://api.example.com/v1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := maskURLUserinfoPassword(tc.in)
			if strings.Contains(got, secret) && !tc.keepSecret {
				t.Fatalf("maskURLUserinfoPassword(%q) = %q, still carries the password", tc.in, got)
			}
			if got != tc.want {
				t.Fatalf("maskURLUserinfoPassword(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestMaskURLQuerySecretsAndRoundTrip(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(map[string]any{
		"method": "GET",
		"url":    "https://api.example.com/v1/{id}?api_key=LITERAL_SECRET_99&token={token}&mode=fast#frag",
	})
	if err != nil {
		t.Fatal(err)
	}
	masked := maskToolExec(raw)
	out := string(masked)
	if strings.Contains(out, "LITERAL_SECRET_99") {
		t.Fatalf("maskToolExec leaked query secret: %s", out)
	}
	for _, keep := range []string{"/v1/{id}", "api_key=" + maskedSecret("url"), "token={token}", "mode=fast", "#frag"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("maskToolExec missing %q: %s", keep, out)
		}
	}

	// Echoing the masked query param back on the same URL restores the stored URL.
	restored, err := unmaskToolExec("http", raw, "http", masked)
	if err != nil {
		t.Fatalf("unmaskToolExec failed to restore unchanged masked query URL: %v", err)
	}
	if !strings.Contains(string(restored), "LITERAL_SECRET_99") {
		t.Fatalf("restored exec lost stored query secret: %s", restored)
	}

	// Changing recording proxy while keeping a masked query secret is refused.
	var changed map[string]any
	_ = json.Unmarshal(masked, &changed)
	changed["use_recording_proxy"] = true
	changedRaw, _ := json.Marshal(changed)
	if _, err := unmaskToolExec("http", raw, "http", changedRaw); err == nil {
		t.Fatal("changing use_recording_proxy while keeping a masked query secret was accepted")
	}

	// Parameterized authority with a literal query secret is also refused.
	if err := validateHTTPToolExec(map[string]any{"url": "https://{host}/v1?api_key=LITERAL_SECRET_99"}); err == nil {
		t.Fatal("parameterized authority with literal query secret was accepted")
	}
	// Parameterized authority with a query template placeholder stays allowed.
	if err := validateHTTPToolExec(map[string]any{"url": "https://{host}/v1?api_key={api_key}"}); err != nil {
		t.Fatalf("parameterized authority with query template placeholder refused: %v", err)
	}
}
