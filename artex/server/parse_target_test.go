package server

import (
	"strings"
	"testing"
	"time"
)

func TestParseTargetURLFollowedByPunctuation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		{"Assess http://juiceshop:3000, then report.", "http", "juiceshop", 3000},
		{"Assess http://juiceshop:3000.", "http", "juiceshop", 3000},
		{"Scope: http://juiceshop:3000; nothing else", "http", "juiceshop", 3000},
		{"The lab (http://juiceshop:3000) is ours", "http", "juiceshop", 3000},
		{"Test https://app.example.com:8080, only the API", "https", "app.example.com", 8080},
		{"Target is https://example.com.", "https", "example.com", 443},
		{"Start at https://example.com/login?next=/a, then pivot", "https", "example.com", 443},
		{"http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Assess http://juiceshop.", "http", "juiceshop", 80},
		{"Assess http://10.0.0.5.", "http", "10.0.0.5", 80},
		{"Assess http://juiceshop:3000。", "http", "juiceshop", 3000},
		{"Assess “http://juiceshop:3000”", "http", "juiceshop", 3000},
		{"See https://en.wikipedia.org/wiki/Foo_(bar).", "https", "en.wikipedia.org", 443},
		{"(https://en.wikipedia.org/wiki/Foo_(bar))", "https", "en.wikipedia.org", 443},
		{"http://[::1]", "http", "::1", 80},
		{"http://[::1]:8080", "http", "::1", 8080},
		{"Assess http://[fd00::10].", "http", "fd00::10", 80},
		{"[http://[::1]:8080]", "http", "::1", 8080},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = %q, %q, %d, %v; want %q, %q, %d, true",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
}

func TestGoalHostWithIPv4PrefixIsNotTheIP(t *testing.T) {
	t.Parallel()
	cases := []struct{ target, host, targetURL string }{
		{"10.0.0.1.nip.io:8080", "10.0.0.1.nip.io", "http://10.0.0.1.nip.io:8080"},
		// With one label after the address, a port or a path shows that it is a host.
		{"10.0.0.1.com:8080", "10.0.0.1.com", "http://10.0.0.1.com:8080"},
		{"10.0.0.1.com:8080/login", "10.0.0.1.com", "http://10.0.0.1.com:8080/login"},
		// An IP named after the host is not the target.
		{"10.0.0.1.nip.io:8080 and 10.0.0.2", "10.0.0.1.nip.io", "http://10.0.0.1.nip.io:8080"},
		// An IP in the path of that host is not the target.
		{"10.0.0.1.nip.io:8080/192.168.1.5", "10.0.0.1.nip.io", "http://10.0.0.1.nip.io:8080/192.168.1.5"},
		{"10.0.0.1.api.xn--p1ai:8080", "10.0.0.1.api.xn--p1ai", "http://10.0.0.1.api.xn--p1ai:8080"},
		{"10.0.0.1.api.XN--P1AI:8080", "10.0.0.1.api.xn--p1ai", "http://10.0.0.1.api.xn--p1ai:8080"},
	}
	for _, c := range cases {
		goal := "Audit " + c.target + " for SQL injection"
		if scheme, host, port, ok := parseTarget(goal); !ok || scheme != "http" || host != c.host || port != 8080 {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, %v); want (http, %s, 8080, true)", goal, scheme, host, port, ok, c.host)
		}
		if kind, value, u, ok := parseInitialGoalTarget(goal, nil, false); !ok || kind != "subdomain" || value != c.host || u != c.targetURL {
			t.Errorf("parseInitialGoalTarget(%q) = (%q, %q, %q, %v); want (subdomain, %s, %s, true)", goal, kind, value, u, ok, c.host, c.targetURL)
		}
	}
}

// A long dotted run must be scanned once, not once per IPv4 match in it. The
// linear scan takes milliseconds; the quadratic one takes far over the limit.
func TestGoalLongDottedRunIsLinear(t *testing.T) {
	host := strings.Repeat("1.1.1.1.", 32<<10) + "nip.io"
	start := time.Now()
	if _, got, port, ok := parseTarget(host + ":8080"); !ok || got != host || port != 8080 {
		t.Errorf("parseTarget: got a %d-byte host, port %d, %v; want the full %d-byte host on 8080", len(got), port, ok, len(host))
	}
	if kind, got, _, ok := parseInitialGoalTarget(host+":8080", nil, false); !ok || kind != "subdomain" || got != host {
		t.Errorf("parseInitialGoalTarget: got kind %q, a %d-byte host, %v; want the full %d-byte host", kind, len(got), ok, len(host))
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("parsing a %d-byte goal took %v", len(host), d)
	}
}

func TestGoalTargetIPv4Controls(t *testing.T) {
	t.Parallel()
	cases := []struct {
		text      string
		scheme    string
		host      string
		port      int
		kind      string
		targetURL string
	}{
		{"Audit 10.0.0.1 for SQL injection", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.1:8080 for SQL injection", "http", "10.0.0.1", 8080, "ip", "http://10.0.0.1:8080"},
		{"Audit 10.0.0.1.", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit http://10.0.0.1/ for XSS", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1/"},
		{"Scan 10.0.0.1-10.0.0.20", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Scan 10.0.0.1-20", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Scan 10.0.0.1:8080-8090", "http", "10.0.0.1", 8080, "ip", "http://10.0.0.1:8080"},
		{"Audit 10.0.0.1.Then report", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Read 10.0.0.1.md", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.2 and 10.0.0.1.nip.io", "http", "10.0.0.2", 80, "ip", "http://10.0.0.2"},
		{"Audit 10.0.0.1.foo.notatld and 10.0.0.2", "http", "10.0.0.2", 80, "ip", "http://10.0.0.2"},
		{"Audit 10.0.0.1.foo.notatld and 10.0.0.2:8080 and example.com:9090", "http", "10.0.0.2", 8080, "ip", "http://10.0.0.2:8080"},
		// A match that ends inside a longer name is not a host.
		{"Audit 10.0.0.1.foo.com1", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.1.foo.com-2", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.1.foo.com.c0m", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Mail bob@10.0.0.1.nip.io about 10.0.0.2", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		// An invalid IP does not hide the domain after it.
		{"Audit 10.0.0.1.foo.notatld and 999.999.999.999 and example.com", "https", "example.com", 443, "subdomain", "https://example.com"},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, %v); want (%q, %q, %d, true)",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
		kind, value, u, ok := parseInitialGoalTarget(c.text, nil, false)
		if !ok || kind != c.kind || value != c.host || u != c.targetURL {
			t.Errorf("parseInitialGoalTarget(%q) = (%q, %q, %q, %v); want (%q, %q, %q, true)",
				c.text, kind, value, u, ok, c.kind, c.host, c.targetURL)
		}
	}
}

func TestParseTargetSkipsAndroidPackagesAndKeepsWebDomains(t *testing.T) {
	t.Parallel()
	nonWebCases := []string{
		"Assess Android APK oversecured.ovaa for security vulnerabilities",
		"Audit b3nac.injuredandroid on emulator-5554",
		"Pentest jakhar.aseem.diva Android application",
		"Analyze com.insecureshop APK in /workspace/insecureshop.apk",
		"Analyze /workspace/ovaa.apk for hardcoded secrets",
		"Inspect package com.example.shop for exported activities",
		"Test Android app com.example.app deep links",
		"Check android:com.example.bank and content://com.example.bank.provider/users",
		"Launch oversecured.ovaa/.activities.WebViewActivity",
		"Inspect intent oversecured://ovaa.app/open",
	}
	for _, text := range nonWebCases {
		if scheme, host, port, ok := parseTarget(text); ok {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, true); want ok=false", text, scheme, host, port)
		}
	}

	webCases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		{"Assess example.com for vulnerabilities", "https", "example.com", 443},
		{"Audit api.target.io endpoints", "https", "api.target.io", 443},
		{"Assess demo.github.io static site", "https", "demo.github.io", 443},
		{"Test http://app.local:8080/login", "http", "app.local", 8080},
		{"Test http://ctf.local/flag", "http", "ctf.local", 80},
		{"Test ctf.local challenges", "https", "ctf.local", 443},
		{"Test app.local:8080 directly", "http", "app.local", 8080},
		{"Assess Android app oversecured.ovaa against backend api.target.io", "https", "api.target.io", 443},
		{"Assess com.insecureshop with API https://shop.example.com/api", "https", "shop.example.com", 443},
	}
	for _, c := range webCases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, %v); want (%q, %q, %d, true)",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
}

func TestParseTargetForTaskRespectsAppScopeAndAndroidProfile(t *testing.T) {
	t.Parallel()
	// Even when a package ID ends in a real ICANN gTLD (.shop, .app, .bank),
	// matching an app scope or running under android_apk must never seed it as
	// a web service/domain asset.
	appScopes := map[string]bool{
		"com.example.shop": true,
		"acme.mobile.app":  true,
	}
	for _, text := range []string{
		"Assess com.example.shop",
		"Assess acme.mobile.app",
		"Test oversecured.ovaa and com.insecureshop",
	} {
		if scheme, host, port, ok := parseTargetForTask(text, appScopes, false); ok {
			t.Errorf("parseTargetForTask(%q, appScopes, false) = (%q, %q, %d, true); want ok=false", text, scheme, host, port)
		}
	}

	// Under android_apk profile (before app scopes may even be inserted), bare
	// reverse-DNS packages like com.example.shop are skipped, while explicit
	// backend URLs or real web domains are still parsed.
	if scheme, host, port, ok := parseTargetForTask("Assess com.example.shop", nil, true); ok {
		t.Errorf("parseTargetForTask android_apk(%q) = (%q, %q, %d, true); want ok=false", "Assess com.example.shop", scheme, host, port)
	}
	if scheme, host, port, ok := parseTargetForTask("Assess com.example.shop backend https://api.example.com", appScopes, true); !ok || scheme != "https" || host != "api.example.com" || port != 443 {
		t.Errorf("parseTargetForTask explicit backend = (%q, %q, %d, %v); want (https, api.example.com, 443, true)", scheme, host, port, ok)
	}
	if scheme, host, port, ok := parseTargetForTask("Assess com.example.shop backend api.target.io", appScopes, true); !ok || scheme != "https" || host != "api.target.io" || port != 443 {
		t.Errorf("parseTargetForTask bare backend = (%q, %q, %d, %v); want (https, api.target.io, 443, true)", scheme, host, port, ok)
	}
}
