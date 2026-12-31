package server

import (
	"slices"
	"strings"
	"testing"
)

func TestScanFingerprintLinksAlternateHost(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		rootHost string
		body     string
		wantHost string
		wantLink string
	}{
		{
			name:     "cdn_script",
			rootHost: "edge.example.com",
			body:     `<script src="https://cdn.jsdelivr.net/x.js"></script>`,
			wantLink: "https://cdn.jsdelivr.net/x.js",
		},
		{
			name:     "svg_xmlns",
			rootHost: "edge.example.com",
			body:     `<svg xmlns="http://www.w3.org/2000/svg"></svg>`,
			wantLink: "http://www.w3.org/2000/svg",
		},
		{
			name:     "sibling_host_in_href_after_cdn",
			rootHost: "edge.example.com",
			body:     `<script src="https://cdn.jsdelivr.net/x.js"></script><a href="https://console.example.com/">Console</a>`,
			wantHost: "console.example.com",
			wantLink: "https://console.example.com/",
		},
		{
			name:     "sibling_host_in_json_body",
			rootHost: "edge.example.com",
			body:     `{"docs":"https://docs.vendor.test/","console":"https://console.example.com/login"}`,
			wantHost: "console.example.com",
			wantLink: "https://console.example.com/login",
		},
		{
			name:     "apex_of_the_target",
			rootHost: "edge.example.com",
			body:     `<a href="https://example.com/">Home</a>`,
			wantHost: "example.com",
			wantLink: "https://example.com/",
		},
		{
			name:     "public_suffix_siblings_cctld",
			rootHost: "a.co.uk",
			body:     `<a href="https://b.co.uk/">Other</a>`,
			wantLink: "https://b.co.uk/",
		},
		{
			name:     "public_suffix_siblings_private",
			rootHost: "a.github.io",
			body:     `{"url":"https://b.github.io/"}`,
			wantLink: "https://b.github.io/",
		},
		{
			name:     "ip_target",
			rootHost: "10.0.0.1",
			body:     `<a href="http://10.0.0.2/">Peer</a><a href="https://console.example.com/">Console</a>`,
			wantLink: "http://10.0.0.2/",
		},
		{
			name:     "single_label_target",
			rootHost: "localhost",
			body:     `<a href="http://app.localhost/">App</a>`,
			wantLink: "http://app.localhost/",
		},
		{
			name:     "canonical_link_wins_across_domains",
			rootHost: "edge.example.com",
			body:     `<a href="https://console.example.com/">Console</a><link rel="canonical" href="https://main.example.test/app">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/app",
		},
		{
			name:     "canonical_link_with_href_first",
			rootHost: "edge.example.com",
			body:     `<link href="https://main.example.test/app" rel="canonical">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/app",
		},
		{
			name:     "canonical_link_in_a_comment",
			rootHost: "edge.example.com",
			body:     `<a href="https://console.example.com/">Console</a><!-- <link href="https://main.example.test/" rel="canonical"> -->`,
			wantHost: "console.example.com",
			wantLink: "https://console.example.com/",
		},
		{
			name:     "canonical_link_with_spaces_around_equals",
			rootHost: "edge.example.com",
			body:     `<link rel = "canonical" href = "https://main.example.test/">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_without_quotes",
			rootHost: "edge.example.com",
			body:     `<link href=https://main.example.test/ rel=canonical>`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_after_a_self_closing_svg_title",
			rootHost: "edge.example.com",
			body:     `<svg><title/></svg><link rel="canonical" href="https://main.example.test/">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_in_a_script",
			rootHost: "edge.example.com",
			body:     `<script>var s = '<link rel="canonical" href="https://main.example.test/">'</script>`,
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_in_svg",
			rootHost: "edge.example.com",
			body:     `<svg><link rel="canonical" href="https://main.example.test/"></svg>`,
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_in_a_template",
			rootHost: "edge.example.com",
			body:     `<template><link rel="canonical" href="https://main.example.test/"></template>`,
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_after_svg_and_template",
			rootHost: "edge.example.com",
			body:     `<svg><style/><g/></svg><svg/><template><p></p></template><link rel="canonical" href="https://main.example.test/">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_before_deep_markup",
			rootHost: "edge.example.com",
			body:     `<head><link rel="canonical" href="https://main.example.test/"></head><body>` + strings.Repeat("<div>", 600),
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_after_svg_cdata",
			rootHost: "edge.example.com",
			body:     `<svg><desc><![CDATA[ > </desc></svg><link rel="canonical" href="https://fake.example.test/"> ]]></desc></svg><link rel="canonical" href="https://main.example.test/">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_after_an_unclosed_svg",
			rootHost: "edge.example.com",
			body:     `<svg><p></p><link rel="canonical" href="https://main.example.test/">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_after_a_script_in_foreign_object",
			rootHost: "edge.example.com",
			body:     `<svg><foreignObject><script>'<link rel="canonical" href="https://fake.example.test/">'</script></foreignObject></svg><link rel="canonical" href="https://main.example.test/">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_before_deep_markup_without_body_tag",
			rootHost: "edge.example.com",
			body:     `<link rel="canonical" href="https://main.example.test/">` + strings.Repeat("<div>", 600),
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_after_a_commented_body_tag_in_a_deep_page",
			rootHost: "edge.example.com",
			body:     `<!-- <body> --><link rel="canonical" href="https://main.example.test/"><body>` + strings.Repeat("<div>", 600),
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_at_the_end_of_a_deep_page",
			rootHost: "edge.example.com",
			body:     strings.Repeat("<div>", 600) + `<!-- <link rel="canonical" href="https://fake.example.test/"> --><template><link rel="canonical" href="https://fake.example.test/"></template><svg><title/><link rel="canonical" href="https://fake.example.test/"></svg><link rel="canonical" href="https://main.example.test/">` + strings.Repeat("</div>", 600),
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "canonical_link_in_a_self_closing_template",
			rootHost: "edge.example.com",
			body:     `<template/><link rel="canonical" href="https://fake.example.test/"></template><link rel="canonical" href="https://main.example.test/">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "stray_end_template_in_svg",
			rootHost: "edge.example.com",
			body:     `<svg></template><link rel="canonical" href="https://fake.example.test/"></svg><link rel="canonical" href="https://main.example.test/">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "paragraph_in_foreign_object",
			rootHost: "edge.example.com",
			body:     `<svg><foreignObject><p></p></foreignObject><link rel="canonical" href="https://fake.example.test/"></svg><link rel="canonical" href="https://main.example.test/">`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
		{
			name:     "links_in_a_comment",
			rootHost: "edge.example.com",
			body:     `<!-- <a href="https://console.example.com/">x</a> https://api.example.com/ -->`,
			wantLink: "https://console.example.com/",
		},
		{
			name:     "links_in_script_text",
			rootHost: "edge.example.com",
			body:     `<script>var a = "https://api.example.com/", b = '<a href="https://console.example.com/">'</script>`,
			wantLink: "https://api.example.com/",
		},
		{
			name:     "script_source_on_a_sibling_host",
			rootHost: "edge.example.com",
			body:     `<script src="https://static.example.com/app.js"></script>`,
			wantHost: "static.example.com",
			wantLink: "https://static.example.com/app.js",
		},
		{
			name:     "target_host_with_a_final_dot",
			rootHost: "edge.example.com",
			body:     `<a href="https://edge.example.com./">Home</a>`,
			wantLink: "https://edge.example.com./",
		},
		{
			name:     "final_dot_in_the_target",
			rootHost: "edge.example.com.",
			body:     `<a href="https://edge.example.com/">Home</a>`,
			wantLink: "https://edge.example.com/",
		},
		{
			name:     "canonical_among_rel_values",
			rootHost: "edge.example.com",
			body:     `<LINK REL="shortlink Canonical" HREF="https://main.example.test/" />`,
			wantHost: "main.example.test",
			wantLink: "https://main.example.test/",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			links, host := scanFingerprintLinks(tc.body, tc.rootHost, "")
			if host != tc.wantHost {
				t.Errorf("alternate host = %q, want %q", host, tc.wantHost)
			}
			if !slices.Contains(links, tc.wantLink) {
				t.Errorf("links = %q, want %q recorded", links, tc.wantLink)
			}
			// A page too deep for the parser must give the same host.
			if _, deep := scanFingerprintLinks(strings.Repeat("<div>", 600)+tc.body, tc.rootHost, ""); deep != tc.wantHost {
				t.Errorf("alternate host of the deep page = %q, want %q", deep, tc.wantHost)
			}
		})
	}
}
