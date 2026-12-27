package apidocs

// Finding the documents behind an address. It may be the document itself, the
// page that shows it (Swagger UI, ReDoc, RapiDoc, Scalar, Stoplight) or the
// list of documents that such a page loads.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	maxDocBytes = 16 << 20 // swagger docs can be large
	maxSpecs    = 20       // of one page
	maxScripts  = 6        // of one page, read for the address of the document
	maxRefs     = 90       // addresses tried for one page
)

// specScrapeRes pull the machine-readable spec URL out of a rendered docs UI.
// swagger-ui init: url: "/v2/api-docs" · configUrl: ... · redoc/rapidoc:
// spec-url="..." · scalar: data-url="..." · plus a generic quoted-path catch.
var specScrapeRes = []*regexp.Regexp{
	regexp.MustCompile("(?i)\\burl[\"']?\\s*[:=]\\s*[\"'`]([^\"'`\\s]+\\.(?:json|ya?ml)(?:\\?[^\"'`\\s]*)?)[\"'`]"),
	// spec endpoints frequently have no extension (e.g. /v3/api-docs) — accept
	// url: values that name a spec by keyword
	regexp.MustCompile("(?i)\\burl[\"']?\\s*[:=]\\s*[\"'`]([^\"'`\\s]*(?:api-docs|openapi|swagger|spec)[^\"'`\\s]*)[\"'`]"),
	regexp.MustCompile(`(?i)\b(?:spec-url|specUrl|apiDescriptionUrl)["']?\s*[:=]\s*["']([^"'\s]+)["']`),
	regexp.MustCompile(`(?i)\bdata-url\s*=\s*["']([^"'\s]+)["']`),
	regexp.MustCompile(`(?i)\bconfigUrl["']?\s*[:=]\s*["']([^"'\s]+)["']`),
	regexp.MustCompile(`(?i)\bRedoc\.init\(\s*["']([^"'\s]+)["']`),
	regexp.MustCompile(`(?i)["']([^"'\s]*(?:api-docs|openapi|swagger)[^"'\s]*\.(?:json|ya?ml))["']`),
}

var (
	urlsListRe  = regexp.MustCompile(`(?is)\burls["']?\s*:\s*\[(.*?)\]`)
	urlEntryRe  = regexp.MustCompile(`(?i)\burl["']?\s*:\s*["']([^"'\s]+)["']`)
	scriptRe    = regexp.MustCompile(`(?i)<script[^>]+\bsrc\s*=\s*["']?([^"'\s>]+)`)
	libraryRe   = regexp.MustCompile(`(?i)(bundle|preset|jquery|react|vendor|polyfill|chunk|runtime|redoc|rapidoc|\.min\.js)`)
	embeddedRe  = regexp.MustCompile(`(?i)(?:\b(?:swaggerDoc|spec|data|content|apiDescriptionDocument)["']?\s*[:=]\s*|<script[^>]*>\s*)\{`)
	jsUnescaper = strings.NewReplacer(`\"`, `"`, `\u0022`, `"`, `\/`, `/`, `\u002F`, `/`, `\u002f`, `/`, `&quot;`, `"`, `&amp;`, `&`)
)

// specProbePaths are the conventional spec locations, tried against the origin
// and against the doc page's own directory (FastAPI /docs → /openapi.json).
var specProbePaths = []string{
	"/v3/api-docs", "/v2/api-docs", "/api-docs", "/swagger.json", "/openapi.json",
	"/swagger/v1/swagger.json", "/api/swagger.json", "/api/openapi.json",
	"/api/v3/api-docs", "/api-docs/swagger.json", "/openapi.yaml", "/swagger.yaml",
	"/swagger-resources", "/v3/api-docs/swagger-config",
}

// source is a document and the address it came from.
type source struct {
	URL string
	Doc *apiDoc
}

// resolveRef absolutizes a scraped spec reference against the doc page URL.
func resolveRef(pageURL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "#") {
		return ""
	}
	b, err := url.Parse(pageURL)
	if err != nil {
		return ""
	}
	r, err := b.Parse(ref)
	if err != nil || r.Scheme != "http" && r.Scheme != "https" {
		return ""
	}
	r.Fragment = ""
	return r.String()
}

// refsIn returns the addresses of documents that a page or a script names.
func refsIn(text string) []string {
	text = jsUnescaper.Replace(text)
	var out []string
	for _, list := range urlsListRe.FindAllStringSubmatch(text, 3) {
		for _, m := range urlEntryRe.FindAllStringSubmatch(list[1], maxSpecs) {
			out = append(out, m[1])
		}
	}
	for _, re := range specScrapeRes {
		for _, m := range re.FindAllStringSubmatch(text, 5) {
			out = append(out, m[1])
		}
	}
	return out
}

// listed returns the addresses in a Swagger UI configuration or in the list
// that springfox serves at /swagger-resources.
func listed(body []byte) []string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	var out []string
	add := func(v any) {
		m, _ := v.(map[string]any)
		for _, k := range []string{"url", "location"} {
			if u := textOf(m[k]); u != "" {
				out = append(out, u)
				return
			}
		}
	}
	switch x := v.(type) {
	case map[string]any:
		list, _ := x["urls"].([]any)
		for _, e := range list {
			add(e)
		}
		add(x)
	case []any:
		for _, e := range x {
			add(e)
		}
	}
	return out
}

// embedded returns the first document that stands in a page or script itself.
func embedded(text string) map[string]any {
	for _, at := range embeddedRe.FindAllStringIndex(text, 20) {
		var m map[string]any
		dec := json.NewDecoder(strings.NewReader(text[at[1]-1:]))
		dec.UseNumber()
		if dec.Decode(&m) != nil {
			continue
		}
		for _, k := range []string{"", "data", "spec"} {
			root := m
			if k != "" {
				root, _ = m[k].(map[string]any)
			}
			if paths, _ := root["paths"].(map[string]any); len(paths) > 0 {
				return root
			}
		}
	}
	return nil
}

// discover returns the documents behind an address.
func (a *auditor) discover(ctx context.Context, address string) ([]source, error) {
	page, err := a.read(ctx, address)
	if err != nil {
		return nil, err
	}
	if page.status != http.StatusOK {
		return nil, fmt.Errorf("it answers with status %d", page.status)
	}
	root, _ := parseTree(page.body)
	if root["paths"] != nil || root["swaggerVersion"] != nil {
		doc, err := readSpec(root, page.url)
		if err != nil {
			return nil, err
		}
		return []source{{page.url, doc}}, nil
	}

	var out []source
	tried := map[string]bool{page.url: true}
	// follow reads one address: a document, or a list of them.
	var follow func(u string, depth int) bool
	follow = func(u string, depth int) bool {
		if u == "" || tried[u] || len(tried) > maxRefs || len(out) >= maxSpecs || ctx.Err() != nil {
			return false
		}
		tried[u] = true
		got, err := a.read(ctx, u)
		if err != nil || got.status != http.StatusOK {
			return false
		}
		if root, err := parseTree(got.body); err == nil && root["paths"] != nil {
			doc, err := readSpec(root, got.url)
			if err == nil {
				out = append(out, source{got.url, doc})
			}
			return err == nil
		}
		found := false
		if depth < 2 {
			for _, ref := range listed(got.body) {
				ok := follow(resolveRef(got.url, ref), depth+1)
				if !ok && strings.HasPrefix(ref, "/") { // springfox leaves out its context path
					ok = follow(resolveRef(got.url, "."+ref), depth+1)
				}
				found = ok || found
			}
		}
		return found
	}
	at, err := url.Parse(page.url)
	if err != nil {
		return nil, err
	}
	// The folder of the page, the one above it, and the top.
	folder := path.Dir(at.EscapedPath() + "x")
	var places []string
	for _, p := range []string{folder, path.Dir(folder), "/"} {
		if p = strings.TrimRight(at.Scheme+"://"+at.Host+p, "/"); !slices.Contains(places, p) {
			places = append(places, p)
		}
	}
	try := func(from, ref string) {
		if follow(resolveRef(from, ref), 0) || !strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "//") {
			return
		}
		// A page behind a context path often leaves that out of the addresses it names.
		for _, p := range places {
			if follow(p+ref, 0) {
				return
			}
		}
	}

	for _, ref := range listed(page.body) {
		try(page.url, ref)
	}
	given := at.Query()
	if from, err := url.Parse(address); err == nil {
		given = from.Query()
	}
	for _, k := range []string{"url", "configUrl", "spec", "specUrl"} {
		if v := given.Get(k); v != "" {
			try(page.url, v)
		}
	}
	text := string(page.body)
	texts := []string{text}
	for _, m := range scriptRe.FindAllStringSubmatch(text, 40) {
		u := resolveRef(page.url, jsUnescaper.Replace(m[1]))
		if u == "" || len(texts) > maxScripts || ctx.Err() != nil || libraryRe.MatchString(path.Base(m[1])) || !sameHost(u, at.Hostname()) {
			continue
		}
		if js, err := a.read(ctx, u); err == nil && js.status == http.StatusOK {
			texts = append(texts, string(js.body))
		}
	}
	for _, t := range texts {
		if root := embedded(t); root != nil && len(out) == 0 {
			if doc, err := readSpec(root, page.url); err == nil {
				out = append(out, source{page.url, doc})
			}
		}
		for _, ref := range refsIn(t) {
			try(page.url, ref)
		}
	}
	// What a page names may be the example that Swagger UI comes with.
	for _, src := range out {
		if _, err := a.base(src.URL, src.Doc.Servers); err == nil {
			return out, nil
		}
	}
	for _, rel := range specProbePaths {
		for _, p := range places {
			if follow(p+rel, 0) {
				return out, nil
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(out) > 0 {
		return out, nil
	}
	if len(root) > 0 {
		return nil, errors.New("it is not a Swagger or OpenAPI document: it lists no paths")
	}
	return nil, errors.New("no Swagger or OpenAPI document was found behind this page")
}
