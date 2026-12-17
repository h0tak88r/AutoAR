package cspgadget

// What a page and its first-party JavaScript load: Mermaid (the stored-diagram
// sink), the data-attribute "click-to-script" libraries, and framework script
// gadgets.
//
// Sources:
//   - jquery-ujs: a clicked button[data-remote] sends $.ajax to its data-url
//     with dataType = data-type (rails/jquery-ujs src/rails.js,
//     buttonClickSelector and handleRemote), and jQuery's "script" transport
//     loads a crossDomain request by inserting <script src> (jQuery 3.7.1,
//     jQuery.ajaxTransport("script")). This is the gadget HackerOne report
//     4266784 used.
//   - rails-ujs: the same data-remote attributes (@rails/ujs 7.1.3), but it
//     fetches with XHR and runs a script response as inline script carrying
//     the page's meta[name=csp-nonce] nonce, so the report's path does not
//     apply as is.
//   - Framework gadgets and the CSP configurations each one bypasses: the
//     "Script gadgets" research by Lekies, Kotowicz and Vela Nava (Black Hat
//     USA 2017, ACM CCS 2017), table in
//     https://github.com/google/security-research-pocs/blob/master/script-gadgets/bypasses.md

import (
	"bytes"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

// Bypass names the CSP configurations a script-gadgets table column covers.
const (
	ModeAllowlist     = "allowlist"
	ModeNonce         = "nonce"
	ModeUnsafeEval    = "unsafe-eval"
	ModeStrictDynamic = "strict-dynamic"
)

// libSig recognizes a library from a script URL or from script text.
type libSig struct {
	Name     string
	URLRe    *regexp.Regexp
	BodyRe   *regexp.Regexp
	Bypasses []string // framework gadgets: the bypasses.md columns marked as bypassed
	Tested   string   // version the research tested
}

var (
	mermaidSig = libSig{Name: "mermaid",
		URLRe:  regexp.MustCompile(`(?i)mermaid`),
		BodyRe: regexp.MustCompile(`mermaidAPI|\bmermaid\.(initialize|run|init|render|contentLoaded|parse)\s*\(`)}
	// mermaidMention is a weak sign: the word in first-party JS, as a lazily
	// imported chunk or a renderer option. It is not proof Mermaid renders.
	mermaidMentionRe = regexp.MustCompile(`(?i)["'/@]mermaid["'@/.]`)

	jqueryUJSSig = libSig{Name: "jquery-ujs",
		URLRe:  regexp.MustCompile(`(?i)jquery[_.-]?ujs`),
		BodyRe: regexp.MustCompile(`jquery-ujs has already been loaded`)}
	railsUJSSig = libSig{Name: "rails-ujs",
		URLRe:  regexp.MustCompile(`(?i)rails[_.-]ujs|@rails/ujs`),
		BodyRe: regexp.MustCompile(`rails-ujs has already been loaded`)}
	jquerySig = libSig{Name: "jquery",
		URLRe:  regexp.MustCompile(`(?i)(^|[/._-])jquery([.-]\d[\w.]*)?(\.slim)?(\.min)?\.js|/jquery@\d|/jquery/\d`),
		BodyRe: regexp.MustCompile(`jQuery (JavaScript Library )?v\d+\.\d+|\bjquery:\s*"\d+\.\d+`)}

	// frameworkSigs: libraries the script-gadgets table marks for at least
	// one CSP column. Bypasses lists exactly the columns marked there.
	frameworkSigs = []libSig{
		{Name: "angularjs", Tested: "1.6.1",
			URLRe:    regexp.MustCompile(`(?i)/angular(\.min)?\.js|angularjs/1\.|/angular@1\.|angular\.js/1\.`),
			BodyRe:   regexp.MustCompile(`AngularJS v1\.\d|@license AngularJS v1`),
			Bypasses: []string{ModeAllowlist, ModeNonce, ModeUnsafeEval, ModeStrictDynamic}},
		{Name: "aurelia", Tested: "2017-03-21",
			URLRe:    regexp.MustCompile(`(?i)aurelia`),
			BodyRe:   regexp.MustCompile(`aurelia-bootstrapper|aurelia-framework`),
			Bypasses: []string{ModeAllowlist, ModeNonce, ModeUnsafeEval, ModeStrictDynamic}},
		{Name: "polymer", Tested: "1.7.1",
			URLRe:    regexp.MustCompile(`(?i)/polymer(-mini|-micro)?(\.min)?\.(js|html)`),
			BodyRe:   regexp.MustCompile(`Polymer\.version\s*=\s*["']1\.`),
			Bypasses: []string{ModeAllowlist, ModeNonce, ModeUnsafeEval, ModeStrictDynamic}},
		{Name: "ractive", Tested: "0.8.1",
			URLRe:    regexp.MustCompile(`(?i)/ractive(\.runtime)?(\.min)?\.js|/ractive@`),
			BodyRe:   regexp.MustCompile(`Ractive\.js v\d|Ractive\.VERSION`),
			Bypasses: []string{ModeNonce, ModeUnsafeEval, ModeStrictDynamic}},
		{Name: "vue", Tested: "2.3.0",
			URLRe:    regexp.MustCompile(`(?i)/vue(@[\d.]+)?(/dist/vue)?(\.global|\.runtime)?(\.prod)?(\.min)?\.js`),
			BodyRe:   regexp.MustCompile(`\* Vue\.js v\d`),
			Bypasses: []string{ModeUnsafeEval, ModeStrictDynamic}},
		{Name: "knockout", Tested: "3.4.1",
			URLRe:    regexp.MustCompile(`(?i)knockout`),
			BodyRe:   regexp.MustCompile(`Knockout JavaScript library v\d`),
			Bypasses: []string{ModeUnsafeEval}},
		{Name: "jquery-mobile", Tested: "1.4.5",
			URLRe:    regexp.MustCompile(`(?i)jquery\.mobile`),
			BodyRe:   regexp.MustCompile(`jQuery Mobile v?\d`),
			Bypasses: []string{ModeUnsafeEval, ModeStrictDynamic}},
		{Name: "jquery-ui", Tested: "1.12.1",
			URLRe:    regexp.MustCompile(`(?i)jquery-ui|jqueryui`),
			BodyRe:   regexp.MustCompile(`jQuery UI - v\d`),
			Bypasses: []string{ModeStrictDynamic}},
		{Name: "bootstrap3", Tested: "3.3.7",
			URLRe:    regexp.MustCompile(`(?i)bootstrap/3\.|bootstrap@3`),
			BodyRe:   regexp.MustCompile(`Bootstrap v3\.\d`),
			Bypasses: []string{ModeStrictDynamic}},
		{Name: "requirejs", Tested: "2.3.2",
			URLRe:    regexp.MustCompile(`(?i)/require(\.min)?\.js|/requirejs@`),
			BodyRe:   regexp.MustCompile(`RequireJS \d+\.\d+`),
			Bypasses: []string{ModeStrictDynamic}},
		{Name: "jquery", Tested: "3.1.1",
			URLRe:    jquerySig.URLRe,
			BodyRe:   jquerySig.BodyRe,
			Bypasses: []string{ModeStrictDynamic}},
	}
)

// pageInfo is what one HTML page tells about a host.
type pageInfo struct {
	URL         string
	Status      int
	MetaCSP     []string
	ScriptSrcs  []string // absolute URLs
	InlineJS    string   // capped
	Links       []string // same-host page links, absolute
	MermaidHTML []string // markup evidence: class="mermaid", rendered SVG
	DataRemote  bool     // an element with data-remote
	CSPNonceTag bool     // <meta name="csp-nonce"> (rails-ujs reads it)
	NgApp       bool     // an ng-app attribute (AngularJS bootstraps there)
}

const maxInlineJS = 512 << 10

var skipLinkRe = regexp.MustCompile(`(?i)(log-?out|sign-?out|delete|remove|destroy|unsubscribe|\.(png|jpe?g|gif|svg|ico|css|js|mjs|map|pdf|zip|gz|woff2?|ttf|eot|mp4|mp3|webp|avif)$)`)

// parsePage tokenizes HTML and extracts what the scan needs.
func parsePage(base *url.URL, body []byte) pageInfo {
	pi := pageInfo{URL: base.String()}
	z := html.NewTokenizer(bytes.NewReader(body))
	var inScript bool
	var inline strings.Builder
	seenLink := map[string]bool{}
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			pi.InlineJS = inline.String()
			return pi
		case html.TextToken:
			if inScript && inline.Len() < maxInlineJS {
				inline.Write(z.Text())
				inline.WriteByte('\n')
			}
		case html.EndTagToken:
			if name, _ := z.TagName(); string(name) == "script" {
				inScript = false
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			attrs := map[string]string{}
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				key := strings.ToLower(string(k))
				if _, dup := attrs[key]; !dup {
					attrs[key] = string(v)
				}
			}
			if _, ok := attrs["data-remote"]; ok {
				pi.DataRemote = true
			}
			if _, ok := attrs["ng-app"]; ok {
				pi.NgApp = true
			}
			if hasClass(attrs["class"], "mermaid") {
				pi.MermaidHTML = appendCap(pi.MermaidHTML, `<`+tag+` class="`+attrs["class"]+`">`)
			}
			switch tag {
			case "script":
				if tt == html.StartTagToken {
					inScript = true
				}
				if src := strings.TrimSpace(attrs["src"]); src != "" {
					if u, err := base.Parse(src); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
						pi.ScriptSrcs = append(pi.ScriptSrcs, u.String())
						inScript = false
					}
				}
			case "meta":
				if strings.EqualFold(attrs["http-equiv"], "content-security-policy") && attrs["content"] != "" {
					pi.MetaCSP = append(pi.MetaCSP, attrs["content"])
				}
				if strings.EqualFold(attrs["name"], "csp-nonce") {
					pi.CSPNonceTag = true
				}
			case "svg":
				role := attrs["aria-roledescription"]
				if strings.HasPrefix(strings.ToLower(attrs["id"]), "mermaid") {
					pi.MermaidHTML = appendCap(pi.MermaidHTML, `<svg id="`+attrs["id"]+`" aria-roledescription="`+role+`">`)
				}
			case "a":
				href := strings.TrimSpace(attrs["href"])
				if href == "" || strings.HasPrefix(href, "#") {
					break
				}
				u, err := base.Parse(href)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !strings.EqualFold(u.Host, base.Host) {
					break
				}
				u.Fragment = ""
				if skipLinkRe.MatchString(u.Path) || skipLinkRe.MatchString(u.RawQuery) {
					break
				}
				key := u.Path
				if key == "" || key == "/" || key == base.Path || seenLink[key] {
					break
				}
				seenLink[key] = true
				pi.Links = append(pi.Links, u.String())
			}
		}
	}
}

func hasClass(class, want string) bool {
	for _, c := range strings.Fields(class) {
		if strings.EqualFold(c, want) {
			return true
		}
	}
	return false
}

func appendCap(list []string, s string) []string {
	if len(s) > 200 {
		s = s[:200]
	}
	for _, x := range list {
		if x == s {
			return list
		}
	}
	if len(list) >= 5 {
		return list
	}
	return append(list, s)
}

// Evidence is one library sighting: where it was seen and how.
type Evidence struct {
	Name  string   `json:"name"`
	Where []string `json:"where"` // "script <url>", "js <url>: <match>", "html <page>: <markup>"
}

// libHits collects sightings per library name, capped per library.
type libHits map[string][]string

func (h libHits) add(name, where string) {
	if len(where) > 300 {
		where = where[:300]
	}
	for _, w := range h[name] {
		if w == where {
			return
		}
	}
	if len(h[name]) < 6 {
		h[name] = append(h[name], where)
	}
}

func (h libHits) has(name string) bool { return len(h[name]) > 0 }

func (h libHits) evidence(name string) []string { return h[name] }

// allSigs are the libraries matched against script URLs and script text.
func allSigs() []libSig {
	sigs := []libSig{mermaidSig, jqueryUJSSig, railsUJSSig}
	return append(sigs, frameworkSigs...)
}

// matchScriptURL records the libraries a script URL names.
func matchScriptURL(h libHits, src string) {
	u, err := url.Parse(src)
	if err != nil {
		return
	}
	p := u.Host + u.EscapedPath()
	for _, s := range allSigs() {
		if s.URLRe != nil && s.URLRe.MatchString(p) {
			h.add(s.Name, "script "+src)
		}
	}
}

// matchScriptBody records the libraries found in script text.
func matchScriptBody(h libHits, where string, body []byte) {
	for _, s := range allSigs() {
		if s.BodyRe == nil {
			continue
		}
		if m := s.BodyRe.Find(body); m != nil {
			h.add(s.Name, where+": "+string(m))
		}
	}
	if !h.has(mermaidSig.Name) {
		if m := mermaidMentionRe.Find(body); m != nil {
			h.add("mermaid-mention", where+": "+string(m))
		}
	}
}

// matchPageMarkup records markup-level sightings.
func matchPageMarkup(h libHits, pi pageInfo) {
	for _, m := range pi.MermaidHTML {
		h.add(mermaidSig.Name, "html "+pi.URL+": "+m)
	}
	if pi.DataRemote {
		h.add("data-remote", "html "+pi.URL+": element with data-remote")
	}
	if pi.NgApp {
		h.add("angularjs-ng-app", "html "+pi.URL+": ng-app attribute")
	}
}
