package traffic

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

func scriptLeads(tmpl, mime, text string) []PassiveSignal {
	var out []PassiveSignal
	detectScriptLeads("e-1", "GET", tmpl, 200, mime, text, func(s PassiveSignal) { out = append(out, cleanPassiveSignal(s)) })
	return out
}

func jsLeads(text string) []PassiveSignal {
	return scriptLeads("/static/app.js", "application/javascript", text)
}

const (
	nextManifest = `self.__BUILD_MANIFEST=function(s,a){return{__rewrites:{beforeFiles:[],afterFiles:[],fallback:[]},"/":[s,"static/chunks/pages/index-0a1b2c3d4e5f6071.js"],"/_error":["static/chunks/pages/_error-77.js"],` +
		`"/admin/[id]":[a],sortedPages:["/","/_app","/_error","/admin/[id]","/internal/export"]}}("static/chunks/29.js","x"),self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();`
	webpackRuntime = `(()=>{"use strict";var e,r={},o={};function t(e){}t.m=r,t.u=e=>"static/js/"+({179:"admin-panel",216:"vendors",532:'reports/export'}[e]||e)+"."+{179:"8d1f6f0a",216:"aa",532:"bb"}[e]+".chunk.js",` +
		`t.miniCssF=e=>"css/"+({179:"admin-panel"}[e]||e)+".css";var n=self.webpackChunkshop=self.webpackChunkshop||[]})();`
)

func TestDetectChunkManifest(t *testing.T) {
	for name, tc := range map[string]struct {
		tmpl, text              string
		severity, context, want string // want is the detail, "" for no lead
	}{
		"next": {"/_next/static/x/_buildManifest.js", nextManifest, "medium", "next_pages", "3 page routes listed: /, /admin/[id], /internal/export"},
		"next, quoted key": {"/_next/static/x/_buildManifest.js", `self.__BUILD_MANIFEST = {"/": ["a.js"], "sortedPages": ["/", "/_app", "/billing"]};`,
			"medium", "next_pages", "2 page routes listed: /, /billing"},
		"next, no page beside the start": {"/a.js", `self.__BUILD_MANIFEST={sortedPages:["/","/_app"]}`, "low", "next_pages", "1 page routes listed: /"},
		"next, only its own pages":       {"/a.js", `self.__BUILD_MANIFEST={sortedPages:["/_app","/_error","/_document","/404","/500"]}`, "", "", ""},
		"next, cut off":                  {"/a.js", `self.__BUILD_MANIFEST={sortedPages:["/a","/b","/c`, "medium", "next_pages", "at least 2 page routes listed: /a, /b"},
		"next, not a list":               {"/a.js", `self.__BUILD_MANIFEST={sortedPages:x}`, "", "", ""},
		"next runtime that reads it":     {"/main.js", `function a(){return self.__BUILD_MANIFEST?r(self.__BUILD_MANIFEST):p}`, "", "", ""},
		"next, token in a route":         {"/a.js", `self.__BUILD_MANIFEST={sortedPages:["/t/Zx81kQpL0vBn7TyR4wEa"]}`, "medium", "next_pages", "1 page routes listed: /t/{token}"},
		"webpack":                        {"/runtime.js", webpackRuntime, "low", "webpack_chunks", "3 named chunks listed: admin-panel, vendors, reports/export"},
		"webpack 4": {"/runtime.js", `!function(e){function c(e){return s.p+"js/"+({"admin~users":"admin~users",1:"login"}[e]||e)+"."+{1:"ab"}[e]+".js"}var p=window.webpackJsonp=window.webpackJsonp||[]}([]);`,
			"low", "webpack_chunks", "2 named chunks listed: admin~users, login"},
		"webpack, as SWC writes it": {"/runtime.js", `a.u=e=>"static/chunks/"+(({261:"admin-console",7:"login"})[e]||e)+"."+({261:"ab",7:"cd"})[e]+".js";self.webpackChunk_N_E=[]`,
			"low", "webpack_chunks", "2 named chunks listed: admin-console, login"},
		"webpack, hashes only":   {"/runtime.js", `t.u=e=>"js/"+{1:"ab",2:"cd"}[e]+".js";self.webpackChunkshop=[]`, "", "", ""},
		"webpack, styles only":   {"/runtime.js", `t.miniCssF=e=>"css/"+({1:"admin"}[e]||e)+".css";self.webpackChunkshop=[]`, "", "", ""},
		"a map without webpack":  {"/app.js", `x=e=>({1:"open",2:"closed"}[e]||e)+".js"`, "", "", ""},
		"webpack, no map at all": {"/app.js", `(self.webpackChunkshop=self.webpackChunkshop||[]).push([[179],{1:(e,t)=>{}}]);`, "", "", ""},
		"vite": {"/assets/index-B1x.js", `const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/AdminUsers-Dx1aQz_9.js","assets/AdminUsers-Cw2bRy_8.css","assets/user-settings.js"])))=>i.map(i=>d[i]);`,
			"low", "vite_deps", "2 chunks loaded on demand listed: AdminUsers, user-settings"},
		"vite, older": {"/assets/index.js", `function __vite__mapDeps(indexes) { if (!__vite__mapDeps.viteFileDeps) { __vite__mapDeps.viteFileDeps = ["assets/Login.3f2a1b0c.js"] } return indexes.map((i) => __vite__mapDeps.viteFileDeps[i]) }`,
			"low", "vite_deps", "1 chunks loaded on demand listed: Login"},
		"vite, use only": {"/assets/x.js", `f(()=>import("./y.js"),__vite__mapDeps([0,1]))`, "", "", ""},
		"remote entry": {"/shop/remoteEntry.js", `var shop;(()=>{var e={"./Cart":()=>Promise.all([t.e(1)]).then(()=>()=>t(2)),'./admin/Users':function(){return t.e(3)}};` + webpackRuntime + `})();`,
			"low", "module_federation", "2 exposed modules listed: ./Cart, ./admin/Users"},
		"remotes": {"/main.js", `t.l("https://usr:pw1@shop.test/remoteEntry.js?v=s3cr3t",x);y={remotes:{pay:"pay@https://pay.test/remoteEntry.js"}};z="https://shop.test/remoteEntry.js"`,
			"low", "module_federation", "2 remote containers listed: https://shop.test/remoteEntry.js, https://pay.test/remoteEntry.js"},
		"remotes beside a runtime without names": {"/main.js", `self.webpackChunkx=[];t.l("/r/remoteEntry.js")`, "low", "module_federation", "1 remote containers listed: /r/remoteEntry.js"},
		"a mention of remotes":                   {"/main.js", `console.log("no remoteEntry found")`, "", "", ""},
		"asset manifest": {"/asset-manifest.json", `{"files":{"main.js":"/static/js/main.8f3a2b1c.chunk.js","main.css":"/static/css/main.css","static/js/7.chunk.js":"/static/js/admin.0a1b2c3d.chunk.js"},"entrypoints":["static/js/main.8f3a2b1c.chunk.js"]}`,
			"low", "asset_manifest", "2 scripts listed: main, admin"},
		"vite manifest":     {"/dist/manifest.json", `{"src/a.ts":{"file":"assets/a-Dx1aQz_9.js","isEntry":true}}`, "low", "asset_manifest", "1 scripts listed: a"},
		"service worker":    {"/ngsw.json", `{"assetGroups":[{"urls":["/index.html","/polyfills.1c2d3e4f5a6b7c8d.js","/lazy-admin.js"]}]}`, "low", "asset_manifest", "2 scripts listed: polyfills, lazy-admin"},
		"web app manifest":  {"/static/manifest.json", `{"name":"Shop","icons":[{"src":"/icon.png"}]}`, "", "", ""},
		"other manifest":    {"/api/manifest.json", `{"a":"x.js"}`, "", "", ""},
		"other JSON":        {"/api/files.json", `{"a":"x.js"}`, "", "", ""},
		"cut JSON manifest": {"/asset-manifest.json", `{"files":{"main.js":"/static/js/main.js"`, "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			mime := "application/javascript"
			if strings.HasSuffix(tc.tmpl, ".json") {
				mime = "application/json"
			}
			got := scriptLeads(tc.tmpl, mime, tc.text)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("got %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Kind != "js_chunk_manifest" || got[0].Severity != tc.severity || got[0].Context != tc.context || got[0].Detail != tc.want || got[0].SampleID != "e-1" || got[0].Template != tc.tmpl {
				t.Fatalf("got  %+v\nwant %s %s %q", got, tc.severity, tc.context, tc.want)
			}
		})
	}
}

func TestChunkManifestDetailIsClipped(t *testing.T) {
	var pages []string
	for i := range 300 {
		pages = append(pages, fmt.Sprintf(`"/section/%c%c"`, 'a'+i/26, 'a'+i%26))
	}
	got := jsLeads(`self.__BUILD_MANIFEST={sortedPages:[` + strings.Join(pages, ",") + `]}`)
	if len(got) != 1 || len(got[0].Detail) > signalMaxDetailLen || !strings.HasPrefix(got[0].Detail, "300 page routes listed: /section/aa, ") || !strings.HasSuffix(got[0].Detail, ", ...") {
		t.Fatalf("got %+v", got)
	}
	got = jsLeads(`self.__BUILD_MANIFEST={sortedPages:["/` + strings.Repeat("a/", 200) + `"]}`)
	if len(got) != 1 || got[0].Detail != "1 page routes listed, ..." {
		t.Fatalf("one long route: %+v", got)
	}
	// A list that does not end in the window is counted as far as it was read.
	got = jsLeads(`self.__BUILD_MANIFEST={sortedPages:[` + strings.Repeat(`"/a","/b",`, jsListWindow/8) + `"/c"]}`)
	if len(got) != 1 || got[0].Detail != "at least 2 page routes listed: /a, /b" {
		t.Fatalf("long list: %+v", got)
	}
	// A JSON manifest is read to a fixed depth.
	deep := func(n int) int {
		return len(scriptLeads("/asset-manifest.json", "application/json", strings.Repeat("[", n)+`"a.js"`+strings.Repeat("]", n)))
	}
	if deep(jsManifestDir-1) != 1 || deep(jsManifestDir) != 0 || deep(5000) != 0 || deep(20000) != 0 {
		t.Errorf("depth: %d %d %d", deep(jsManifestDir-1), deep(jsManifestDir), deep(5000))
	}
}

func TestDetectMessageListener(t *testing.T) {
	const on = `window.addEventListener("message",`
	for name, tc := range map[string]struct{ text, want string }{ // want is "" or "severity: part of the detail"
		// Forms of the handler.
		"arrow with a block":       {on + `e=>{t(e.data)});`, "low: nothing in the handler itself"},
		"arrow expression":         {on + `e=>t(e.data));`, "low: nothing"},
		"arrow with parentheses":   {on + `(e,n)=>{t(e.data)},!1);`, "low: nothing"},
		"async arrow":              {on + `async e=>{await t(e.data)});`, "low: nothing"},
		"function expression":      {on + `function(e){t(e.data)},!1);`, "low: nothing"},
		"named function":           {on + `function h(e){t(e.data)});`, "low: nothing"},
		"no parameter":             {on + `()=>{t(event.data)});`, "low: nothing"},
		"destructured parameter":   {on + `({data:e})=>{t(e)});`, "low: nothing"},
		"destructured in the body": {on + `e=>{const{data:n}=e;t(n)});`, "low: nothing"},
		"optional chaining":        {on + `e=>{t(e?.data?.type)});`, "low: nothing"},
		"spaces and lines":         {"window.addEventListener( 'message' ,\r\n  function ( ev ) {\r\n    t( ev.data );\r\n  }\r\n);", "low: nothing"},
		"template quotes":          {"window.addEventListener(`message`,e=>{t(e.data)});", "low: nothing"},
		"onmessage":                {`window.onmessage=e=>{t(e.data)};`, "low: nothing"},
		"onmessage of globalThis":  {`globalThis.onmessage = function(e){t(e.data)};`, "low: nothing"},
		"bare in a page":           {`document.body;addEventListener("message",e=>{t(e.data)});`, "low: nothing"},
		"at the start":             {`addEventListener("message",e=>{window.x=e.data});`, "low: nothing"},
		"declared before":          {`function a(){let e=e=>{t(e.data)};return window.addEventListener("message",e),()=>window.removeEventListener("message",e)}`, "low: nothing"},
		"declared after":           {on + `onMsg);function onMsg(e){t(e.data)}`, "low: nothing"},
		"declared far before":      {`function onMsg(e){t(e.data)}` + strings.Repeat(";", 2*jsHandlerMax) + on + `onMsg)`, "low: nothing"},
		"method":                   {`class A{onMsg(e){t(e.data)}start(){` + on + `this.onMsg.bind(this))}}`, "low: nothing"},
		"class field":              {`class A{onMsg=e=>{t(e.data)};start(){` + on + `this.onMsg)}}`, "low: nothing"},
		"object member":            {`x={onMsg:function(e){t(e.data)}};` + on + `x.onMsg)`, "low: nothing"},
		"nearest declaration": {`function a(){let n=e=>{if(e.origin===o)t(e.data)}}function b(){let n=e=>{document.body.innerHTML=e.data};window.addEventListener("message",n)}`,
			"medium: uses innerHTML"},
		"strings, comments and patterns with brackets": {on + `e=>{var a="}",b='})',c=/[/}]\/}/g,d=` + "`}`" + `;/* } */ // }` + "\n" + `if(a)return /}/.test(b);t(e.data)});`, "low: nothing"},

		// What it does with the data.
		"innerHTML":            {on + `e=>{document.getElementById("a").innerHTML=e.data});`, "medium: uses innerHTML,"},
		"innerHTML +=":         {on + `e=>{a.innerHTML += e.data});`, "medium: uses innerHTML,"},
		"insertAdjacentHTML":   {on + `e=>{a.insertAdjacentHTML("beforeend",e.data.h)});`, "medium: uses insertAdjacentHTML,"},
		"react html":           {on + `e=>{r({dangerouslySetInnerHTML:{__html:e.data}})});`, "medium: uses __html,"},
		"jQuery html":          {on + `e=>{$("#a").html(e.data)});`, "medium: uses html,"},
		"document.write":       {on + `e=>{document.write(e.data)});`, "medium: uses document.write,"},
		"eval":                 {on + `function(e){eval(e.data)});`, "medium: uses eval,"},
		"new Function":         {on + `e=>{new Function(e.data)()});`, "medium: uses Function,"},
		"location":             {on + `e=>{"go"===e.data.type&&(window.location=e.data.url)});`, "medium: uses location,"},
		"location.href":        {on + `e=>{location.href=e.data.url});`, "medium: uses location.href,"},
		"location.assign":      {on + `e=>{top.location.assign(e.data.url)});`, "medium: uses location.assign,"},
		"window.open":          {on + `e=>{window.open(e.data)});`, "medium: uses window.open,"},
		"cookie":               {on + `e=>{document.cookie="t="+e.data});`, "medium: uses document.cookie, read the handler"},
		"answers with a token": {on + `e=>{"get"===e.data&&e.source.postMessage({t:localStorage.getItem("a")},"*")});`, "medium: uses postMessage with a stored value"},
		"answers without one":  {on + `e=>{"ping"===e.data&&e.source.postMessage("pong","*")});`, "low: nothing"},
		"own origin as target": {on + `e=>{"a"===e.data&&n.postMessage("b",window.location.origin)});`, "low: nothing"},
		"compares innerHTML":   {on + `e=>{a.innerHTML==e.data&&b()});`, "low: nothing"},
		"compares location":    {on + `e=>{location.href===e.data&&b()});`, "low: nothing"},
		"isFunction":           {on + `e=>{isFunction(e.data)});`, "low: nothing"},
		"hands the event on":   {on + `e=>{if(!ok(e))return;a.innerHTML=e.data});`, "low: it hands the event on"},
		"hands on, spaces":     {on + `e=>{if(!ok(1, e ))return;a.innerHTML=e.data});`, "low: it hands the event on"},
		"data in a template":   {on + "e=>{a.innerHTML=`<b>${e.data}</b>`});", "medium: uses innerHTML,"},
		"the worst counts":     {on + `e=>{t(e.data)});` + on + `e=>{a.innerHTML=e.data});`, "medium: byte 57 of the decoded script (2 such)"},

		// What the sender writes, a comment and a text are no check.
		"source in the data":    {on + `e=>{if(e.data.source!=="w")return;a.innerHTML=e.data.h});`, "medium: uses innerHTML,"},
		"origin in the data":    {on + `e=>{if("w"!==e?.data?.origin)return;a.innerHTML=e.data.h});`, "medium: uses innerHTML,"},
		"origin in a comment":   {on + "e=>{// TODO: check the origin\n/* e.origin!==o */a.innerHTML=e.data});", "medium: uses innerHTML,"},
		"origin in a text":      {on + `e=>{"set-origin"===e.data.type&&(a.innerHTML=e.data.h)});`, "medium: uses innerHTML,"},
		"origin in a pattern":   {on + `e=>{/origin/.test(e.data)&&(a.innerHTML=e.data)});`, "medium: uses innerHTML,"},
		"origin it writes":      {on + `e=>{a.innerHTML=e.data;f({origin:"w",source:'w'},{"origin":"w","source":"w"})});`, "medium: uses innerHTML,"},
		"own origin elsewhere":  {on + `e=>{a.innerHTML=e.data;f(self.origin,window.origin,globalThis.origin)});`, "medium: uses innerHTML,"},
		"source under a name":   {on + `e=>{const{data:n,source:r}=e;if(r!==window.parent)return;a.innerHTML=n});`, "low: it uses the source of the event, which may be the check"},
		"source handed on":      {on + `e=>{ok(e.source)&&(a.innerHTML=e.data)});`, "low: it uses the source of the event"},
		"behind a comment":      {"/* a */" + on + `e=>{a.innerHTML=e.data});`, "medium: uses innerHTML,"},
		"behind a line comment": {"// a\n" + on + `e=>{a.innerHTML=e.data});`, "medium: uses innerHTML,"},
		// What is read in front of the listener starts with the // of the address.
		"behind a long line": {`f("https://a.test/` + strings.Repeat("x", jsHandlerMax-len(`//a.test/");window.`)) + `");` + on + `e=>{a.innerHTML=e.data});`, "medium: uses innerHTML,"},
		"behind media types": {`f("*/*","image/*");` + on + `e=>{a.innerHTML=e.data});`, "medium: uses innerHTML,"},

		// No lead.
		"in a line comment":           {"a();\n  // " + on + `e=>{a.innerHTML=e.data});`, ""},
		"in the first line":           {"//" + on + `e=>{a.innerHTML=e.data});`, ""},
		"in a documentation comment":  {"/**\n * @example\n * " + on + "e=>{a.innerHTML=e.data});\n */", ""},
		"in a long comment":           {"/**\n" + strings.Repeat(" * text\n", jsHandlerMax/8) + " * " + on + "e=>{a.innerHTML=e.data});\n */", ""},
		"in a comment":                {"b();/* so:\n" + on + "e=>{a.innerHTML=e.data}); */", ""},
		"origin":                      {on + `e=>{if(e.origin!==o)return;a.innerHTML=e.data});`, ""},
		"origin destructured":         {on + `({data:e,origin:n})=>{n===o&&t(e)});`, ""},
		"origin destructured in body": {on + `e=>{const{data:a,origin:b}=e;b===o&&t(a)});`, ""},
		"origin in a list":            {on + `e=>{ALLOWED.includes(e.origin)&&t(e.data)});`, ""},
		"source compared":             {on + `e=>{e.source===f.contentWindow&&t(e.data)});`, ""},
		"source compared, turned":     {on + `e=>{if(f.contentWindow!==e.source)return;t(e.data)});`, ""},
		"origin by its name":          {on + `e=>{if(e["origin"]!==o)return;a.innerHTML=e.data});`, ""},
		"origin in a template":        {on + "e=>{if(`${e.origin}/`!==o)return;a.innerHTML=e.data});", ""},
		"origin, optional":            {on + `e=>{if(e?.origin!==o)return;a.innerHTML=e.data});`, ""},
		"source destructured":         {on + `({data,source})=>{if(source!==f.contentWindow)return;a.innerHTML=data});`, ""},
		"source compared, own window": {on + `({data,source})=>{if(window.parent!==source)return;a.innerHTML=data});`, ""},
		"source in a list":            {on + `e=>{[window.parent].includes(e.source)&&(a.innerHTML=e.data)});`, ""},
		"source in a map":             {on + `e=>{if(!frames.get(e.source))return;a.innerHTML=e.data});`, ""},
		"no data":                     {on + `e=>{t()});`, ""},
		"other data":                  {on + `e=>{t(this.state.data,e.dataset,x.e.data)});`, ""},
		"data of an object it builds": {on + `e=>{f({data:1})});`, ""},
		"handler not in the text":     {on + `n);`, ""},
		"handler from a call":         {`function mk(e){t(e.data)}` + on + `mk(1));`, ""},
		"two declarations elsewhere":  {on + `onMsg);function onMsg(e){t(e.data)}x={onMsg(e){t(e.data)}}`, ""},
		"other event":                 {`window.addEventListener("messageerror",e=>{t(e.data)});`, ""},
		"removed listener":            {`window.removeEventListener("message",e=>{t(e.data)});`, ""},
		"cut off":                     {on + `e=>{t(e.data)`, ""},
		"open string":                 {on + `e=>{t(e.data,"})`, ""},
		"open comment":                {on + `e=>{t(e.data)/* });`, ""},
		"open line comment":           {on + `e=>{t(e.data)// });`, ""},
		"open pattern":                {on + `e=>{t(e.data,/})`, ""},
		"nothing assigned":            {`window.onmessage=null;`, ""},
		"compared":                    {`window.onmessage==e;`, ""},

		// Not the window.
		"worker":                {`self.onmessage=e=>{t(e.data)};`, ""},
		"worker global":         {`onmessage=e=>{document.x;t(e.data)};`, ""},
		"worker listener":       {`importScripts("a.js");addEventListener("message",e=>{window.x;t(e.data)});`, ""},
		"service worker":        {`self.addEventListener("message",e=>{"SKIP"===e.data&&self.skipWaiting()});document.x`, ""},
		"bare without a page":   {`addEventListener("message",e=>{postMessage(t(e.data))});`, ""},
		"worker object":         {`const w=new Worker("w.js");w.addEventListener("message",e=>{t(e.data)});w.onmessage=e=>{t(e.data)};document.x`, ""},
		"port":                  {`c.port1.onmessage=e=>{t(e.data)};c.port1.addEventListener("message",e=>{t(e.data)});document.x`, ""},
		"new object":            {`new BroadcastChannel("a").addEventListener("message",e=>{t(e.data)});new WebSocket(u).onmessage=e=>{t(e.data)};document.x`, ""},
		"event source":          {`const s=new EventSource("/e");s.onmessage=e=>{t(e.data)};`, ""},
		"code in a string":      {`document.x;new Worker(URL.createObjectURL(new Blob(['addEventListener("message",e=>{t(e.data)})'])))`, ""},
		"own function":          {`document.x;myaddEventListener("message",e=>{t(e.data)});`, ""},
		"name ending in window": {`subwindow.onmessage=e=>{t(e.data)};a.window.onmessage=e=>{t(e.data)};`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var got []PassiveSignal
			for _, s := range jsLeads(tc.text) {
				if s.Kind == "postmessage_no_origin_check" {
					got = append(got, s)
				}
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("got %+v", got)
				}
				return
			}
			severity, detail, _ := strings.Cut(tc.want, ": ")
			if len(got) != 1 || got[0].Severity != severity || !strings.Contains(got[0].Detail, detail) || !strings.HasSuffix(got[0].Detail, "read the handler") {
				t.Fatalf("got %+v, want %q", got, tc.want)
			}
		})
	}
}

func TestMessageHandlerLengthIsBounded(t *testing.T) {
	handler := func(n int) string { // a body of n bytes
		return `window.addEventListener("message",e=>{` + strings.Repeat(" ", n-len(`{t(e.data)}`)) + `t(e.data)});`
	}
	if got := jsLeads(handler(jsHandlerMax)); len(got) != 1 {
		t.Errorf("longest body: %+v", got)
	}
	if got := jsLeads(handler(jsHandlerMax + 1)); len(got) != 0 {
		t.Errorf("one byte more: %+v", got)
	}
	// The one that is too long is not mistaken for a name declared elsewhere.
	if got := jsLeads(`function a(e){t(e.data)}e=e=>{t(e.data)};` + handler(jsHandlerMax+1)); len(got) != 0 {
		t.Errorf("another function is taken for it: %+v", got)
	}
	if got := jsLeads(strings.ReplaceAll(`function(e){t(e.data)};`+handler(jsHandlerMax+1), "e=>{", "function(e){")); len(got) != 0 {
		t.Errorf("another function expression is taken for it: %+v", got)
	}
	var many strings.Builder
	for range jsMaxHandlers + 5 {
		many.WriteString(`window.addEventListener("message",e=>{t(e.data)});`)
	}
	if got := jsLeads(many.String()); len(got) != 1 || !strings.Contains(got[0].Detail, fmt.Sprintf("(%d such)", jsMaxHandlers)) {
		t.Errorf("many listeners: %+v", got)
	}
}

func TestDetectWildcardPosts(t *testing.T) {
	for name, tc := range map[string]struct{ text, want string }{ // want is a part of the detail
		"token":                     {`parent.postMessage({type:"login",accessToken:t},"*");`, "byte 7 of the decoded script (1 such) sends accessToken to any origin"},
		"session":                   {`window.opener.postMessage({session:s},'*')`, "sends session to"},
		"code":                      {`opener.postMessage({code:q.get("code"),state:n},"*",[])`, "sends code to"},
		"password, nested brackets": {`a.postMessage(JSON.stringify({p:[f(1,2)],password:x}), "*")`, "sends password to"},
		"two of them":               {`a.postMessage(1,"*");a.postMessage(token,"*");a.postMessage(jwt,"*")`, "byte 23 of the decoded script (2 such) sends token to"},
		"field in quotes":           {`parent.postMessage({"access_token":t},"*")`, "sends access_token to"},
		"token in a template":       {"parent.postMessage(`t=${token}`,'*')", "sends token to"},
		"words in texts":            {`parent.postMessage({type:"getToken",b:"session expired",code:500},"*")`, ""},
		"in a comment":              {`//parent.postMessage({token:t},"*")`, ""},
		"nothing secret":            {`parent.postMessage({type:"resize",height:h},"*")`, ""},
		"no word of its own":        {`parent.postMessage({statusCode:200,decode:1},"*")`, ""},
		"named target":              {`parent.postMessage({token:t},"https://app.test")`, ""},
		"own origin":                {`parent.postMessage({token:t},location.origin)`, ""},
		"star in the data":          {`parent.postMessage({token:"*"})`, ""},
		"star is part of it":        {`parent.postMessage(token,"*.app.test")`, ""},
		"one argument":              {`w.postMessage(token)`, ""},
		"cut off":                   {`w.postMessage({token:t`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := jsLeads(tc.text)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("got %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Kind != "postmessage_wildcard_target" || got[0].Severity != "low" || !strings.Contains(got[0].Detail, tc.want) {
				t.Fatalf("got %+v, want %q", got, tc.want)
			}
		})
	}
	secret := "s3cr3t-value-in-code"
	if got := jsLeads(`a.postMessage({token:"` + secret + `",password:'` + secret + `'},"*")`); len(got) != 1 || strings.Contains(got[0].Detail, secret) {
		t.Errorf("literal secret: %+v", got)
	}
}

func TestScriptLeadsReadScriptsOnly(t *testing.T) {
	const text = `window.addEventListener("message",e=>{a.innerHTML=e.data});parent.postMessage({token:t},"*");`
	if got := jsLeads(text); len(got) != 2 {
		t.Fatalf("script: %+v", got)
	}
	if got := scriptLeads("/page", "text/html", text+nextManifest); len(got) != 0 {
		t.Errorf("HTML: %+v", got)
	}
	detectScriptLeads("e-1", "GET", "/a.js", 404, "application/javascript", text, func(s PassiveSignal) { t.Errorf("error page: %+v", s) })
}

// The planner reads the first part of a script, traffic_signals up to signalJSDecodeMax.
func TestScriptLeadsInALongScript(t *testing.T) {
	const listener = `;window.addEventListener("message",e=>{a.innerHTML=e.data});`
	for _, tc := range []struct {
		name, encoding string
		before, after  int
		tool, planner  bool
	}{
		{"at the start", "", 0, 600 << 10, true, true},
		{"gzip, in the middle", "gzip", 300 << 10, 300 << 10, true, false},
		{"gzip, beyond the longest that is decoded", "gzip", signalJSDecodeMax + 1, 10, false, false},
		{"gzip, in front of the end of what is decoded", "gzip", 300 << 10, signalJSDecodeMax, true, false},
		{"plain and inline, in the middle", "", 150 << 10, 50 << 10, true, false},
		{"plain blob, in the middle", "", 300 << 10, 300 << 10, true, false},
		{"plain blob, beyond the longest that is read", "", signalJSDecodeMax + 1, 10, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			e := ExternalExchange{Method: "GET", URL: "https://long.test/app.js", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "application/javascript"},
				ResponseBody: encodeBody(t, tc.encoding, strings.Repeat(";", tc.before)+listener+strings.Repeat(";", tc.after))}
			if tc.encoding != "" {
				e.ResponseHeaders["Content-Encoding"] = tc.encoding
			}
			if err := tr.RecordExternal(e); err != nil {
				t.Fatal(err)
			}
			has := func(s PassiveSignal) bool { return s.Kind == "postmessage_no_origin_check" && s.Severity == "medium" }
			if got := slices.ContainsFunc(hostSignals(t, tr, "long.test"), has); got != tc.tool {
				t.Errorf("tool: %v", got)
			}
			if _, err := tr.db.Exec(`UPDATE exchanges SET task_id='7'`); err != nil {
				t.Fatal(err)
			}
			if got := slices.ContainsFunc(readLeads(t, tr, 7, domains("long.test")), has); got != tc.planner {
				t.Errorf("planner: %v", got)
			}
		})
	}
}

// Broken and hostile text must neither panic nor take long.
func TestScriptLeadsOnHostileText(t *testing.T) {
	seeds := []string{nextManifest, webpackRuntime,
		`const __vite__mapDeps=(i,d=["assets/a.js"])=>i;window.addEventListener("message",e=>{/a[/]b/;t(e.data,"x")});window.onmessage=this.h.bind(this);h(e){e.data}`,
		`var e={"./A":()=>1};"x@https://a.test/remoteEntry.js";a.postMessage({token:` + "`${b}`" + `},"*")`}
	rng := rand.New(rand.NewPCG(7, 11))
	pieces := []string{"\x00", "\xff\xfe", "\"", "'", "`", "{", "}", "(", ")", "[", "]", "/", "\\", "=>", "e", ".data", "function", "\r\n", "message"}
	for range 3000 {
		b := []byte(seeds[rng.IntN(len(seeds))])
		for range rng.IntN(6) {
			at := rng.IntN(len(b))
			switch rng.IntN(3) {
			case 0:
				b = b[:at+1]
			case 1:
				b = slices.Insert(b, at, []byte(pieces[rng.IntN(len(pieces))])...)
			case 2:
				b = slices.Delete(b, at, min(len(b), at+1+rng.IntN(20)))
			}
			if len(b) == 0 {
				b = []byte("e")
			}
		}
		for _, tmpl := range []string{"/app.js", "/remoteEntry.js", "/asset-manifest.json"} {
			for _, s := range scriptLeads(tmpl, "", string(b)) {
				if len(s.Detail) > signalMaxDetailLen {
					t.Fatalf("detail of %d bytes", len(s.Detail))
				}
			}
		}
	}
	start := time.Now()
	for _, unit := range []string{`window.addEventListener("message",e);e=(`, `window.addEventListener("message",ee);`, "__vite__mapDeps", "webpack({}[e]||e)", "postMessage({", "remoteEntry", `"./a":()=>`,
		`postMessage(token,"*");`, "function e(", "{{{{", "`${", "/*", "//", "((", "}[e]||e)"} {
		text := "document.__BUILD_MANIFEST webpack window.addEventListener(\"message\",e=>{" + strings.Repeat(unit, (1<<20)/len(unit))
		jsLeads(text)
		scriptLeads("/remoteEntry.js", "", text)
	}
	if d := time.Since(start); d > 60*time.Second {
		t.Errorf("30 MiB of hostile scripts took %v", d)
	}
}

func BenchmarkParseSignalRow(b *testing.B) {
	head := func(mime string) string { return "HTTP 200\nContent-Type: " + mime + "\n" }
	bundle := strings.Repeat(`function a(e,t){var n=t(123);return n.addEventListener("click",function(){r(e.data)}),{id:e,name:"x"}};`, 1300)[:signalMaxBodyParse]
	for _, bc := range []struct{ name, mime, path, body string }{
		{"json", "application/json", "/api/orders", `{"items":[` + strings.Repeat(`{"id":1,"name":"widget","message":"ok"},`, 100) + `{}]}`},
		{"html", "text/html", "/page", "<html>" + strings.Repeat(`<div class="message"><a href="/orders/1">Order</a></div>`, 300) + "</html>"},
		{"script", "application/javascript", "/app.js", bundle},
		{"script with leads", "application/javascript", "/app.js", (nextManifest + webpackRuntime + `window.addEventListener("message",e=>{a.innerHTML=e.data});parent.postMessage({token:1},"*");` + bundle)[:signalMaxBodyParse]},
	} {
		b.Run(bc.name, func(b *testing.B) {
			x := signalExchange{id: "e-1", host: "app.test", method: "GET", tmpl: bc.path, url: "https://app.test" + bc.path, status: 200, ctype: bc.mime,
				reqHead: "GET " + bc.path + " HTTP/1.1\nHost: app.test\n", respHead: head(bc.mime), respBody: []byte(bc.body)}
			b.ReportAllocs()
			for b.Loop() {
				(&Traffic{}).parseSignalRow(b.Context(), x, "app.test", true, nil)
			}
		})
	}
}
