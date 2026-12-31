package sourceintel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func sourceMap(t *testing.T, sources map[string]string) string {
	t.Helper()
	m := map[string]any{"version": 3, "mappings": "AAAA"}
	var names, contents []string
	for name, content := range sources {
		names, contents = append(names, name), append(contents, content)
	}
	m["sources"], m["sourcesContent"] = names, contents
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

const mappedServer = `app.post("/api/run", auth, (req, res) => {
  exec(req.body.cmd);
});
`

// A bundle hides the server code or the routes that its source map holds.
func TestExtractReadsSourceMaps(t *testing.T) {
	t.Parallel()
	s := extractFiles(t, map[string]string{
		"loot/main.js.map": sourceMap(t, map[string]string{
			"webpack://shop/./src/server.ts?1f2e":                mappedServer,
			"webpack:///./node_modules/x/index.js":               `app.get("/library", (req, res) => { exec(req.query.a); });`,
			"webpack:///./~/y/index.js":                          `app.get("/library2", (req, res) => { exec(req.query.a); });`,
			"../../src/views/Page.jsx":                           `export const P = () => <div dangerouslySetInnerHTML={{ __html: x }} />;`,
			"webpack:///./src/logo.svg":                          "<svg/>",
			"webpack:///(webpack)/bootstrap 1234":                "x",
			"webpack:///./src/server.test.ts":                    `app.get("/test", (req, res) => { exec(req.query.a); });`,
			"webpack://shop/../../../etc/escape.ts":              `app.get("/up", (req, res) => { res.redirect(req.query.to); });`,
			`webpack:///C:\work\src\windows.ts`:                  `app.get("/win", (req, res) => { res.redirect(req.query.to); });`,
			"webpack:///./src/empty.ts":                          "",
			"webpack:///./src/" + strings.Repeat("a", 9) + ".ts": strings.Repeat("a", 2000) + mappedServer,
		}),
		"loot/style.css.map": sourceMap(t, map[string]string{"src/a.ts": mappedServer}),
		"loot/broken.js.map": "{",
	})
	checkLeads(t, s,
		"rce POST /api/run (cmd) loot/main.js.map#src/server.ts:2",
		"open_redirect GET /up (to) loot/main.js.map#etc/escape.ts:1",
		"open_redirect GET /win (to) loot/main.js.map#C:/work/src/windows.ts:1")
	if len(s.Files) != 0 || s.Stats.FilesScanned != 4 || !slices.Equal(s.Languages, []string{"javascript", "typescript"}) {
		t.Errorf("files = %v, stats = %+v, languages = %v", s.Files, s.Stats, s.Languages)
	}
}

func TestUnpackSourceMapSections(t *testing.T) {
	t.Parallel()
	section := func(name string) string {
		return fmt.Sprintf(`{"offset":{"line":0,"column":0},"map":%s}`, sourceMap(t, map[string]string{name: "a = 1\n"}))
	}
	got := unpackSourceMap([]byte(`{"version":3,"sections":[`+section("src/a.js")+","+section("src/b.js")+`]}`), 100)
	if len(got) != 2 || got[0].name != "src/a.js" || got[1].name != "src/b.js" || got[1].content != "a = 1\n" {
		t.Errorf("sources = %+v", got)
	}
	// Contents can be missing, or fewer than the names.
	for _, raw := range []string{`{"sources":["a.js"]}`, `{"sources":["a.js"],"sourcesContent":[null]}`, `{"sources":[],"sourcesContent":["x"]}`, `[]`, ``} {
		if got := unpackSourceMap([]byte(raw), 100); len(got) != 0 {
			t.Errorf("%s gives %+v", raw, got)
		}
	}
	if got := unpackSourceMap([]byte(sourceMap(t, map[string]string{"a.js": "12345"})), 4); len(got) != 0 {
		t.Errorf("a source over the limit is read: %+v", got)
	}
}

func TestSourceMapLimits(t *testing.T) {
	t.Parallel()
	many := map[string]string{}
	for i := range 30 {
		many[fmt.Sprintf("src/f%d.js", i)] = "a = 1\n"
	}
	root := t.TempDir()
	writeFixture(t, root, "a/main.js.map", sourceMap(t, many))
	s, err := ExtractDir(root, ExtractOptions{MaxFiles: 10})
	if err != nil || s.Stats.FilesScanned != 10 || !s.Stats.FilesTruncated {
		t.Errorf("stats = %+v, %v; want ten files and a mark", s.Stats, err)
	}

	root = t.TempDir()
	writeFixture(t, root, "a/big.js.map", `{"x":"`+strings.Repeat("a", MaxSourceMapBytes)+`"}`)
	if s, err = ExtractDir(root, ExtractOptions{}); err != nil || s.Stats.FilesSkipped != 1 || s.Stats.FilesScanned != 0 {
		t.Errorf("stats = %+v, %v; want the map skipped", s.Stats, err)
	}

	// Eight maps, broken ones here, take all the bytes of a scan.
	root = t.TempDir()
	for i := range maxSourceMapsBytes / MaxSourceMapBytes {
		name := fmt.Sprintf("a%d.js.map", i)
		writeFixture(t, root, name, strings.Repeat("x", 512))
		if err := os.Truncate(filepath.Join(root, name), MaxSourceMapBytes); err != nil {
			t.Fatal(err)
		}
	}
	writeFixture(t, root, "b.js.map", sourceMap(t, map[string]string{"src/a.js": "a = 1\n"}))
	if s, err = ExtractDir(root, ExtractOptions{}); err != nil || s.Stats.FilesSkipped != 1 || s.Stats.FilesScanned != 0 {
		t.Errorf("stats = %+v, %v; want the last map skipped", s.Stats, err)
	}
}

// A small map cannot hold a great number of entries, nor of sections.
func TestSourceMapEntries(t *testing.T) {
	part := func(n int) string {
		return `{"sources":["a.js"` + strings.Repeat(`,"a.js"`, n-1) + `],"sourcesContent":["a"` + strings.Repeat(`,"a"`, n-1) + `]}`
	}
	most := `{"map":` + part(maxMapSources/2+1) + `}`
	for name, raw := range map[string]string{"entries": part(maxMapSources + 1), "of two sections": `{"sections":[` + most + "," + most + `]}`} {
		if got := len(unpackSourceMap([]byte(raw), 100)); got != maxMapSources {
			t.Errorf("%s: %d sources, want %d", name, got, maxMapSources)
		}
	}
	raw := []byte(`{"sections":[{}` + strings.Repeat(",{}", 1<<20) + `]}`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	unpackSourceMap(raw, 100)
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 10*uint64(len(raw)) {
		t.Errorf("a map of %d bytes takes %d", len(raw), used)
	}
}

// What a map holds keeps no file out of the scan.
func TestSourceMapsComeLast(t *testing.T) {
	t.Parallel()
	many := map[string]string{}
	for i := range 30 {
		many[fmt.Sprintf("src/f%d.js", i)] = "a = 1\n"
	}
	root := t.TempDir()
	writeFixture(t, root, "a.js.map", sourceMap(t, many))
	writeFixture(t, root, "b/server.js", mappedServer)
	s, err := ExtractDir(root, ExtractOptions{MaxFiles: 10})
	if err != nil {
		t.Fatal(err)
	}
	checkLeads(t, s, "rce POST /api/run (cmd) b/server.js:2")
	if s.Stats.FilesScanned != 10 || !s.Stats.FilesTruncated {
		t.Errorf("stats = %+v", s.Stats)
	}
}

func TestSplitMapSource(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"a/main.js.map#src/x.ts": "src/x.ts",
		"a/MAIN.JS.MAP#x#y.ts":   "x#y.ts",
		// Names that are longer in lower case.
		strings.Repeat(string(rune(0x23A)), 12) + ".js.map#x.ts": "x.ts",
		strings.Repeat("\xff", 40) + ".js.map#x.ts":              "x.ts",
	} {
		if s, ok := splitMapSource(in); !ok || s != want {
			t.Errorf("%q = %q, %v", in, s, ok)
		}
	}
	if _, ok := splitMapSource("a/c#/x.cs"); ok {
		t.Error("a directory is taken for a map")
	}
}
