package agent

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/android"
	"github.com/Autumn-27/artex/binaryintel"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeBinaryBackend struct {
	*fakeSourceIngestBackend
	apps       map[string]bool
	assets     []assetInputItem
	failAssets int
	seedErr    string // of the next InsertAssets
	refuse     bool   // InsertAssets
	evidence   []string
}

func newFakeBinaryBackend(hosts ...string) *fakeBinaryBackend {
	return &fakeBinaryBackend{fakeSourceIngestBackend: newFakeSourceIngestBackend(hosts...), apps: map[string]bool{}}
}

func (f *fakeBinaryBackend) AppInDeclaredScope(_ int64, pkg string) (bool, error) {
	return f.apps[pkg], nil
}

func (f *fakeBinaryBackend) IngestSourceSurfaceCells(task int64, host string, cells []db.SourceFrontierCell, evidence string, omitted bool) (int, int, bool, bool, error) {
	f.evidence = append(f.evidence, evidence)
	return f.fakeSourceIngestBackend.IngestSourceSurfaceCells(task, host, cells, evidence, omitted)
}

func (f *fakeBinaryBackend) IngestAndroidSurfaceCells(_ int64, pkg string, cells []db.AndroidFrontierCell, evidence string, omitted bool) (int, int, bool, error) {
	if !f.apps[pkg] {
		return 0, 0, false, db.ErrAndroidAppNotInDeclaredScope
	}
	f.evidence = append(f.evidence, evidence)
	f.ingestCalls++
	added := 0
	for _, c := range cells {
		key := fakeFrontierKey{c.Surface, c.Vector, c.RiskArea, c.Actor}
		if f.frontier[key] == "" {
			f.frontier[key] = db.FrontierStateUntested
			added++
		}
	}
	return added, added, omitted, nil
}

func (f *fakeBinaryBackend) InsertAssets(_ context.Context, assets []assetInputItem, out map[string]any) (actool.Result, int, string, error) {
	if f.failAssets > 0 {
		f.failAssets--
		out["asset_errors"] = map[string]any{"count": 1}
		return actool.Text("{}"), 1, "", nil
	}
	if f.refuse {
		return actool.Errorf("assets are refused"), 0, "", nil
	}
	f.assets = append(f.assets, assets...)
	out["assets_written"] = len(assets)
	seedErr := f.seedErr
	f.seedErr = ""
	return actool.Text("{}"), 0, seedErr, nil
}

func (f *fakeBinaryBackend) cells() []string {
	var list []string
	for k := range f.frontier {
		list = append(list, strings.Join([]string{k.surface, k.vector, k.risk, k.actor}, "|"))
	}
	slices.Sort(list)
	return list
}

// details returns the decoded details of the facts whose summary starts with prefix.
func (f *fakeBinaryBackend) details(t *testing.T, prefix string) (list []map[string]any) {
	t.Helper()
	for _, n := range f.facts {
		if raw, ok := ingestFactDetail(n, prefix); ok {
			var detail map[string]any
			if err := json.Unmarshal([]byte(raw), &detail); err != nil {
				t.Fatal(err)
			}
			list = append(list, detail)
		}
	}
	return list
}

// testELF is a program for x86_64 at a fixed address with an executable stack,
// the given imports and data. A sound one has neither weakness.
func testELF(sound bool, data string, imports ...string) []byte {
	const base = 0x400000
	le := binary.LittleEndian
	const phnum, ehsize, phsize = 4, 64, 56
	file := make([]byte, ehsize+phnum*phsize)
	add := func(b []byte) uint64 {
		for len(file)%16 != 0 {
			file = append(file, 0)
		}
		at := uint64(len(file))
		file = append(file, b...)
		return at
	}
	strs, syms := []byte{0}, make([]byte, elf.Sym64Size)
	name := func(s string) uint32 {
		at := uint32(len(strs))
		strs = append(append(strs, s...), 0)
		return at
	}
	libc := name("libc.so.6")
	for _, s := range imports {
		sym := make([]byte, elf.Sym64Size)
		le.PutUint32(sym, name(s))
		sym[4] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
		syms = append(syms, sym...)
	}
	hash := make([]byte, 8)
	le.PutUint32(hash[4:], uint32(len(imports)+1))
	strAt, symAt, hashAt := add(strs), add(syms), add(hash)
	flags := uint64(0)
	if sound {
		flags = uint64(elf.DF_BIND_NOW)
	}
	var dyn []byte
	for _, d := range [][2]uint64{{uint64(elf.DT_NEEDED), uint64(libc)}, {uint64(elf.DT_STRTAB), base + strAt}, {uint64(elf.DT_STRSZ), uint64(len(strs))},
		{uint64(elf.DT_SYMTAB), base + symAt}, {uint64(elf.DT_HASH), base + hashAt}, {uint64(elf.DT_FLAGS), flags}, {uint64(elf.DT_SONAME), uint64(libc)}, {}} {
		dyn = le.AppendUint64(le.AppendUint64(dyn, d[0]), d[1])
	}
	dynAt := add(dyn)
	add(append([]byte{0}, data...))

	copy(file, "\x7fELF\x02\x01\x01")
	typ, stack := elf.ET_EXEC, elf.PF_R|elf.PF_W|elf.PF_X
	if sound {
		typ, stack = elf.ET_DYN, elf.PF_R|elf.PF_W
	}
	le.PutUint16(file[16:], uint16(typ))
	le.PutUint16(file[18:], uint16(elf.EM_X86_64))
	le.PutUint64(file[32:], ehsize)
	le.PutUint16(file[52:], ehsize)
	le.PutUint16(file[54:], phsize)
	le.PutUint16(file[56:], phnum)
	for i, p := range []struct {
		typ      elf.ProgType
		flags    elf.ProgFlag
		off, len uint64
	}{{elf.PT_LOAD, elf.PF_R | elf.PF_X, 0, uint64(len(file))}, {elf.PT_DYNAMIC, elf.PF_R, dynAt, uint64(len(dyn))},
		{elf.PT_GNU_STACK, stack, 0, 0}, {elf.PT_GNU_RELRO, elf.PF_R, dynAt, uint64(len(dyn))}} {
		h := file[ehsize+i*phsize:]
		le.PutUint32(h, uint32(p.typ))
		le.PutUint32(h[4:], uint32(p.flags))
		le.PutUint64(h[8:], p.off)
		le.PutUint64(h[16:], base+p.off)
		le.PutUint64(h[32:], p.len)
		le.PutUint64(h[40:], p.len)
	}
	return file
}

// binaryFixture is the run directory of intent 1 of task 7 below a data directory.
type binaryFixture struct {
	base, dir string
	ts        *ToolSet
}

func newBinaryFixture(t *testing.T) *binaryFixture {
	t.Helper()
	t.Setenv("ARTEX_GHIDRA_URL", "")
	f := &binaryFixture{base: t.TempDir(), ts: NewToolSet(nil, "worker-1")}
	f.dir = ensureRunDir(f.base, 7, 1)
	ensureSharedDir(f.base, 7)
	f.ts.SetTaskID(7)
	f.ts.SetWorkBase(f.base)
	return f
}

func (f *binaryFixture) write(t *testing.T, name string, data []byte) {
	t.Helper()
	p := filepath.Join(f.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *binaryFixture) call(ctx context.Context, t *testing.T, backend binaryIngestBackend, args map[string]string) actool.Result {
	t.Helper()
	in, _ := json.Marshal(args)
	res, err := f.ts.runIngestBinarySurface(ctx, in, &actool.ToolContext{WorkingDir: f.dir}, backend)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// ingest calls the tool and decodes the framed result.
func (f *binaryFixture) ingest(t *testing.T, backend binaryIngestBackend, args map[string]string) map[string]any {
	t.Helper()
	return binaryOutput(t, f.call(context.Background(), t, backend, args))
}

func binaryOutput(t *testing.T, res actool.Result) map[string]any {
	t.Helper()
	text := res.Flatten()
	_, body, _ := strings.Cut(text, " field=ingest_binary_surface]]\n")
	body, _, ok := strings.Cut(body, "\n[[END_")
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); res.IsError || !ok || err != nil {
		t.Fatalf("result (%v) = %s", err, text)
	}
	return out
}

func wantFields(t *testing.T, got map[string]any, want map[string]any) {
	t.Helper()
	for key, value := range want {
		if !reflect.DeepEqual(got[key], value) {
			t.Errorf("%s = %#v, want %#v", key, got[key], value)
		}
	}
}

const binaryTestToken = "TESTONLY0123456789abcdefTESTONLY0123" // follows a GitHub prefix put together below

func binaryTestData() string {
	return strings.Join([]string{
		"https://svc:hunter2pass@api.example.test/v1/items?key=querysecret#frag",
		"https://api.example.test/v1/login",
		"mqtt.example.test:8883",
		"https://outside.invalid.test/collect",
		"https://firebaseio.com/x",
		"gh" + "p_" + binaryTestToken,
	}, "\x00") + "\x00"
}

func TestIngestBinarySurface(t *testing.T) {
	f := newBinaryFixture(t)
	backend := newFakeBinaryBackend("app.example.test", "api.example.test", "mqtt.example.test", "firebaseio.com")
	program := testELF(false, binaryTestData(), "strcpy", "system", "EVP_md5", "puts")
	f.write(t, "bin/my agent", program)

	out := f.ingest(t, backend, map[string]string{"path": "bin/my agent", "target_host": "App.Example.test", "actor": "customer"})
	wantFields(t, out, map[string]any{
		"target": "https://app.example.test", "already_ingested": false, "coverage_mode": true,
		"frontier_candidates": 4.0, "frontier_cells_added": 4.0, "ledger_entries_added": 4.0, "frontier_capped": false, "frontier_skipped": nil,
		"endpoints_in_scope": 3.0, "hosts_external": 2.0, "assets_written": 3.0,
		"facts_written": 2.0, "facts_existing": 0.0, "shown_in_part": nil,
	})
	surface := out["surface"].(map[string]any)
	sha := surface["sha256"].(string)
	if surface["format"] != "elf" || len(sha) != 64 || surface["size"] != float64(len(program)) {
		t.Errorf("surface = %v", surface)
	}

	const at = "https://app.example.test/my%20agent|"
	if want := []string{at + "static:crypto|weak_crypto|", at + "static:hardening|insecure_config|",
		at + "static:native|native_code|", at + "static:secrets|hardcoded_secret|"}; !slices.Equal(backend.cells(), want) {
		t.Errorf("cells = %q\nwant %q", backend.cells(), want)
	}
	if want := []string{"binary sha256=" + sha}; !slices.Equal(backend.evidence, want) {
		t.Errorf("evidence = %q", backend.evidence)
	}
	if want := []assetInputItem{
		{Type: "endpoint", URL: "https://api.example.test/v1/items", Method: "UNKNOWN"},
		{Type: "endpoint", URL: "https://api.example.test/v1/login", Method: "UNKNOWN"},
		{Type: "subdomain", Domain: "mqtt.example.test"},
	}; !reflect.DeepEqual(backend.assets, want) {
		t.Errorf("assets = %+v", backend.assets)
	}

	var fact struct{ Summary, Source string }
	_ = json.Unmarshal(backend.facts[0].Payload, &fact)
	if want := "binary surface ingested: ELF x86_64 executable, 3 weak protections, 3 risky import groups, 5 endpoints, 1 secrets, sha256 " + sha[:12]; fact.Summary != want || fact.Source != factSourceToolOutput {
		t.Errorf("fact = %+v\nwant %s", fact, want)
	}
	wantFields(t, backend.details(t, binarySurfaceSummary)[0], map[string]any{
		"sha256": sha, "target": "https://app.example.test", "actor": "customer", "file": "my agent", "format": "elf", "size": float64(len(program)),
		"programs":    []any{"x86_64 executable, 64-bit, dynamic, symbols unknown"},
		"weak_checks": []any{"pie absent", "nx absent", "relro partial"},
		"also_absent": []any{"cet absent"},
		"imports":     map[string]any{"command_execution": []any{"system"}, "unbounded_copy": []any{"strcpy"}, "weak_crypto": []any{"EVP_md5"}},
		"secrets":     []any{surfaceSecret(t, surface)}, "secrets_total": 1.0, "endpoints_total": 5.0, "endpoints_in_scope": 3.0,
		"frontier_seeded": true, "incomplete": nil, "truncated": nil,
	})
	_ = json.Unmarshal(backend.facts[1].Payload, &fact)
	if fact.Source != factSourceThirdPartyIntel || !strings.HasPrefix(fact.Summary, "binary surface external hosts: 2 ") {
		t.Errorf("fact about other hosts = %+v", fact)
	}
	wantFields(t, backend.details(t, "binary surface external hosts")[0], map[string]any{
		"sha256": sha, "total": 2.0, "truncated": false, "hosts": []any{"firebaseio.com", "outside.invalid.test"},
	})

	// The same file once more, under another name: nothing is written.
	f.write(t, "copy.bin", program)
	again := f.ingest(t, backend, map[string]string{"path": "copy.bin", "target_host": "https://app.example.test/", "actor": "customer"})
	wantFields(t, again, map[string]any{"already_ingested": true, "frontier_cells_added": 0.0, "assets_written": 0.0, "facts_written": 0.0, "facts_existing": 1.0})
	if !reflect.DeepEqual(again["surface"], out["surface"]) {
		t.Error("the second result shows another surface")
	}
	if len(backend.facts) != 2 || len(backend.assets) != 3 || backend.ingestCalls != 1 || len(backend.frontier) != 4 {
		t.Errorf("the second call wrote: %d facts, %d assets, %d cell calls", len(backend.facts), len(backend.assets), backend.ingestCalls)
	}

	// No credential reaches the result, a fact, an asset or a cell.
	facts, _ := json.Marshal(backend.facts)
	assets, _ := json.Marshal(backend.assets)
	result, _ := json.Marshal(out)
	for _, secret := range []string{binaryTestToken, "hunter2pass", "svc:", "querysecret"} {
		if strings.Contains(string(facts)+string(assets)+string(result), secret) {
			t.Errorf("%q was given out", secret)
		}
	}

	// Another actor, another target and another file are looked at anew.
	for _, args := range []map[string]string{
		{"path": "copy.bin", "target_host": "app.example.test"},
		{"path": "copy.bin", "target_host": "api.example.test", "actor": "customer"},
		{"path": "copy.bin", "actor": "customer"},
	} {
		if out := f.ingest(t, backend, args); out["already_ingested"] != false {
			t.Errorf("%v counts as ingested", args)
		}
	}
	f.write(t, "copy.bin", append(program, 0))
	if out := f.ingest(t, backend, map[string]string{"path": "copy.bin", "target_host": "app.example.test", "actor": "customer"}); out["already_ingested"] != false {
		t.Error("a changed file counts as ingested")
	}
}

func surfaceSecret(t *testing.T, surface map[string]any) string {
	t.Helper()
	sec := surface["secrets"].([]any)[0].(map[string]any)
	if sec["kind"] != "github_token" || sec["preview"] != "ghp_...0123" {
		t.Errorf("secret = %v", sec)
	}
	return fmt.Sprintf("%s %s sha256=%s", sec["kind"], sec["preview"], sec["sha256"])
}

// For an app the cells are those the Android ingest seeds, so a worker decides
// each question once.
func TestIngestBinarySurfaceSharesAndroidCells(t *testing.T) {
	f := newBinaryFixture(t)
	backend := newFakeBinaryBackend()
	backend.apps["com.example.lab"] = true
	apk := &android.Surface{NativeLibs: make([]android.FileRef, 1)}
	shared, _ := androidSurfaceCells(apk, "com.example.lab", 0, "")
	if _, _, _, err := backend.IngestAndroidSurfaceCells(7, "com.example.lab", shared, "", false); err != nil {
		t.Fatal(err)
	}
	f.write(t, "libone.so", testELF(false, binaryTestData(), "strcpy", "EVP_md5"))
	out := f.ingest(t, backend, map[string]string{"path": "libone.so", "android_package": "com.Example.lab"})
	wantFields(t, out, map[string]any{"target": "android:com.example.lab", "frontier_candidates": 4.0, "frontier_cells_added": 1.0})
	if !slices.Contains(backend.cells(), "android:com.example.lab|static:hardening|insecure_config|") {
		t.Errorf("cells = %q", backend.cells())
	}
}

func TestIngestBinarySurfaceFrontierSkipped(t *testing.T) {
	f := newBinaryFixture(t)
	backend := newFakeBinaryBackend("app.example.test")
	f.write(t, "a.bin", testELF(false, "", "strcpy"))
	f.write(t, "sound.bin", testELF(true, "", "puts"))
	skipped := func(want string, args map[string]string) {
		t.Helper()
		out := f.ingest(t, backend, args)
		got, _ := out["frontier_skipped"].(string)
		if want == "" && got != "" || !strings.Contains(got, want) || out["frontier_cells_added"] != 0.0 || backend.ingestCalls != 0 {
			t.Errorf("%v: frontier_skipped = %q, want %q", args, got, want)
		}
	}
	host := map[string]string{"path": "a.bin", "target_host": "app.example.test"}
	skipped("target_host or android_package", map[string]string{"path": "a.bin"})
	skipped("", map[string]string{"path": "sound.bin", "target_host": "app.example.test"})
	backend.taskMode = ""
	skipped("not in coverage mode", host)
	if out := f.ingest(t, backend, host); out["already_ingested"] != true {
		t.Error("without coverage mode a second call has nothing to add")
	}
	// Once the task is a coverage task, the same call opens the cells.
	backend.taskMode = db.TaskModeCoverage
	wantFields(t, f.ingest(t, backend, host), map[string]any{"already_ingested": false, "frontier_cells_added": 2.0})
	wantFields(t, f.ingest(t, backend, host), map[string]any{"already_ingested": true, "frontier_cells_added": 0.0})
}

// A run that could not store everything does not stop the next one.
func TestIngestBinarySurfaceRetries(t *testing.T) {
	f := newBinaryFixture(t)
	f.write(t, "a.bin", testELF(false, "https://app.example.test/v1\x00", "strcpy"))
	args := map[string]string{"path": "a.bin", "target_host": "app.example.test"}

	full := newFakeBinaryBackend("app.example.test")
	full.maxCells = 1
	wantFields(t, f.ingest(t, full, args), map[string]any{"already_ingested": false, "frontier_capped": true, "frontier_cells_added": 1.0})
	wantFields(t, f.ingest(t, full, args), map[string]any{"already_ingested": false, "frontier_capped": true, "facts_written": 0.0, "facts_existing": 1.0})
	full.maxCells = 100
	wantFields(t, f.ingest(t, full, args), map[string]any{"already_ingested": false, "frontier_capped": false, "frontier_cells_added": 1.0})
	wantFields(t, f.ingest(t, full, args), map[string]any{"already_ingested": true})

	failing := newFakeBinaryBackend("app.example.test")
	failing.failAssets = 1
	wantFields(t, f.ingest(t, failing, args), map[string]any{"already_ingested": false, "assets_written": 0.0})
	wantFields(t, f.ingest(t, failing, args), map[string]any{"already_ingested": false, "assets_written": 1.0})
	wantFields(t, f.ingest(t, failing, args), map[string]any{"already_ingested": true})

	unseeded := newFakeBinaryBackend("app.example.test")
	unseeded.seedErr = "the cells of the endpoint were not stored"
	wantFields(t, f.ingest(t, unseeded, args), map[string]any{"already_ingested": false, "assets_written": 1.0})
	wantFields(t, f.ingest(t, unseeded, args), map[string]any{"already_ingested": false})
	wantFields(t, f.ingest(t, unseeded, args), map[string]any{"already_ingested": true})

	refusing := newFakeBinaryBackend("app.example.test")
	refusing.refuse = true
	if res := f.call(context.Background(), t, refusing, args); !res.IsError || !strings.Contains(res.Flatten(), "assets are refused") || len(refusing.facts) != 0 {
		t.Errorf("refused assets: %s, %d facts", res.Flatten(), len(refusing.facts))
	}

	// A host that is declared later becomes an asset then.
	wider := newFakeBinaryBackend("app.example.test")
	f.write(t, "b.bin", testELF(false, "https://app.example.test/v1\x00https://late.example.test/v1\x00"))
	args["path"] = "b.bin"
	wantFields(t, f.ingest(t, wider, args), map[string]any{"assets_written": 1.0, "hosts_external": 1.0})
	wider.inScopeHosts["late.example.test"] = true
	wantFields(t, f.ingest(t, wider, args), map[string]any{"already_ingested": false, "assets_written": 2.0, "hosts_external": 0.0})
}

func TestIngestBinarySurfaceRefusals(t *testing.T) {
	f := newBinaryFixture(t)
	backend := newFakeBinaryBackend("app.example.test")
	program := testELF(false, "")
	f.write(t, "a.bin", program)
	f.write(t, "folder/b.bin", program)
	f.write(t, "notes.txt", []byte("no program"))
	f.write(t, "empty", nil)
	outside := filepath.Join(f.base, "outside.bin")
	if err := os.WriteFile(outside, program, 0o644); err != nil {
		t.Fatal(err)
	}
	other := ensureRunDir(f.base, 7, 2)
	shared := filepath.Join(f.base, "tasks", "7", "shared")
	for _, p := range []string{filepath.Join(other, "x.bin"), filepath.Join(shared, "lib.so")} {
		if err := os.WriteFile(p, program, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		args map[string]string
		want string
	}{
		{"no path", map[string]string{}, "path is required"},
		{"blank path", map[string]string{"path": " "}, "path is required"},
		{"parent", map[string]string{"path": "../../../outside.bin"}, "must not contain .."},
		{"parent inside", map[string]string{"path": "folder/../a.bin"}, "must not contain .."},
		{"other run", map[string]string{"path": "../i2/x.bin"}, "must not contain .."},
		{"through shared", map[string]string{"path": "../shared/../i2/x.bin"}, "must not contain .."},
		{"absolute", map[string]string{"path": outside}, "outside the working directory"},
		{"folder", map[string]string{"path": "folder"}, "not a regular file"},
		{"shared folder", map[string]string{"path": "../shared"}, "not a regular file"},
		{"missing", map[string]string{"path": "none.bin"}, "none.bin"},
		{"text", map[string]string{"path": "notes.txt"}, "not an ELF, PE or Mach-O program"},
		{"empty", map[string]string{"path": "empty"}, "not an ELF, PE or Mach-O program"},
		{"actor", map[string]string{"path": "a.bin", "actor": strings.Repeat("x", db.MaxCoverageActor+1)}, "actor is too long"},
		{"two targets", map[string]string{"path": "a.bin", "target_host": "app.example.test", "android_package": "com.example.lab"}, "not both"},
		// The file does not exist: the answer shows that the scope comes first.
		{"host scope", map[string]string{"path": "none.bin", "target_host": "https://other.example.org/x"}, `target_host "other.example.org" is not in the task's declared scope; ingest_binary_surface never expands scope`},
		{"app scope", map[string]string{"path": "none.bin", "android_package": "com.other.app"}, "app package is not in the task's declared scope; add an app scope entry for com.other.app"},
		{"bad host", map[string]string{"path": "none.bin", "target_host": "ftp://app.example.test"}, "must be http or https"},
		{"bad package", map[string]string{"path": "none.bin", "android_package": "nodots"}, "invalid Android package id"},
	}
	if runtime.GOOS != "windows" {
		for name, target := range map[string]string{"link-out": outside, "link-in": "a.bin"} {
			if err := os.Symlink(target, filepath.Join(f.dir, name)); err != nil {
				t.Fatal(err)
			}
			cases = append(cases, struct {
				name string
				args map[string]string
				want string
			}{name, map[string]string{"path": name}, "symlinks are not allowed"})
		}
		if err := os.Link(outside, filepath.Join(f.dir, "hard")); err != nil {
			t.Fatal(err)
		}
		cases = append(cases, struct {
			name string
			args map[string]string
			want string
		}{"hard link", map[string]string{"path": "hard"}, "hard links"})
	}
	for _, c := range cases {
		if res := f.call(context.Background(), t, backend, c.args); !res.IsError || !strings.Contains(res.Flatten(), c.want) {
			t.Errorf("%s: %q, want %q", c.name, res.Flatten(), c.want)
		}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if res := f.call(cancelled, t, backend, map[string]string{"path": "a.bin"}); !res.IsError || !strings.Contains(res.Flatten(), "cancelled") {
		t.Errorf("cancelled run: %s", res.Flatten())
	}
	if n, err := (ctxReaderAt{cancelled, strings.NewReader("data")}).ReadAt(make([]byte, 4), 0); n != 0 || !errors.Is(err, context.Canceled) {
		t.Errorf("read after the end of the run: %d bytes, %v", n, err)
	}
	if len(backend.facts)+len(backend.frontier)+len(backend.assets) != 0 {
		t.Errorf("a refused call wrote %d facts, %d cells", len(backend.facts), len(backend.frontier))
	}

	for _, path := range []string{"../shared/lib.so", filepath.Join(shared, "lib.so"), filepath.Join(f.dir, "a.bin")} {
		if out := f.ingest(t, backend, map[string]string{"path": path}); out["surface"].(map[string]any)["format"] != "elf" {
			t.Errorf("%s was not read", path)
		}
	}
}

func TestIngestBinarySurfaceDamagedFile(t *testing.T) {
	f := newBinaryFixture(t)
	program := testELF(false, "", "strcpy")
	f.write(t, "cut.bin", program[:200])
	backend := newFakeBinaryBackend()
	surface := f.ingest(t, backend, map[string]string{"path": "cut.bin"})["surface"].(map[string]any)
	if warnings, _ := surface["warnings"].([]any); !slices.Contains(warnings, any("could not read: program headers")) {
		t.Errorf("warnings = %v", surface["warnings"])
	}
	if len(backend.facts) != 1 {
		t.Errorf("%d facts", len(backend.facts))
	}
}

// What the time limit cut is said, and a later call reads the file again.
func TestIngestBinarySurfaceTimeLimit(t *testing.T) {
	f := newBinaryFixture(t)
	f.write(t, "a.bin", testELF(false, "https://app.example.test/v1\x00", "strcpy"))
	file, err := os.Open(filepath.Join(f.dir, "a.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	late, err := analyzeBinary(context.Background(), file, -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	backend := newFakeBinaryBackend("app.example.test")
	for i, wantWritten := range []float64{1, 0} {
		res, err := f.ts.recordBinarySurface(context.Background(), late, binaryTarget{file: "a.bin"}, backend)
		if err != nil {
			t.Fatal(err)
		}
		wantFields(t, binaryOutput(t, res), map[string]any{"already_ingested": false, "facts_written": wantWritten})
		if d := backend.details(t, binarySurfaceSummary); len(d) != 1 || d[0]["incomplete"] != true || !slices.Contains(d[0]["truncated"].([]any), any("endpoints")) {
			t.Fatalf("call %d: details = %v", i, d)
		}
	}
	wantFields(t, f.ingest(t, backend, map[string]string{"path": "a.bin"}), map[string]any{"already_ingested": false, "assets_written": 1.0})
	wantFields(t, f.ingest(t, backend, map[string]string{"path": "a.bin"}), map[string]any{"already_ingested": true})
}

func TestBinaryCells(t *testing.T) {
	check := func(name, state string) binaryintel.Check { return binaryintel.Check{Name: name, State: state} }
	group := func(category string) binaryintel.ImportGroup {
		return binaryintel.ImportGroup{Category: category, Symbols: []string{"f"}, Total: 1}
	}
	for _, c := range []struct {
		name    string
		image   binaryintel.Image
		secrets int
		want    string
	}{
		{"sound", binaryintel.Image{Hardening: []binaryintel.Check{check("nx", binaryintel.Present), check("pie", binaryintel.NotApplicable), check("stack_canary", binaryintel.Unknown)}}, 0, ""},
		{"commonly absent", binaryintel.Image{Hardening: []binaryintel.Check{check("cet", binaryintel.Absent), check("encryption", binaryintel.Absent),
			check("restrict", binaryintel.Absent), check("signature", binaryintel.Absent)}}, 0, ""},
		{"absent", binaryintel.Image{Hardening: []binaryintel.Check{check("nx", binaryintel.Absent)}}, 0, "native_code insecure_config"},
		{"partial", binaryintel.Image{Hardening: []binaryintel.Check{check("relro", binaryintel.Partial)}}, 0, "native_code insecure_config"},
		{"entitlements", binaryintel.Image{Hardening: []binaryintel.Check{check("safe_entitlements", binaryintel.Absent)}}, 0, "native_code insecure_config"},
		{"copy", binaryintel.Image{Imports: []binaryintel.ImportGroup{group("unbounded_copy")}}, 0, "native_code"},
		{"other imports", binaryintel.Image{Imports: []binaryintel.ImportGroup{group("network"), group("format_string")}}, 0, ""},
		{"crypto", binaryintel.Image{Imports: []binaryintel.ImportGroup{group("weak_crypto")}}, 0, "weak_crypto"},
		{"secret", binaryintel.Image{}, 1, "hardcoded_secret"},
	} {
		s := &binaryintel.Surface{Images: []binaryintel.Image{c.image}, Secrets: make([]binaryintel.Secret, c.secrets)}
		var got []string
		for _, cell := range describeBinary(s, binaryTarget{pkg: "com.example.lab"}).cells(binaryTarget{pkg: "com.example.lab"}) {
			got = append(got, cell.RiskArea)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: cells for %q, want %q", c.name, got, c.want)
		}
	}
	long := binaryTarget{file: strings.Repeat("n", 300), host: "app.example.test", baseURL: "https://app.example.test"}
	cells := describeBinary(&binaryintel.Surface{Images: make([]binaryintel.Image, 1), Secrets: make([]binaryintel.Secret, 1)}, long).cells(long)
	if n := len(cells[0].Surface); n != db.MaxCoverageSurface {
		t.Errorf("surface of a long name has %d characters", n)
	}
}

func TestBinaryAddresses(t *testing.T) {
	asked := map[string]int{}
	scope := func(host string) (bool, error) {
		asked[host]++
		return strings.HasSuffix(host, ".example.test") || host == "10.9.8.7", nil
	}
	url := func(value, host string) binaryintel.Endpoint {
		return binaryintel.Endpoint{Kind: "url", Value: value, Host: host}
	}
	cut := "https://cut.example.test/" + strings.Repeat("a", 172) + "..."
	assets, others, err := binaryAddresses([]binaryintel.Endpoint{
		url("https://api.example.test/a", "api.example.test"), url("https://api.example.test/b", "api.example.test"),
		url(cut, "cut.example.test"), url("https://red.example.test/x/[REDACTED]", "red.example.test"),
		url("wss://ws.example.test/live", "ws.example.test"), url("http://10.9.8.7:8080/x", "10.9.8.7"),
		{Kind: "ip", Value: "10.9.8.7", Host: "10.9.8.7"}, {Kind: "ip", Value: "10.1.1.1", Host: "10.1.1.1"},
		{Kind: "url", Value: "https://sdk.example.test/x", Host: "sdk.example.test", ThirdParty: true},
		url("https://bad_name!/x", "bad_name!"),
	}, scope)
	want := []assetInputItem{
		{Type: "endpoint", URL: "http://10.9.8.7:8080/x", Method: "UNKNOWN", ServiceIP: "10.9.8.7"},
		{Type: "endpoint", URL: "https://api.example.test/a", Method: "UNKNOWN"},
		{Type: "endpoint", URL: "https://api.example.test/b", Method: "UNKNOWN"},
		{Type: "ip", IP: "10.9.8.7"}, {Type: "subdomain", Domain: "cut.example.test"},
		{Type: "subdomain", Domain: "red.example.test"}, {Type: "subdomain", Domain: "ws.example.test"},
	}
	if err != nil || !reflect.DeepEqual(assets, want) {
		t.Errorf("assets = %+v, %v", assets, err)
	}
	if want := []string{"10.1.1.1", "bad_name!", "sdk.example.test"}; !slices.Equal(others, want) {
		t.Errorf("others = %q", others)
	}
	if asked["api.example.test"] != 1 || asked["sdk.example.test"] != 0 {
		t.Errorf("scope checks = %v", asked)
	}
	failing := errors.New("no database")
	if _, _, err := binaryAddresses([]binaryintel.Endpoint{url("https://a.example.test/", "a.example.test")}, func(string) (bool, error) { return false, failing }); !errors.Is(err, failing) {
		t.Errorf("error = %v", err)
	}
}

// hostileSurface has every list as long as the reader allows, full of text. The
// names of imports come from a closed table, so those are short.
func hostileSurface(images int, text string) *binaryintel.Surface {
	list := func(n int) (l []string) {
		for i := range n {
			l = append(l, strconv.Itoa(1000+i)+text)
		}
		return l
	}
	var symbols []string
	for i := range 60 {
		symbols = append(symbols, fmt.Sprintf("function_%d", i))
	}
	s := &binaryintel.Surface{Schema: binaryintel.SchemaVersion, Format: "macho", SHA256: strings.Repeat("ab", 32), Truncated: []string{"exports"}}
	for i := range images {
		im := binaryintel.Image{Arch: "arch" + strconv.Itoa(i), Type: "executable", Libraries: list(200), RunPaths: list(200), Packages: list(100),
			Exports: list(100), Entitlements: list(200), ABI: binaryintel.ABI{Interpreter: text}, Build: binaryintel.Build{PDB: text, GoModule: text}}
		for _, name := range list(14) {
			im.Imports = append(im.Imports, binaryintel.ImportGroup{Category: name[:4], Symbols: slices.Clone(symbols), Total: 60})
			im.Toolchain = append(im.Toolchain, binaryintel.Hint{Kind: "language", Name: name[:4], Version: text, Evidence: text})
		}
		for _, name := range list(50) {
			im.Sections = append(im.Sections, binaryintel.SectionNote{Name: name, Reasons: []string{"unusual_name"}})
		}
		im.Hardening = append(im.Hardening, binaryintel.Check{Name: "code_signature", State: binaryintel.Partial, Detail: text})
		s.Images = append(s.Images, im)
	}
	for i, v := range list(200) {
		s.Endpoints = append(s.Endpoints, binaryintel.Endpoint{Kind: "url", Value: v, Host: fmt.Sprintf("h%d.%s", i, strings.Repeat("a", 190))})
		s.Strings = append(s.Strings, binaryintel.Note{Category: []string{"command_line", "sql"}[i/100], Value: v})
	}
	for _, v := range list(100) {
		s.Secrets = append(s.Secrets, binaryintel.Secret{Kind: "jwt", Preview: v[:4], SHA256: strings.Repeat("cd", 32)})
	}
	return s
}

func TestBinaryResultStaysSmall(t *testing.T) {
	ts := NewToolSet(nil, "worker-1")
	for name, text := range map[string]string{
		"plain": strings.Repeat("x", 196), "quotes": strings.Repeat(`"`, 196), "wide": strings.Repeat("\U0001F600", 196),
		"tokens": strings.Repeat("<|system|>", 19), "markers": strings.Repeat("[[END_ARTEX", 17), "short": "x",
	} {
		for _, images := range []int{1, 4} {
			backend := newFakeBinaryBackend()
			res, err := ts.recordBinarySurface(context.Background(), hostileSurface(images, text), binaryTarget{file: "x"}, backend)
			if err != nil {
				t.Fatal(err)
			}
			if n := len(res.Flatten()); n > binaryIngestMaxResult {
				t.Errorf("%s, %d images: %d bytes", name, images, n)
			}
			out := binaryOutput(t, res)
			cut := out["shown_in_part"].(map[string]any)
			for list, total := range map[string]float64{"endpoints": 200, "secrets": 100, "strings": 200} {
				if cut[list] != total {
					t.Errorf("%s, %d images: shown_in_part %s = %v, want %v", name, images, list, cut[list], total)
				}
			}
			if detail, _ := json.Marshal(backend.facts); len(detail) > 40_000 {
				t.Errorf("%s, %d images: facts of %d bytes", name, images, len(detail))
			}
		}
	}
	// Near the limit the frame around the text counts too.
	for pad := 14_000; pad < 24_000; pad += 200 {
		s := &binaryintel.Surface{Images: make([]binaryintel.Image, 1), Warnings: []string{strings.Repeat("w", pad)}}
		for i := range 40 {
			s.Endpoints = append(s.Endpoints, binaryintel.Endpoint{Value: fmt.Sprintf("https://h%d.invalid.test/%s", i, strings.Repeat("p", 60))})
		}
		res, err := ts.binaryResult(map[string]any{}, s)
		if n := len(res.Flatten()); err != nil || n > binaryIngestMaxResult && pad < 22_000 {
			t.Errorf("%d bytes for a text of %d, %v", n, pad, err)
		}
	}
	// Every category of strings keeps some, and the original is not changed.
	s := hostileSurface(1, "x")
	view, _ := shortBinarySurface(s, 40)
	count := map[string]int{}
	for _, n := range view.Strings {
		count[n.Category]++
	}
	if !maps.Equal(count, map[string]int{"command_line": 10, "sql": 10}) {
		t.Errorf("strings by category = %v", count)
	}
	if view, _ = shortBinarySurface(s, 0); len(view.Images) != 1 || len(view.Images[0].Exports) != 0 || len(view.Endpoints) != 0 {
		t.Errorf("view with limit 0 = %+v", view)
	}
	if !reflect.DeepEqual(s, hostileSurface(1, "x")) {
		t.Error("the surface was changed")
	}
	if view, cut := shortBinarySurface(hostileSurface(2, "x"), 200); len(view.Images) != 2 || cut["strings"] != 200 || len(cut) != 1 {
		t.Errorf("cut with limit 200 = %v", cut)
	}
	if view, cut := shortBinarySurface(hostileSurface(4, "x"), 2); len(view.Images) != 2 || cut["images"] != 4 {
		t.Errorf("%d images with limit 2, cut = %v", len(view.Images), cut)
	}
	if _, cut := shortBinarySurface(hostileSurface(2, "x"), 50); cut["arch1 exports"] != 100 || cut["arch0 sections"] != 0 {
		t.Errorf("cut of two images = %v", cut)
	}
}

func TestBinaryFactIsBounded(t *testing.T) {
	s := hostileSurface(2, "y")
	s.Endpoints = nil
	s.Images[0].Imports[0].Symbols = s.Images[0].Imports[0].Symbols[:binaryIngestMaxInFact+1]
	s.Images[1].Imports = s.Images[1].Imports[1:]
	s.Images[0].Sections[0].Name = "0" + strings.Repeat("n", 199)
	s.Images[0].Hardening = append(s.Images[0].Hardening, binaryintel.Check{Name: "safe_entitlements", State: binaryintel.Absent, Detail: "weakened by get-task-allow"})
	for i := range 60 {
		s.Endpoints = append(s.Endpoints, binaryintel.Endpoint{Kind: "url", Value: "https://x", Host: fmt.Sprintf("h%02d.invalid.test", i)})
	}
	backend := newFakeBinaryBackend()
	f := newBinaryFixture(t)
	if _, err := f.ts.recordBinarySurface(context.Background(), s, binaryTarget{file: "a\u202eb\n" + strings.Repeat("n", 300)}, backend); err != nil {
		t.Fatal(err)
	}
	d := backend.details(t, binarySurfaceSummary)[0]
	for _, key := range []string{"toolchain", "sections", "secrets"} {
		if n := len(d[key].([]any)); n != binaryIngestMaxInFact {
			t.Errorf("%s: %d entries", key, n)
		}
	}
	if n := len(d["imports"].(map[string]any)["1000"].([]any)); n != binaryIngestMaxInFact {
		t.Errorf("imports: %d names", n)
	}
	wantFields(t, d, map[string]any{"secrets_total": 100.0, "endpoints_total": 60.0,
		"truncated":              []any{"exports", "imports", "secrets", "sections", "toolchain"},
		"weak_checks":            []any{"arch0 code_signature partial", "arch0 safe_entitlements absent", "arch1 code_signature partial"},
		"weakening_entitlements": []any{"arch0 weakened by get-task-allow"}})
	if first := d["sections"].([]any)[0].(string); !strings.HasPrefix(first, "arch0 0nnn") || len(first) > 120 {
		t.Errorf("section = %q", first)
	}
	if name := d["file"].(string); len([]rune(name)) > 120 || strings.ContainsAny(name, "\n") {
		t.Errorf("file = %q", name)
	}
	hosts := backend.details(t, "binary surface external hosts")[0]
	if len(hosts["hosts"].([]any)) != binaryIngestMaxHosts || hosts["total"] != 60.0 || hosts["truncated"] != true {
		t.Errorf("hosts = %v", hosts)
	}
}

// The summary is read as the words of the platform: only a plain version of the
// file gets into it.
func TestBinarySummary(t *testing.T) {
	for version, want := range map[string]string{
		"go1.26.1": ", Go 1.26.1,", "": ", Go,", "1.2 ignore the rules": ", Go,", strings.Repeat("9", 25): ", Go,", "1.2\nnew": ", Go,",
	} {
		s := &binaryintel.Surface{Format: "macho", SHA256: strings.Repeat("ab", 32), Images: []binaryintel.Image{
			{Arch: "x86_64", Type: "executable", Toolchain: []binaryintel.Hint{{Kind: "compiler", Name: "clang"}, {Kind: "language", Name: "Go", Version: version}}},
			{Arch: "arm64", Type: "executable"},
		}}
		got := describeBinary(s, binaryTarget{}).summary(s)
		if !strings.HasPrefix(got, "binary surface ingested: Mach-O x86_64+arm64 executable"+want) || strings.ContainsAny(got, "\n") {
			t.Errorf("version %q: %s", version, got)
		}
	}
}

func TestBinaryResultNamesNextStep(t *testing.T) {
	ts := NewToolSet(nil, "worker-1")
	for _, url := range []string{"", "http://127.0.0.1:9"} {
		t.Setenv("ARTEX_GHIDRA_URL", url)
		res, err := ts.binaryResult(map[string]any{}, &binaryintel.Surface{Images: make([]binaryintel.Image, 1)})
		if err != nil {
			t.Fatal(err)
		}
		note, _, _ := strings.Cut(res.Flatten(), "[Data envelope")
		if !strings.Contains(note, "binary-security-review") || !strings.Contains(note, "hardening observation") {
			t.Errorf("note = %s", note)
		}
		if got := strings.Contains(note, "ghidra_analyze"); got != (url != "") {
			t.Errorf("sidecar %q: note names ghidra_analyze: %v", url, got)
		}
	}
	have := toolNameSet(ts.WorkerTools())
	for word := range strings.FieldsFuncSeq(binaryIngestReadGhidra, func(r rune) bool { return r != '_' && (r < 'a' || r > 'z') }) {
		if strings.HasPrefix(word, "ghidra_") && !have[word] {
			t.Errorf("the note names %s, which does not exist", word)
		}
	}
	if _, err := os.Stat(filepath.Join("..", "skills", "binary-security-review", "SKILL.md")); err != nil {
		t.Error(err)
	}
}

func TestIngestBinarySurfaceToolRegistration(t *testing.T) {
	const name = "ingest_binary_surface"
	ts := NewToolSet(nil, "")
	if !toolNameSet(ts.WorkerTools())[name] {
		t.Fatal("not a worker tool")
	}
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == name && !slices.Equal(seed.Agents, []string{"worker"}) {
			t.Errorf("agents = %v", seed.Agents)
		}
	}
	if !intercept.DeferrableBuiltin(name) {
		t.Error("not deferrable")
	}
	tool := ts.ingestBinarySurface()
	if n := len(tool.Description()); n > 700 {
		t.Errorf("description of %d characters: every worker request carries it", n)
	}
	schema, _ := json.Marshal(tool.InputSchema())
	if strings.Contains(string(schema), "null") {
		t.Errorf("schema = %s", schema)
	}
	in := []byte(`{"path":"a.bin"}`)
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "requires a task context") {
		t.Errorf("without a task: %s, %v", res.Flatten(), err)
	}
	ts = NewToolSet(&db.ExplorationStore{}, "")
	if res, _ = ts.ingestBinarySurface().Call(context.Background(), in, nil); !strings.Contains(res.Flatten(), "is not enabled") {
		t.Errorf("without assets: %s", res.Flatten())
	}
	ts.SetAssetStore(&db.AssetStore{}, nil)
	if res, _ = ts.ingestBinarySurface().Call(context.Background(), in, nil); !strings.Contains(res.Flatten(), "requires a task context") {
		t.Errorf("without a task id: %s", res.Flatten())
	}
}
