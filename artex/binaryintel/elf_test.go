package binaryintel

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const testInterp = "/lib64/ld-linux-x86-64.so.2"

func ref(s string) *string { return &s }

func TestELFHardening(t *testing.T) {
	const pie, now1, now, textrel = 0x08000000, 1, 8, 4
	program := func(change func(*elfSpec)) elfSpec {
		s := elfSpec{interp: testInterp, needed: []string{"libc.so.6"}, imports: []string{"puts"}, symtab: []string{"main"}}
		change(&s)
		return s
	}
	for _, c := range []struct {
		check, state, detail string
		spec                 elfSpec
	}{
		{"pie", Present, "PIE flag", program(func(s *elfSpec) { s.flags1 = pie })},
		{"pie", Present, "with an interpreter", program(func(s *elfSpec) {})},
		{"pie", Absent, "fixed load address", program(func(s *elfSpec) { s.typ = elf.ET_EXEC })},
		{"pie", NotApplicable, "shared library", program(func(s *elfSpec) { s.interp = "" })},
		{"pie", NotApplicable, "shared library", program(func(s *elfSpec) { s.soname = "libc.so.6" })},

		{"nx", Present, "GNU_STACK without", program(func(s *elfSpec) {})},
		{"nx", Absent, "executable stack", program(func(s *elfSpec) { s.stack = elf.PF_X })},
		{"nx", Absent, "executable stack", program(func(s *elfSpec) { s.stack = elf.PF_X; s.wx = true })},
		{"nx", Partial, "segment 0 is writable and executable", program(func(s *elfSpec) { s.wx = true })},
		{"nx", Unknown, "no GNU_STACK", program(func(s *elfSpec) { s.noStack = true })},

		{"relro", Absent, "no GNU_RELRO", program(func(s *elfSpec) { s.bindNow = true })},
		{"relro", Partial, "without BIND_NOW", program(func(s *elfSpec) { s.relro = true })},
		{"relro", Present, "full", program(func(s *elfSpec) { s.relro = true; s.bindNow = true })},
		{"relro", Present, "full", program(func(s *elfSpec) { s.relro = true; s.flags = now })},
		{"relro", Present, "full", program(func(s *elfSpec) { s.relro = true; s.flags1 = now1 })},
		{"relro", Partial, "without a dynamic table", elfSpec{typ: elf.ET_EXEC, static: true, relro: true}},

		{"stack_canary", Present, "refers to", program(func(s *elfSpec) { s.imports = []string{"__stack_chk_fail"} })},
		{"stack_canary", Present, "refers to", program(func(s *elfSpec) { s.exports = []string{"__stack_chk_guard"} })},
		{"stack_canary", Absent, "though the symbol table", program(func(s *elfSpec) {})},
		{"stack_canary", Unknown, "stripped", program(func(s *elfSpec) { s.symtab = nil })},
		{"stack_canary", Unknown, "static", elfSpec{typ: elf.ET_EXEC, static: true, symtab: []string{"main"}}},
		{"stack_canary", Present, "symbol table holds", program(func(s *elfSpec) { s.symtab = []string{"main", "__stack_chk_fail"} })},
		{"stack_canary", Present, "symbol table holds", program(func(s *elfSpec) { s.symtab = []string{"main", "__stack_chk_fail_local"} })},
		{"stack_canary", Present, "symbol table holds", program(func(s *elfSpec) { s.symtab = []string{"main", "__stack_chk_guard"} })},
		{"stack_canary", Absent, "though the symbol table", program(func(s *elfSpec) { s.symtab = []string{"my__stack_chk_fail"} })},
		{"stack_canary", Unknown, "brings it along", elfSpec{typ: elf.ET_EXEC, static: true, symtab: []string{"main", "__stack_chk_fail"}}},
		{"stack_canary", Unknown, "static", elfSpec{typ: elf.ET_EXEC, static: true, symtab: []string{"my__stack_chk_fail"}}},
		{"stack_canary", NotApplicable, "Go", program(func(s *elfSpec) { s.extra = []extraSection{{name: ".gopclntab", data: []byte{1}}} })},
		{"stack_canary", Present, "refers to", program(func(s *elfSpec) {
			s.imports = []string{"__stack_chk_fail"}
			s.extra = []extraSection{{name: ".gopclntab", data: []byte{1}}}
		})},
		{"stack_canary", Unknown, "Rust", program(func(s *elfSpec) { s.comment = "rustc version 1.75.0 (82e1608df 2023-12-21)\x00" })},

		{"fortify", Present, "1 length-checked libc functions imported, 1 in their plain form", program(func(s *elfSpec) { s.imports = []string{"__memcpy_chk", "printf"} })},
		{"fortify", Absent, "2 libc copy", program(func(s *elfSpec) { s.imports = []string{"strcpy", "printf"} })},
		{"fortify", NotApplicable, "no libc copy", program(func(s *elfSpec) {})},
		{"fortify", NotApplicable, "no libc copy", program(func(s *elfSpec) { s.imports = []string{"__stack_chk_fail"} })},
		{"fortify", Absent, "1 libc copy", program(func(s *elfSpec) { s.imports = []string{"vsyslog"} })},
		{"fortify", Unknown, "size of a buffer is not known", program(func(s *elfSpec) { s.imports = []string{"strcpy", "memcpy", "read"} })},
		{"fortify", Unknown, "size of a buffer is not known", program(func(s *elfSpec) {
			s.interp, s.needed, s.imports = "/system/bin/linker64", []string{"libc.so"}, []string{"printf"}
		})},
		{"fortify", NotApplicable, "Rust", program(func(s *elfSpec) {
			s.imports, s.comment = []string{"memcpy"}, "rustc version 1.75.0 (82e1608df 2023-12-21)\x00"
		})},
		{"fortify", Absent, "1 libc copy", program(func(s *elfSpec) {
			s.imports, s.comment = []string{"printf"}, "rustc version 1.75.0 (82e1608df 2023-12-21)\x00"
		})},
		{"fortify", Unknown, "musl", program(func(s *elfSpec) { s.interp, s.imports = "/lib/ld-musl-x86_64.so.1", []string{"printf"} })},
		{"fortify", Unknown, "no dynamic symbols", elfSpec{typ: elf.ET_EXEC, static: true}},
		{"fortify", NotApplicable, "Go", program(func(s *elfSpec) {
			s.imports = []string{"strcpy"}
			s.extra = []extraSection{{name: ".go.buildinfo", data: []byte{1}}}
		})},

		{"cet", Present, "IBT and SHSTK", program(func(s *elfSpec) { s.features = 3 })},
		{"cet", Partial, "IBT without SHSTK", program(func(s *elfSpec) { s.features = 1 })},
		{"cet", Partial, "SHSTK without IBT", program(func(s *elfSpec) { s.features = 2 })},
		{"cet", Absent, "neither IBT", program(func(s *elfSpec) { s.features = 4 })},
		{"cet", Absent, "neither IBT", program(func(s *elfSpec) {})},
		{"cet", Present, "BTI and PAC", program(func(s *elfSpec) { s.features, s.machine = 3, elf.EM_AARCH64 })},
		{"cet", NotApplicable, "architecture", program(func(s *elfSpec) { s.machine = elf.EM_RISCV })},

		{"safe_run_path", Present, "no run path", program(func(s *elfSpec) {})},
		{"safe_run_path", Present, "only system folders", program(func(s *elfSpec) { s.runpath = ref("/usr/lib/app:/lib") })},
		{"safe_run_path", Present, "is empty", program(func(s *elfSpec) { s.runpath = ref("") })},
		{"safe_run_path", Partial, "$ORIGIN", program(func(s *elfSpec) { s.runpath = ref("$ORIGIN/../lib:/usr/lib") })},
		{"safe_run_path", Partial, "$ORIGIN", program(func(s *elfSpec) { s.runpath = ref("$ORIGIN-libs") })},
		{"safe_run_path", Partial, "$ORIGIN", program(func(s *elfSpec) { s.runpath = ref("$ORIGIN.libs/x") })},
		{"safe_run_path", Partial, "$ORIGIN", program(func(s *elfSpec) { s.runpath = ref("${ORIGIN}") })},
		{"safe_run_path", Unknown, "check who can write", program(func(s *elfSpec) { s.runpath = ref("/opt/app/lib") })},
		{"safe_run_path", Unknown, "check who can write", program(func(s *elfSpec) { s.runpath = ref("/usr2/lib:/usr/lib") })},
		{"safe_run_path", Partial, "$ORIGIN", program(func(s *elfSpec) { s.runpath = ref("/usr2/lib:$ORIGIN") })},
		{"safe_run_path", Partial, "$ORIGIN", program(func(s *elfSpec) { s.runpath = ref("$ORIGIN:/usr2/lib") })},
		{"safe_run_path", Absent, "empty or relative", program(func(s *elfSpec) { s.runpath = ref("/usr/lib:") })},
		{"safe_run_path", Absent, "empty or relative", program(func(s *elfSpec) { s.runpath = ref("$ORIGIN:lib") })},
		{"safe_run_path", Absent, "empty or relative", program(func(s *elfSpec) { s.runpath = ref("$ORIGINfoo") })},
		{"safe_run_path", Absent, "empty or relative", program(func(s *elfSpec) { s.runpath = ref("$ORIGIN_lib/x") })},
		{"safe_run_path", Present, "only system folders", program(func(s *elfSpec) { s.rpath = ref("/tmp/legacy"); s.runpath = ref("/usr/lib") })},
		{"safe_run_path", Absent, "every user can write", program(func(s *elfSpec) { s.rpath = ref("/tmp/legacy") })},
		{"safe_run_path", Absent, "every user can write", program(func(s *elfSpec) { s.runpath = ref("/opt/x:/tmp/build") })},
		{"safe_run_path", Absent, "every user can write", program(func(s *elfSpec) { s.runpath = ref("/usr/../var/tmp") })},

		{"no_text_relocations", Present, "no TEXTREL", program(func(s *elfSpec) {})},
		{"no_text_relocations", Absent, "TEXTREL", program(func(s *elfSpec) { s.textrel = true })},
		{"no_text_relocations", Absent, "TEXTREL", program(func(s *elfSpec) { s.flags = textrel })},
		{"no_text_relocations", NotApplicable, "no dynamic table", elfSpec{typ: elf.ET_EXEC, static: true}},
	} {
		s, im := read(t, c.spec.build())
		noWarnings(t, s)
		if got := state(t, im, c.check); got.State != c.state || !strings.Contains(got.Detail, c.detail) {
			t.Errorf("%s: got %s (%s), want %s (%s)", c.check, got.State, got.Detail, c.state, c.detail)
		}
		if len(im.Hardening) != 8 {
			t.Errorf("%d checks", len(im.Hardening))
		}
	}
}

// A run path can be long. The entry that decides may be the last one, and an
// unread end leaves the answer open.
func TestELFLongRunPath(t *testing.T) {
	long := strings.Repeat("/usr/lib/vendor/component:", 100)
	for _, c := range []struct {
		runpath, state string
		entries        int
		cut            bool
	}{
		{long + "/tmp/build/lib", Absent, 101, false},
		{long + "/usr/lib", Present, 101, false},
		{long + long + "/tmp/build/lib", Unknown, maxListed, true},
		{"$ORIGIN:" + long + long, Partial, maxListed, true},
		{"/usr/lib:/usr/" + strings.Repeat("x", 4094) + ":/usr/lib", Unknown, 1, true},
		{"/usr/lib:/opt/" + strings.Repeat("x", 4090), Unknown, 2, false},
		{"/usr/lib:/opt/" + strings.Repeat("x", 4091), Unknown, 1, true},
		{"/usr/lib/" + strings.Repeat("x", maxText) + "/../../../tmp", Absent, 1, false},
		{strings.Repeat(":", 4<<20), Absent, maxListed, true},
	} {
		s, im := read(t, elfSpec{interp: testInterp, runpath: &c.runpath}.build())
		if got := state(t, im, "safe_run_path"); got.State != c.state {
			t.Errorf("%.40s...: %s (%s), want %s", c.runpath, got.State, got.Detail, c.state)
		}
		if len(im.RunPaths) != c.entries || slices.Contains(s.Truncated, "run_paths") != c.cut {
			t.Errorf("%.40s...: %d entries, truncated %q", c.runpath, len(im.RunPaths), s.Truncated)
		}
	}
}

// Every size and byte order gives the same facts, with both hash tables, and
// without section headers what the loader needs is still read.
func TestELFLayouts(t *testing.T) {
	spec := elfSpec{interp: testInterp, needed: []string{"libssl.so.3", "libc.so.6"}, runpath: ref("$ORIGIN:/opt/a"),
		imports: []string{"system", "__isoc99_sscanf", "puts"}, exports: []string{"plugin_init", "a_first"},
		versions: []string{"GLIBC_2.4", "GLIBC_2.34", "GLIBC_2.9", "GLIBC_PRIVATE"}, features: 3,
		buildID: []byte{0xde, 0xad, 0xbe, 0xef}, relro: true, flags1: 0x08000001, symtab: []string{"main"}}
	for _, bits := range []int{32, 64} {
		for _, big := range []bool{false, true} {
			for _, gnu := range []bool{false, true} {
				for _, bare := range []bool{false, true} {
					spec.bits, spec.big, spec.gnuHash, spec.noSections = bits, big, gnu, bare
					t.Run(fmt.Sprintf("%d big=%v gnu=%v bare=%v", bits, big, gnu, bare), func(t *testing.T) {
						s, im := read(t, spec.build())
						noWarnings(t, s)
						order, symbols, sections := "little", Present, 11
						if big {
							order = "big"
						}
						if bare {
							symbols, sections = Unknown, 0
						}
						if s.Format != "elf" || im.Bits != bits || im.ByteOrder != order || im.Arch != "x86_64" || im.Type != "executable" ||
							im.Linking != "dynamic" || im.Symbols != symbols || im.SectionTotal != sections {
							t.Errorf("identity: %+v", im)
						}
						if want := (ABI{Interpreter: testInterp, Libc: "glibc", LibcVersion: "2.34"}); im.ABI != want {
							t.Errorf("abi %+v", im.ABI)
						}
						if im.Build.GNUBuildID != "deadbeef" {
							t.Errorf("build id %q", im.Build.GNUBuildID)
						}
						if !slices.Equal(im.Libraries, []string{"libc.so.6", "libssl.so.3"}) || !slices.Equal(im.RunPaths, []string{"$ORIGIN", "/opt/a"}) {
							t.Errorf("libraries %q, run paths %q", im.Libraries, im.RunPaths)
						}
						if im.ImportTotal != 3 || im.ExportTotal != 2 || !slices.Equal(im.Exports, []string{"a_first", "plugin_init"}) {
							t.Errorf("%d imports, %d exports %q", im.ImportTotal, im.ExportTotal, im.Exports)
						}
						want := []ImportGroup{{"command_execution", []string{"system"}, 1}, {"unbounded_copy", []string{"sscanf"}, 1}}
						if !reflect.DeepEqual(im.Imports, want) {
							t.Errorf("imports %v", im.Imports)
						}
						if cet, relro := state(t, im, "cet"), state(t, im, "relro"); cet.State != Present || relro.State != Present {
							t.Errorf("cet %v, relro %v", cet, relro)
						}
					})
				}
			}
		}
	}
}

// At load address 0 a missing entry of the dynamic table must not be taken for
// the address 0.
func TestELFLoadedAtZero(t *testing.T) {
	for _, gnu := range []bool{false, true} {
		s, im := read(t, elfSpec{atZero: true, gnuHash: gnu, needed: []string{"libc.so.6"}, imports: []string{"system"}, exports: []string{"f"}}.build())
		noWarnings(t, s)
		if im.ImportTotal != 1 || im.ExportTotal != 1 || len(im.Imports) != 1 {
			t.Errorf("gnu=%v: %d imports, %d exports, %v", gnu, im.ImportTotal, im.ExportTotal, im.Imports)
		}
	}
}

func TestELFTypes(t *testing.T) {
	for _, c := range []struct {
		typ, linking string
		spec         elfSpec
	}{
		{"object", "static", elfSpec{typ: elf.ET_REL}},
		{"driver", "static", elfSpec{typ: elf.ET_REL, extra: []extraSection{{name: ".modinfo", data: []byte("license=GPL")}}}},
		{"core", "static", elfSpec{typ: elf.ET_CORE, static: true}},
		{"type 9", "static", elfSpec{typ: 9, static: true}},
		{"executable", "static", elfSpec{typ: elf.ET_EXEC, static: true}},
		{"executable", "static", elfSpec{flags1: 0x08000000}}, // static PIE
		{"executable", "dynamic", elfSpec{flags1: 0x08000000, needed: []string{"libc.so.6"}}},
		{"shared_library", "dynamic", elfSpec{exports: []string{"f"}}},
	} {
		s, im := read(t, c.spec.build())
		if im.Type != c.typ || im.Linking != c.linking {
			t.Errorf("%s %s, want %s %s", im.Type, im.Linking, c.typ, c.linking)
		}
		if unread := slices.Contains(s.Warnings, "could not read: imports of an object file"); unread != (c.spec.typ == elf.ET_REL) {
			t.Errorf("%s: warnings %q", c.typ, s.Warnings)
		}
		if program := c.typ == "executable" || c.typ == "shared_library"; program != (len(im.Hardening) > 0) {
			t.Errorf("%s: checks %v", c.typ, im.Hardening)
		}
	}
}

func TestELFLibc(t *testing.T) {
	for _, c := range []struct {
		want ABI
		spec elfSpec
	}{
		{ABI{Libc: "glibc"}, elfSpec{needed: []string{"libc.so.6"}}},
		{ABI{Libc: "glibc", LibcVersion: "2.17"}, elfSpec{needed: []string{"libm.so.6"}, versions: []string{"GLIBC_2.17"}}},
		{ABI{Libc: "musl"}, elfSpec{needed: []string{"libc.musl-x86_64.so.1"}}},
		{ABI{Libc: "musl", Interpreter: "/lib/ld-musl-armhf.so.1"}, elfSpec{interp: "/lib/ld-musl-armhf.so.1"}},
		{ABI{Libc: "bionic", Interpreter: "/system/bin/linker64"}, elfSpec{interp: "/system/bin/linker64"}},
		{ABI{Libc: "bionic", OS: "android", MinOS: "API 24"}, elfSpec{needed: []string{"libc.so"}, android: 24}},
		{ABI{}, elfSpec{needed: []string{"libfoo.so"}}},
	} {
		if _, im := read(t, c.spec.build()); im.ABI != c.want {
			t.Errorf("got %+v, want %+v", im.ABI, c.want)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		v, than string
		want    bool
	}{
		{"2.34", "2.4", true}, {"2.4", "2.34", false}, {"2.4", "", true}, {"2.4", "2.4", false}, {"2.4.1", "2.4", true},
		{"2.4", "2.4.1", false}, {"3.0", "2.99", true}, {"PRIVATE", "", false}, {"2.x", "2.1", false}, {"", "2.1", false},
		{"3.x", "2.1", false}, {"99.\x1b[31m do this", "2.4", false},
	} {
		if got := newer(c.v, c.than); got != c.want {
			t.Errorf("newer(%q, %q) = %v", c.v, c.than, got)
		}
	}
}

// Headers that lie cost a warning, and what depends on them is unknown, never
// absent.
func TestELFDamagedHeaders(t *testing.T) {
	good := elfSpec{interp: testInterp, needed: []string{"libc.so.6"}, imports: []string{"puts"}, relro: true, symtab: []string{"main"},
		data: make([]byte, (maxHeaders+2)*64)}.build() // so that too many headers still lie in the file
	le := binary.LittleEndian
	dynamic := func(b []byte, tag elf.DynTag, value uint64) {
		for i := 0; i+16 <= len(b); i += 16 {
			if le.Uint64(b[i:]) == uint64(tag) && le.Uint64(b[i+8:]) >= elfBase || tag == elf.DT_STRSZ && le.Uint64(b[i:]) == uint64(tag) {
				le.PutUint64(b[i+8:], value)
				return
			}
		}
		t.Fatalf("no entry %v", tag)
	}
	for _, c := range []struct {
		name, warning string
		unknown       []string
		change        func(b []byte)
	}{
		{"program header place", "program headers", []string{"pie", "nx", "relro", "stack_canary", "fortify", "cet", "safe_run_path", "no_text_relocations"},
			func(b []byte) { le.PutUint64(b[32:], 1<<40) }},
		{"program header count", "program headers", []string{"nx"}, func(b []byte) { le.PutUint16(b[56:], maxHeaders+1) }},
		{"program header size", "program headers", []string{"nx"}, func(b []byte) { le.PutUint16(b[54:], 32) }},
		{"section header place", "section headers", []string{"stack_canary"}, func(b []byte) { le.PutUint64(b[40:], 1<<40) }},
		{"section header count", "section headers", []string{"stack_canary"}, func(b []byte) { le.PutUint64(b[40:], 64); le.PutUint16(b[60:], maxHeaders+1) }},
		{"no section headers though there is a place", "section headers", []string{"stack_canary"}, func(b []byte) { le.PutUint16(b[60:], 0) }},
		{"section names", "section names", nil, func(b []byte) { le.PutUint16(b[62:], 0) }},
		{"dynamic strings", "dynamic strings", []string{"relro", "fortify", "safe_run_path", "no_text_relocations"},
			func(b []byte) { dynamic(b, elf.DT_STRTAB, 1<<50) }},
		{"size of the dynamic strings", "dynamic strings", []string{"relro"}, func(b []byte) { dynamic(b, elf.DT_STRSZ, 1<<50) }},
		{"dynamic symbols", "dynamic symbols", []string{"stack_canary", "fortify"}, func(b []byte) { dynamic(b, elf.DT_SYMTAB, 1<<50) }},
	} {
		b := slices.Clone(good)
		c.change(b)
		s, im := read(t, b)
		if want := []string{"could not read: " + c.warning}; !slices.Equal(s.Warnings, want) {
			t.Errorf("%s: warnings %q, want %q", c.name, s.Warnings, want)
		}
		for _, name := range c.unknown {
			if got := state(t, im, name); got.State != Unknown {
				t.Errorf("%s: %s is %s (%s)", c.name, name, got.State, got.Detail)
			}
		}
	}
}

func TestELFFailClosedParsing(t *testing.T) {
	le := binary.LittleEndian
	findSection := func(b []byte, wantType elf.SectionType) (int, uint64, uint64) {
		shoff := int(le.Uint64(b[40:]))
		shentsize := int(le.Uint16(b[58:]))
		shnum := int(le.Uint16(b[60:]))
		for i := range shnum {
			h := shoff + i*shentsize
			if elf.SectionType(le.Uint32(b[h+4:])) == wantType {
				return h, le.Uint64(b[h+24:]), le.Uint64(b[h+32:])
			}
		}
		t.Fatalf("section type %v not found", wantType)
		return 0, 0, 0
	}
	findSegment := func(b []byte, wantType elf.ProgType) int {
		phoff := int(le.Uint64(b[32:]))
		phentsize := int(le.Uint16(b[54:]))
		phnum := int(le.Uint16(b[56:]))
		for i := range phnum {
			h := phoff + i*phentsize
			if elf.ProgType(le.Uint32(b[h:])) == wantType {
				return h
			}
		}
		t.Fatalf("segment type %v not found", wantType)
		return 0
	}

	// 1. DT_RUNPATH takes precedence over DT_RPATH per ld.so(8), so DT_RPATH must
	// not appear in RunPaths when DT_RUNPATH is present.
	s, im := read(t, elfSpec{interp: testInterp, rpath: ref("/tmp/ignored"), runpath: ref("/usr/lib")}.build())
	noWarnings(t, s)
	if !slices.Equal(im.RunPaths, []string{"/usr/lib"}) {
		t.Errorf("rpath+runpath: got run paths %q, want [/usr/lib]", im.RunPaths)
	}

	// 2. GNU hash with unreadable bucket table must fail closed (not return first).
	gnuBase := elfSpec{interp: testInterp, needed: []string{"libc.so.6"}, imports: []string{"printf"}, exports: []string{"f"}, gnuHash: true, symtab: []string{"main"}}.build()
	_, hashOff, _ := findSection(gnuBase, elf.SHT_GNU_HASH)
	bBadBuckets := slices.Clone(gnuBase)
	le.PutUint32(bBadBuckets[hashOff:], 0x10000000) // bucket count past file end
	s, im = read(t, bBadBuckets)
	if !slices.Contains(s.Warnings, "could not read: dynamic symbols") {
		t.Errorf("gnu hash bad buckets: warnings %q", s.Warnings)
	}
	for _, check := range []string{"stack_canary", "fortify"} {
		if got := state(t, im, check); got.State != Unknown {
			t.Errorf("gnu hash bad buckets: %s got %s (%s), want %s", check, got.State, got.Detail, Unknown)
		}
	}

	// 3. GNU hash whose chain is truncated before the odd terminator must fail closed.
	bCutChain := slices.Clone(gnuBase)
	// Header: nbuckets(4), symoffset(4), bloom_size(4), bloom_shift(4), bloom[1](8), bucket[1](4), chain[0](4)
	chainOff := hashOff + 16 + 8 + 4
	le.PutUint32(bCutChain[chainOff:], 0x1000) // clear odd terminator bit
	// Point PT_DYNAMIC's DT_GNU_HASH near EOF so chain walk hits EOF before odd bit.
	// Simpler: move .gnu.hash header+bloom+bucket+even-chain to the very end of the file.
	tail := uint64(len(bCutChain))
	bCutChain = append(bCutChain, bCutChain[hashOff:chainOff+4]...)
	// Update PT_LOAD p_filesz/p_memsz to cover tail and point DT_GNU_HASH at elfBase+tail.
	loadH := findSegment(bCutChain, elf.PT_LOAD)
	le.PutUint64(bCutChain[loadH+32:], uint64(len(bCutChain)))
	le.PutUint64(bCutChain[loadH+40:], uint64(len(bCutChain)))
	dynH := findSegment(bCutChain, elf.PT_DYNAMIC)
	dynOff := le.Uint64(bCutChain[dynH+8:])
	dynSz := le.Uint64(bCutChain[dynH+32:])
	for p := dynOff; p+16 <= dynOff+dynSz; p += 16 {
		if elf.DynTag(le.Uint64(bCutChain[p:])) == elf.DT_GNU_HASH {
			le.PutUint64(bCutChain[p+8:], elfBase+tail)
			break
		}
	}
	s, im = read(t, bCutChain)
	if !slices.Contains(s.Warnings, "could not read: dynamic symbols") {
		t.Errorf("gnu hash truncated chain: warnings %q", s.Warnings)
	}
	for _, check := range []string{"stack_canary", "fortify"} {
		if got := state(t, im, check); got.State != Unknown {
			t.Errorf("gnu hash truncated chain: %s got %s (%s), want %s", check, got.State, got.Detail, Unknown)
		}
	}

	// 4. Truncated PT_DYNAMIC (> maxHeaders entries without DT_NULL) must warn and fail closed
	// even when DT_STRTAB/DT_STRSZ appear before the cap.
	bWideDyn := elfSpec{interp: testInterp, needed: []string{"libc.so.6"}, relro: true, data: make([]byte, (maxHeaders+4)*16)}.build()
	dynH2 := findSegment(bWideDyn, elf.PT_DYNAMIC)
	origDynOff := le.Uint64(bWideDyn[dynH2+8:])
	origDynSz := le.Uint64(bWideDyn[dynH2+32:])
	var strtabVal, strszVal uint64
	for p := origDynOff; p+16 <= origDynOff+origDynSz; p += 16 {
		switch elf.DynTag(le.Uint64(bWideDyn[p:])) {
		case elf.DT_STRTAB:
			strtabVal = le.Uint64(bWideDyn[p+8:])
		case elf.DT_STRSZ:
			strszVal = le.Uint64(bWideDyn[p+8:])
		}
	}
	var rodataOff uint64
	shoff := int(le.Uint64(bWideDyn[40:]))
	shentsize := int(le.Uint16(bWideDyn[58:]))
	shnum := int(le.Uint16(bWideDyn[60:]))
	for i := range shnum {
		h := shoff + i*shentsize
		if le.Uint64(bWideDyn[h+32:]) == uint64((maxHeaders+4)*16) {
			rodataOff = le.Uint64(bWideDyn[h+24:])
			break
		}
	}
	le.PutUint64(bWideDyn[rodataOff:], uint64(elf.DT_STRTAB))
	le.PutUint64(bWideDyn[rodataOff+8:], strtabVal)
	le.PutUint64(bWideDyn[rodataOff+16:], uint64(elf.DT_STRSZ))
	le.PutUint64(bWideDyn[rodataOff+24:], strszVal)
	for i := 2; i < maxHeaders+2; i++ {
		le.PutUint64(bWideDyn[rodataOff+uint64(i)*16:], uint64(elf.DT_DEBUG))
		le.PutUint64(bWideDyn[rodataOff+uint64(i)*16+8:], 0)
	}
	// Hidden past the cap: DT_TEXTREL followed by DT_NULL.
	le.PutUint64(bWideDyn[rodataOff+uint64(maxHeaders+2)*16:], uint64(elf.DT_TEXTREL))
	le.PutUint64(bWideDyn[rodataOff+uint64(maxHeaders+3)*16:], uint64(elf.DT_NULL))
	le.PutUint64(bWideDyn[dynH2+8:], rodataOff)
	le.PutUint64(bWideDyn[dynH2+32:], uint64((maxHeaders+4)*16))
	s, im = read(t, bWideDyn)
	if !slices.Contains(s.Warnings, "could not read: dynamic table") {
		t.Errorf("wide dynamic table: warnings %q", s.Warnings)
	}
	for _, check := range []string{"relro", "safe_run_path", "no_text_relocations"} {
		if got := state(t, im, check); got.State != Unknown {
			t.Errorf("wide dynamic table: %s got %s (%s), want %s", check, got.State, got.Detail, Unknown)
		}
	}

	// 5. Unreadable / truncated GNU notes and properties must warn and report cet as Unknown.
	noteBase := elfSpec{interp: testInterp, buildID: []byte{1, 2, 3, 4}}.build()
	noteSeg := findSegment(noteBase, elf.PT_NOTE)
	noteSec, _, _ := findSection(noteBase, elf.SHT_NOTE)
	for name, mutate := range map[string]func([]byte){
		"unreadable offset": func(b []byte) {
			le.PutUint64(b[noteSeg+8:], 1<<40)
			le.PutUint64(b[noteSec+24:], 1<<40)
		},
		"truncated desc": func(b []byte) {
			off := le.Uint64(b[noteSeg+8:])
			le.PutUint32(b[off+4:], 0x4000) // descsz larger than note size
		},
		"oversized note": func(b []byte) {
			le.PutUint64(b[noteSeg+32:], (64<<10)+32)
			le.PutUint64(b[noteSec+32:], (64<<10)+32)
		},
	} {
		b := slices.Clone(noteBase)
		if name == "oversized note" {
			b = append(b, make([]byte, 64<<10)...)
		}
		mutate(b)
		s, im = read(t, b)
		if !slices.Contains(s.Warnings, "could not read: notes") {
			t.Errorf("note %s: warnings %q", name, s.Warnings)
		}
		if got := state(t, im, "cet"); got.State != Unknown {
			t.Errorf("note %s: cet got %s (%s), want %s", name, got.State, got.Detail, Unknown)
		}
	}
	propBase := elfSpec{interp: testInterp, features: 4}.build() // non-IBT/SHSTK property
	propSeg := findSegment(propBase, elf.PT_NOTE)
	propOff := le.Uint64(propBase[propSeg+8:])
	// Note header (12) + "GNU\0" (4) = desc at propOff+16; corrupt first property's datasz.
	le.PutUint32(propBase[propOff+16+4:], 0x4000)
	s, im = read(t, propBase)
	if !slices.Contains(s.Warnings, "could not read: notes") {
		t.Errorf("truncated gnu property: warnings %q", s.Warnings)
	}
	if got := state(t, im, "cet"); got.State != Unknown {
		t.Errorf("truncated gnu property: cet got %s (%s), want %s", got.State, got.Detail, Unknown)
	}

	// 6. Unreadable .strtab must warn and report stack_canary as Unknown instead of Absent.
	bBadStr := elfSpec{interp: testInterp, needed: []string{"libc.so.6"}, imports: []string{"puts"}, symtab: []string{"main"}}.build()
	// Locate .strtab section header (the SHT_STRTAB right after SHT_SYMTAB).
	symH, _, _ := findSection(bBadStr, elf.SHT_SYMTAB)
	strH := symH + int(le.Uint16(bBadStr[58:]))
	le.PutUint64(bBadStr[strH+24:], 1<<40) // .strtab sh_offset outside file
	s, im = read(t, bBadStr)
	if !slices.Contains(s.Warnings, "could not read: symbol strings") {
		t.Errorf("bad strtab: warnings %q", s.Warnings)
	}
	if got := state(t, im, "stack_canary"); got.State != Unknown {
		t.Errorf("bad strtab: stack_canary got %s (%s), want %s", got.State, got.Detail, Unknown)
	}

	// 7. GNU ld empty-table sentinel (symoffset == 1, empty bucket) must fail closed,
	// while a full-count imports-only GNU hash table still reads all imports.
	impOnly := elfSpec{interp: testInterp, needed: []string{"libc.so.6"}, imports: []string{"printf", "system"}, gnuHash: true, symtab: []string{"main"}}.build()
	s, im = read(t, impOnly)
	noWarnings(t, s)
	if im.ImportTotal != 2 {
		t.Errorf("imports-only gnu hash: ImportTotal=%d, want 2", im.ImportTotal)
	}
	bSentinel := slices.Clone(impOnly)
	_, sentHashOff, _ := findSection(bSentinel, elf.SHT_GNU_HASH)
	le.PutUint32(bSentinel[sentHashOff+4:], 1) // symoffset = 1 sentinel
	s, im = read(t, bSentinel)
	if !slices.Contains(s.Warnings, "could not read: dynamic symbols") {
		t.Errorf("gnu hash sentinel: warnings %q", s.Warnings)
	}
	for _, check := range []string{"stack_canary", "fortify"} {
		if got := state(t, im, check); got.State != Unknown {
			t.Errorf("gnu hash sentinel: %s got %s (%s), want %s", check, got.State, got.Detail, Unknown)
		}
	}

	// 8. Two distinct GNU property notes with masks 1 and 2 must NOT combine to Present (3).
	twoNote := elfSpec{interp: testInterp, features: 1}.build()
	twoSeg := findSegment(twoNote, elf.PT_NOTE)
	twoSec, twoOff, twoSz := findSection(twoNote, elf.SHT_NOTE)
	secondNote := slices.Clone(twoNote[twoOff : twoOff+twoSz])
	// Second property entry's feature value sits at desc + 16 + 8 = note + 16 + 24.
	le.PutUint32(secondNote[16+24:], 2)
	combinedOff := uint64(len(twoNote))
	twoNote = append(twoNote, twoNote[twoOff:twoOff+twoSz]...)
	twoNote = append(twoNote, secondNote...)
	le.PutUint64(twoNote[twoSeg+8:], combinedOff)
	le.PutUint64(twoNote[twoSeg+32:], twoSz*2)
	le.PutUint64(twoNote[twoSec+24:], combinedOff)
	le.PutUint64(twoNote[twoSec+32:], twoSz*2)
	s, im = read(t, twoNote)
	if !slices.Contains(s.Warnings, "could not read: notes") {
		t.Errorf("conflicting gnu property notes: warnings %q", s.Warnings)
	}
	if got := state(t, im, "cet"); got.State != Unknown {
		t.Errorf("conflicting gnu property notes: cet got %s (%s), want %s", got.State, got.Detail, Unknown)
	}

	// 9. Zero-sized SHT_NOTE sections must not exhaust maxNoteParts or mark notes unread.
	emptyNotes := make([]extraSection, 0, maxNoteParts)
	for i := range maxNoteParts {
		emptyNotes = append(emptyNotes, extraSection{name: fmt.Sprintf(".note.empty.%d", i), data: nil, mem: 0})
	}
	bEmptyNotes := elfSpec{interp: testInterp, features: 1, extra: emptyNotes}.build()
	// Convert the empty extra sections to SHT_NOTE with sh_size = 0.
	shoffE := int(le.Uint64(bEmptyNotes[40:]))
	shentsizeE := int(le.Uint16(bEmptyNotes[58:]))
	shnumE := int(le.Uint16(bEmptyNotes[60:]))
	for i := range shnumE {
		h := shoffE + i*shentsizeE
		if elf.SectionType(le.Uint32(bEmptyNotes[h+4:])) == elf.SHT_NOBITS && le.Uint64(bEmptyNotes[h+32:]) == 0 {
			le.PutUint32(bEmptyNotes[h+4:], uint32(elf.SHT_NOTE))
		}
	}
	s, im = read(t, bEmptyNotes)
	noWarnings(t, s)
	if got := state(t, im, "cet"); got.State != Partial {
		t.Errorf("empty SHT_NOTE flood: cet got %s (%s), want %s", got.State, got.Detail, Partial)
	}

	// 10. 8-byte aligned 64-bit note segment/section (e.g., 4-byte build-ID followed
	// by 4 bytes of padding and a GNU property note) must parse cleanly without warnings.
	bAlign8 := elfSpec{interp: testInterp, features: 1}.build()
	seg8 := findSegment(bAlign8, elf.PT_NOTE)
	sec8, propOff8, propSz8 := findSection(bAlign8, elf.SHT_NOTE)
	var notes8 []byte
	notes8 = le.AppendUint32(notes8, 4) // namesz = len("GNU\0")
	notes8 = le.AppendUint32(notes8, 4) // descsz = 4-byte build ID
	notes8 = le.AppendUint32(notes8, 3) // NT_GNU_BUILD_ID
	notes8 = append(notes8, "GNU\x00"...)
	notes8 = append(notes8, 0xde, 0xad, 0xbe, 0xef)
	notes8 = append(notes8, 0, 0, 0, 0) // 8-byte alignment padding
	notes8 = append(notes8, bAlign8[propOff8:propOff8+propSz8]...)
	off8 := uint64(len(bAlign8))
	bAlign8 = append(bAlign8, notes8...)
	le.PutUint64(bAlign8[seg8+8:], off8)
	le.PutUint64(bAlign8[seg8+32:], uint64(len(notes8)))
	le.PutUint64(bAlign8[seg8+48:], 8) // p_align = 8
	le.PutUint64(bAlign8[sec8+24:], off8)
	le.PutUint64(bAlign8[sec8+32:], uint64(len(notes8)))
	le.PutUint64(bAlign8[sec8+48:], 8) // sh_addralign = 8
	s, im = read(t, bAlign8)
	noWarnings(t, s)
	if im.Build.GNUBuildID != "deadbeef" {
		t.Errorf("8-byte aligned notes: buildID=%q, want deadbeef", im.Build.GNUBuildID)
	}
	if got := state(t, im, "cet"); got.State != Partial {
		t.Errorf("8-byte aligned notes: cet got %s (%s), want %s", got.State, got.Detail, Partial)
	}

	// 11. Trailing non-zero partial note/property headers must fail closed as Unknown,
	// while trailing all-zero padding stays clean.
	bTrailNote := slices.Clone(noteBase)
	trailNoteSeg := findSegment(bTrailNote, elf.PT_NOTE)
	trailNoteSec, trailNoteOff, trailNoteSz := findSection(bTrailNote, elf.SHT_NOTE)
	// Append 4 zero bytes: should stay clean (Absent, no warnings).
	zeroPadOff := uint64(len(bTrailNote))
	bTrailNote = append(bTrailNote, bTrailNote[trailNoteOff:trailNoteOff+trailNoteSz]...)
	bTrailNote = append(bTrailNote, 0, 0, 0, 0)
	le.PutUint64(bTrailNote[trailNoteSeg+8:], zeroPadOff)
	le.PutUint64(bTrailNote[trailNoteSeg+32:], trailNoteSz+4)
	le.PutUint64(bTrailNote[trailNoteSec+24:], zeroPadOff)
	le.PutUint64(bTrailNote[trailNoteSec+32:], trailNoteSz+4)
	s, im = read(t, bTrailNote)
	noWarnings(t, s)
	if got := state(t, im, "cet"); got.State != Absent {
		t.Errorf("trailing zero-padded note: cet got %s (%s), want %s", got.State, got.Detail, Absent)
	}
	// Replace trailing padding with a non-zero partial 4-byte note header: must warn and report Unknown.
	bTrailNote[len(bTrailNote)-4] = 4
	s, im = read(t, bTrailNote)
	if !slices.Contains(s.Warnings, "could not read: notes") {
		t.Errorf("trailing partial note header: warnings %q", s.Warnings)
	}
	if got := state(t, im, "cet"); got.State != Unknown {
		t.Errorf("trailing partial note header: cet got %s (%s), want %s", got.State, got.Detail, Unknown)
	}

	// Trailing non-zero partial property header (< 8 bytes) inside NT_GNU_PROPERTY_TYPE_0.
	bTrailProp := elfSpec{interp: testInterp, features: 4}.build()
	tpSeg := findSegment(bTrailProp, elf.PT_NOTE)
	tpSec, tpOff, tpSz := findSection(bTrailProp, elf.SHT_NOTE)
	rawPropNote := slices.Clone(bTrailProp[tpOff : tpOff+tpSz])
	origDescSz := le.Uint32(rawPropNote[4:])
	le.PutUint32(rawPropNote[4:], origDescSz+4)
	rawPropNote = append(rawPropNote, 0x02, 0x00, 0x00, 0xc0) // truncated 4-byte property header
	tpNewOff := uint64(len(bTrailProp))
	bTrailProp = append(bTrailProp, rawPropNote...)
	le.PutUint64(bTrailProp[tpSeg+8:], tpNewOff)
	le.PutUint64(bTrailProp[tpSeg+32:], uint64(len(rawPropNote)))
	le.PutUint64(bTrailProp[tpSec+24:], tpNewOff)
	le.PutUint64(bTrailProp[tpSec+32:], uint64(len(rawPropNote)))
	s, im = read(t, bTrailProp)
	if !slices.Contains(s.Warnings, "could not read: notes") {
		t.Errorf("trailing partial property header: warnings %q", s.Warnings)
	}
	if got := state(t, im, "cet"); got.State != Unknown {
		t.Errorf("trailing partial property header: cet got %s (%s), want %s", got.State, got.Detail, Unknown)
	}
}

type onReadAt struct {
	io.ReaderAt
	onRead func(off int64)
}

func (r *onReadAt) ReadAt(p []byte, off int64) (int, error) {
	if r.onRead != nil {
		r.onRead(off)
	}
	return r.ReaderAt.ReadAt(p, off)
}

func TestELFCanaryDeadline(t *testing.T) {
	// 1. When the deadline expires mid-scan of .strtab (after checking
	// __stack_chk_fail, before reaching __stack_chk_guard), stack_canary must
	// fail closed as Unknown with a timeout warning instead of Absent.
	guardFile := elfSpec{
		interp:  testInterp,
		needed:  []string{"libc.so.6"},
		imports: []string{"puts"},
		symtab:  []string{"main", "__stack_chk_guard"},
	}.build()
	a := &analysis{warnings: map[string]bool{}, truncated: map[string]bool{}}
	im := a.newImage(bytes.NewReader(guardFile), 0, int64(len(guardFile)))
	if !im.openELF() {
		t.Fatal("openELF failed")
	}
	im.scanned = true
	im.page = nil
	im.r = &onReadAt{
		ReaderAt: im.r,
		onRead: func(off int64) {
			if uint64(off) >= im.elf.strtab.off && uint64(off) < im.elf.strtab.off+im.elf.strtab.size {
				a.deadline = time.Unix(1, 0)
			}
		},
	}
	im.elfChecks()
	if got := state(t, im.Image, "stack_canary"); got.State != Unknown {
		t.Errorf("mid-scan deadline: stack_canary got %s (%s), want %s", got.State, got.Detail, Unknown)
	}
	if !a.warnings["time limit reached before: the end of symbol strings"] {
		t.Errorf("mid-scan deadline: missing timeout warning, got %v", a.warnings)
	}

	// 1b. Deadline expiring mid-region across 1 MiB chunks in contains() must
	// stop before the second chunk and report incomplete even when the symbol
	// lies in the second chunk.
	big := make([]byte, (1<<20)+64)
	copy(big[(1<<20)+8:], "\x00__stack_chk_guard\x00")
	aChunk := &analysis{warnings: map[string]bool{}, truncated: map[string]bool{}}
	imChunk := aChunk.newImage(&onReadAt{
		ReaderAt: bytes.NewReader(big),
		onRead:   func(off int64) { aChunk.deadline = time.Unix(1, 0) },
	}, 0, int64(len(big)))
	if found, complete := imChunk.contains(region{off: 0, size: uint64(len(big))}, "\x00__stack_chk_guard\x00"); found || complete {
		t.Errorf("multi-chunk deadline: contains() = (%v, %v), want (false, false)", found, complete)
	}

	// 2. If a canary symbol is already found in the chunk read right as the
	// deadline expires, preserve the positive result without a timeout warning.
	failFile := elfSpec{
		interp:  testInterp,
		needed:  []string{"libc.so.6"},
		imports: []string{"puts"},
		symtab:  []string{"main", "__stack_chk_fail"},
	}.build()
	a2 := &analysis{warnings: map[string]bool{}, truncated: map[string]bool{}}
	im2 := a2.newImage(bytes.NewReader(failFile), 0, int64(len(failFile)))
	if !im2.openELF() {
		t.Fatal("openELF failed")
	}
	im2.scanned = true
	im2.page = nil
	im2.r = &onReadAt{
		ReaderAt: im2.r,
		onRead: func(off int64) {
			if uint64(off) >= im2.elf.strtab.off && uint64(off) < im2.elf.strtab.off+im2.elf.strtab.size {
				a2.deadline = time.Unix(1, 0)
			}
		},
	}
	im2.elfChecks()
	if got := state(t, im2.Image, "stack_canary"); got.State != Present {
		t.Errorf("found before deadline: stack_canary got %s (%s), want %s", got.State, got.Detail, Present)
	}
	if len(a2.warnings) != 0 {
		t.Errorf("found before deadline: unexpected warnings %v", a2.warnings)
	}

	// 3. A canary already observed in dynamic imports is preserved even if the
	// deadline has already expired before elfChecks runs.
	dynFile := elfSpec{
		interp:  testInterp,
		needed:  []string{"libc.so.6"},
		imports: []string{"__stack_chk_fail"},
		symtab:  []string{"main"},
	}.build()
	a3 := &analysis{warnings: map[string]bool{}, truncated: map[string]bool{}}
	im3 := a3.newImage(bytes.NewReader(dynFile), 0, int64(len(dynFile)))
	if !im3.openELF() {
		t.Fatal("openELF failed")
	}
	im3.scanned = true
	a3.deadline = time.Unix(1, 0)
	im3.elfChecks()
	if got := state(t, im3.Image, "stack_canary"); got.State != Present {
		t.Errorf("dynamic import before deadline: stack_canary got %s (%s), want %s", got.State, got.Detail, Present)
	}
	if len(a3.warnings) != 0 {
		t.Errorf("dynamic import before deadline: unexpected warnings %v", a3.warnings)
	}
}
