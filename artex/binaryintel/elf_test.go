package binaryintel

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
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
		{"safe_run_path", Partial, "$ORIGIN", program(func(s *elfSpec) { s.runpath = ref("${ORIGIN}") })},
		{"safe_run_path", Unknown, "check who can write", program(func(s *elfSpec) { s.runpath = ref("/opt/app/lib") })},
		{"safe_run_path", Unknown, "check who can write", program(func(s *elfSpec) { s.runpath = ref("/usr2/lib:/usr/lib") })},
		{"safe_run_path", Partial, "$ORIGIN", program(func(s *elfSpec) { s.runpath = ref("/usr2/lib:$ORIGIN") })},
		{"safe_run_path", Partial, "$ORIGIN", program(func(s *elfSpec) { s.runpath = ref("$ORIGIN:/usr2/lib") })},
		{"safe_run_path", Absent, "empty or relative", program(func(s *elfSpec) { s.runpath = ref("/usr/lib:") })},
		{"safe_run_path", Absent, "empty or relative", program(func(s *elfSpec) { s.runpath = ref("$ORIGIN:lib") })},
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
