package binaryintel

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	dynamicBase   = 0x40
	highEntropyVA = 0x20
	nxCompat      = 0x100
	noSEH         = 0x400
	guardCF       = 0x4000
)

func TestPEHardening(t *testing.T) {
	kernel := []peImport{{dll: "KERNEL32.dll", names: []string{"ExitProcess"}}}
	for _, c := range []struct {
		check, state, detail string
		spec                 peSpec
	}{
		{"aslr", Present, "DYNAMIC_BASE", peSpec{dllFlags: dynamicBase}},
		{"aslr", Absent, "not set", peSpec{}},
		{"aslr", Absent, "relocations were removed", peSpec{dllFlags: dynamicBase, flags: 1}},
		{"high_entropy_va", Present, "HIGH_ENTROPY_VA", peSpec{dllFlags: dynamicBase | highEntropyVA}},
		{"high_entropy_va", Absent, "not set", peSpec{dllFlags: dynamicBase}},
		{"high_entropy_va", Absent, "without ASLR", peSpec{dllFlags: highEntropyVA}},
		{"high_entropy_va", NotApplicable, "32-bit", peSpec{pe32: true, dllFlags: dynamicBase | highEntropyVA}},
		{"dep", Present, "NX_COMPAT", peSpec{dllFlags: nxCompat}},
		{"dep", Partial, "64-bit processes anyway", peSpec{}},
		{"dep", Absent, "not set", peSpec{pe32: true}},
		{"signature", Absent, "catalogue", peSpec{}},
		{"signature", Present, "not verified", peSpec{cert: make([]byte, 64)}},
		{"cfg", Absent, "not set", peSpec{config: true, guard: 0x100}},
		{"cfg", Partial, "does not say", peSpec{dllFlags: guardCF, config: true}},
		{"cfg", Partial, "does not say", peSpec{dllFlags: guardCF}},
		{"cfg", Present, "calls are checked", peSpec{dllFlags: guardCF, config: true, guard: 0x500}},
		{"cfg", Present, "calls are checked", peSpec{pe32: true, dllFlags: guardCF, config: true, guard: 0x100}},
		{"cfg", NotApplicable, "managed", peSpec{clr: 1, dllFlags: guardCF}},
		{"cfg", Absent, "not set", peSpec{clr: 2}}, // mixed code
		{"cet", Present, "CET_COMPAT", peSpec{exFlags: 1}},
		{"cet", Absent, "no CET_COMPAT", peSpec{exFlags: 2, pdb: "x.pdb"}},
		{"cet", NotApplicable, "x86", peSpec{machine: 0xaa64, exFlags: 1}},
		{"safe_seh", NotApplicable, "32-bit x86", peSpec{config: true, handlers: 2}},
		{"safe_seh", Present, "2 handlers", peSpec{pe32: true, config: true, handlers: 2}},
		{"safe_seh", Absent, "no handler table", peSpec{pe32: true, config: true, handlers: 2, noHandlerTable: true}},
		{"safe_seh", Present, "NO_SEH", peSpec{pe32: true, dllFlags: noSEH}},
		{"safe_seh", Absent, "no handler table", peSpec{pe32: true, config: true, cookie: 1}},
		{"safe_seh", NotApplicable, "managed", peSpec{pe32: true, clr: 1}},
		{"gs_cookie", Present, "security cookie", peSpec{config: true, cookie: peBase + 0x3000}},
		{"gs_cookie", Present, "security cookie", peSpec{pe32: true, config: true, cookie: peBase + 0x3000}},
		{"gs_cookie", Present, "stack check function", peSpec{imports: []peImport{{dll: "libssp-0.dll", names: []string{"__stack_chk_fail"}}}}},
		{"gs_cookie", Absent, "no security cookie", peSpec{config: true, handlers: 1}},
		{"gs_cookie", Absent, "no security cookie", peSpec{rich: true}},
		{"gs_cookie", Unknown, "not a Microsoft build", peSpec{imports: kernel}},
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

func TestPEFacts(t *testing.T) {
	for _, pe32 := range []bool{false, true} {
		for _, small := range []bool{false, true} {
			s, im := read(t, peSpec{pe32: pe32, smallAlign: small, flags: 0x2000, pdb: `C:\Users\builder\src\agent.pdb`, rich: true,
				imports: []peImport{
					{dll: "KERNEL32.dll", names: []string{"CreateProcessW", "LoadLibraryExA", "ExitProcess"}},
					{dll: "WS2_32.dll", names: []string{"#23", "#115"}},
					{dll: "ADVAPI32.dll", names: []string{"RegSetValueExW"}, delay: true},
				}, exports: []string{"DllMain", "Aaa"}, unnamed: 2}.build())
			noWarnings(t, s)
			arch, bits := "x86_64", 64
			if pe32 {
				arch, bits = "x86", 32
			}
			if s.Format != "pe" || im.Arch != arch || im.Bits != bits || im.ByteOrder != "little" || im.Type != "shared_library" ||
				im.Linking != "dynamic" || im.Symbols != "stripped" || im.SectionTotal != 2 {
				t.Errorf("identity %+v", im)
			}
			if want := (ABI{Subsystem: "windows_console", MinOS: "6.1"}); im.ABI != want {
				t.Errorf("abi %+v", im.ABI)
			}
			if im.Build.PDB != "agent.pdb" {
				t.Errorf("pdb %q", im.Build.PDB)
			}
			if !slices.Equal(im.Libraries, []string{"advapi32.dll", "kernel32.dll", "ws2_32.dll"}) {
				t.Errorf("libraries %q", im.Libraries)
			}
			want := []ImportGroup{{"command_execution", []string{"CreateProcess"}, 1}, {"dynamic_code", []string{"LoadLibraryEx"}, 1},
				{"network", []string{"ws2_32.dll#115", "ws2_32.dll#23"}, 2}, {"system_configuration", []string{"RegSetValueEx"}, 1}}
			if im.ImportTotal != 6 || !reflect.DeepEqual(im.Imports, want) {
				t.Errorf("%d imports %v", im.ImportTotal, im.Imports)
			}
			if im.ExportTotal != 4 || !slices.Equal(im.Exports, []string{"Aaa", "DllMain"}) {
				t.Errorf("%d exports %q", im.ExportTotal, im.Exports)
			}
			if h, _ := hintOf(im, "Microsoft C/C++"); h.Kind != "compiler" || h.Evidence != "Rich header with 2 tools, highest build 33133" {
				t.Errorf("rich header %+v", h)
			}
			if h, _ := hintOf(im, "PE linker"); h.Version != "14.36" {
				t.Errorf("linker %+v", h)
			}
		}
	}
}

func TestPETypes(t *testing.T) {
	ntoskrnl := []peImport{{dll: "ntoskrnl.exe", names: []string{"IoCreateDevice"}}}
	for _, c := range []struct {
		typ, subsystem string
		spec           peSpec
	}{
		{"executable", "windows_console", peSpec{}},
		{"executable", "windows_gui", peSpec{subsystem: 2}},
		{"driver", "native", peSpec{subsystem: 1, imports: ntoskrnl}},
		{"executable", "native", peSpec{subsystem: 1}},
		{"executable", "windows_console", peSpec{imports: ntoskrnl}},
		{"driver", "efi_runtime_driver", peSpec{subsystem: 12}},
		{"executable", "", peSpec{subsystem: 99}},
	} {
		if _, im := read(t, c.spec.build()); im.Type != c.typ || im.ABI.Subsystem != c.subsystem {
			t.Errorf("%s %s, want %s %s", im.Type, im.ABI.Subsystem, c.typ, c.subsystem)
		}
	}
}

func TestPEManagedAndSymbols(t *testing.T) {
	s, im := read(t, peSpec{clr: 1, coff: []string{".debug_information"}, extra: []extraSection{{name: "/4", data: []byte("x"), flags: 0xe0000020}}}.build())
	noWarnings(t, s)
	if h, _ := hintOf(im, ".NET"); h.Kind != "runtime" || h.Version != "v4.0.30319" {
		t.Errorf("runtime %+v", h)
	}
	if im.Symbols != Present {
		t.Errorf("symbols %s", im.Symbols)
	}
	if len(im.Sections) != 1 || im.Sections[0].Name != ".debug_information" {
		t.Errorf("long section name: %+v", im.Sections)
	}
}

// Certificates carry the addresses of their authority. They say nothing about
// the program.
func TestPECertificateAddresses(t *testing.T) {
	spec := peSpec{data: []byte("https://api.vendor.test/v1\x00"), cert: []byte("0\x82\x01https://pki.authority.test/cps\x00")}
	s, _ := read(t, spec.build())
	if len(s.Endpoints) != 1 || s.Endpoints[0].Host != "api.vendor.test" {
		t.Errorf("endpoints %+v", s.Endpoints)
	}
}

func TestPEDamagedHeaders(t *testing.T) {
	spec := peSpec{pe32: true, dllFlags: guardCF, config: true, cookie: 1, pdb: "a.pdb", clr: 2, exports: []string{"F"}, cert: make([]byte, 32),
		imports: []peImport{{dll: "a.dll", names: []string{"system"}}}}
	good := spec.build()
	le := binary.LittleEndian
	pe := bytes.Index(good, []byte("PE\x00\x00"))
	dir := func(b []byte, i int, addr uint32) { le.PutUint32(b[pe+24+96+8*i:], addr) }
	for _, c := range []struct {
		name, warning, check string
		change               func(b []byte)
	}{
		{"optional header size", "optional header", "aslr", func(b []byte) { le.PutUint16(b[pe+20:], 40) }},
		{"section count", "section headers", "", func(b []byte) { le.PutUint16(b[pe+6:], 0xffff) }},
		{"imports", "import directory", "", func(b []byte) { dir(b, 1, 0x7000000) }},
		{"exports", "export directory", "", func(b []byte) { dir(b, 0, 0x7000000) }},
		{"load configuration", "load configuration", "gs_cookie", func(b []byte) { dir(b, 10, 0x7000000) }},
		{"load configuration", "load configuration", "cfg", func(b []byte) { dir(b, 10, 0x7000000) }},
		{"load configuration", "load configuration", "safe_seh", func(b []byte) { dir(b, 10, 0x7000000) }},
		{"debug", "debug directory", "cet", func(b []byte) { dir(b, 6, 0x7000000) }},
		{"runtime", "runtime header", "", func(b []byte) { dir(b, 14, 0x7000000) }},
		{"certificates", "", "signature", func(b []byte) { dir(b, 4, 0x7000000) }},
	} {
		b := slices.Clone(good)
		c.change(b)
		s, im := read(t, b)
		if c.warning != "" && !slices.Contains(s.Warnings, "could not read: "+c.warning) {
			t.Errorf("%s: warnings %q", c.name, s.Warnings)
		}
		if c.check != "" {
			if got := state(t, im, c.check); got.State != Unknown {
				t.Errorf("%s: %s is %s (%s)", c.name, c.check, got.State, got.Detail)
			}
		}
	}
}

func TestPEDebugAndLoadConfigFailClosed(t *testing.T) {
	le := binary.LittleEndian

	// A type-20 (EX_DLLCHARACTERISTICS) debug entry with PointerToRawData == 0
	// and AddressOfRawData == 0 must NOT read file offset 0 ("MZ", where 'M' = 0x4d
	// has bit 0 set) and falsely report CET as Present.
	b := peSpec{exFlags: 2}.build() // exFlags=2 has CET bit 0 clear
	peOff := bytes.Index(b, []byte("PE\x00\x00"))
	dbgRVA := le.Uint32(b[peOff+24+112+6*8:])
	rdataOff := le.Uint32(b[peOff+24+112+16*8+40+20:])
	dbgOff := int(rdataOff) + int(dbgRVA-peDataRVA)
	le.PutUint32(b[dbgOff+20:], 0) // AddressOfRawData = 0
	le.PutUint32(b[dbgOff+24:], 0) // PointerToRawData = 0
	s, im := read(t, b)
	if !slices.Contains(s.Warnings, "could not read: debug directory") {
		t.Errorf("zero ex_dllcharacteristics offsets: warnings %q", s.Warnings)
	}
	if got := state(t, im, "cet"); got.State != Unknown {
		t.Errorf("zero ex_dllcharacteristics offsets: cet got %s (%s), want %s", got.State, got.Detail, Unknown)
	}

	// PointerToRawData == 0 with valid AddressOfRawData (mapped-only debug data)
	// still resolves via RVA without warning; use exFlags=2 (bit 0 clear) so a
	// bogus read at file offset 0 ("MZ", bit 0 set) would fail as Present.
	bMapped := peSpec{exFlags: 2}.build()
	le.PutUint32(bMapped[dbgOff+24:], 0) // clear PointerToRawData, keep AddressOfRawData
	s, im = read(t, bMapped)
	noWarnings(t, s)
	if got := state(t, im, "cet"); got.State != Absent {
		t.Errorf("rva-only ex_dllcharacteristics: cet got %s (%s), want %s", got.State, got.Detail, Absent)
	}

	// A truncated debug directory (< 28 bytes) must fail closed as Unknown.
	bShort := peSpec{exFlags: 1}.build()
	le.PutUint32(bShort[peOff+24+112+6*8+4:], 12)
	s, im = read(t, bShort)
	if !slices.Contains(s.Warnings, "could not read: debug directory") {
		t.Errorf("short debug dir: warnings %q", s.Warnings)
	}
	if got := state(t, im, "cet"); got.State != Unknown {
		t.Errorf("short debug dir: cet got %s (%s), want %s", got.State, got.Detail, Unknown)
	}

	// A 28-byte debug directory without CET reports Absent cleanly, whereas a
	// 29-byte directory has a trailing partial entry and must warn and report
	// Unknown while still parsing the complete leading entry.
	b28 := peSpec{pdb: "a.pdb"}.build()
	peOff28 := bytes.Index(b28, []byte("PE\x00\x00"))
	s, im = read(t, b28)
	noWarnings(t, s)
	if im.Build.PDB != "a.pdb" {
		t.Errorf("28-byte debug dir: pdb got %q, want a.pdb", im.Build.PDB)
	}
	if got := state(t, im, "cet"); got.State != Absent {
		t.Errorf("28-byte debug dir: cet got %s (%s), want %s", got.State, got.Detail, Absent)
	}
	b29 := slices.Clone(b28)
	le.PutUint32(b29[peOff28+24+112+6*8+4:], 29)
	s, im = read(t, b29)
	if !slices.Contains(s.Warnings, "could not read: debug directory") {
		t.Errorf("29-byte debug dir: warnings %q", s.Warnings)
	}
	if im.Build.PDB != "a.pdb" {
		t.Errorf("29-byte debug dir: pdb got %q, want a.pdb", im.Build.PDB)
	}
	if got := state(t, im, "cet"); got.State != Unknown {
		t.Errorf("29-byte debug dir: cet got %s (%s), want %s", got.State, got.Detail, Unknown)
	}

	// An oversized debug directory (> 64 entries) without CET in the scanned prefix
	// must fail closed as Unknown rather than falsely reporting Absent.
	bWide := peSpec{pdb: "a.pdb", data: make([]byte, 65*28)}.build()
	peOffW := bytes.Index(bWide, []byte("PE\x00\x00"))
	le.PutUint32(bWide[peOffW+24+112+6*8:], peDataRVA+16)
	le.PutUint32(bWide[peOffW+24+112+6*8+4:], 65*28)
	s, im = read(t, bWide)
	if !slices.Contains(s.Warnings, "could not read: debug directory") {
		t.Errorf("wide debug dir: warnings %q", s.Warnings)
	}
	if got := state(t, im, "cet"); got.State != Unknown {
		t.Errorf("wide debug dir: cet got %s (%s), want %s", got.State, got.Detail, Unknown)
	}

	// A load configuration whose own Size field is < 4 must not be accepted as a
	// valid all-zero structure.
	bCfg := peSpec{pe32: true, dllFlags: guardCF, config: true, cookie: peBase + 0x3000, handlers: 2, guard: 0x100}.build()
	peOffC := bytes.Index(bCfg, []byte("PE\x00\x00"))
	cfgRVA := le.Uint32(bCfg[peOffC+24+96+10*8:])
	rdataOffC := le.Uint32(bCfg[peOffC+24+96+16*8+40+20:])
	cfgOff := int(rdataOffC) + int(cfgRVA-peDataRVA)
	le.PutUint32(bCfg[cfgOff:], 2) // invalid Size (< 4)
	s, im = read(t, bCfg)
	if !slices.Contains(s.Warnings, "could not read: load configuration") {
		t.Errorf("tiny load config: warnings %q", s.Warnings)
	}
	for _, check := range []string{"cfg", "safe_seh", "gs_cookie"} {
		if got := state(t, im, check); got.State != Unknown {
			t.Errorf("tiny load config: %s got %s (%s), want %s", check, got.State, got.Detail, Unknown)
		}
	}
}

func TestPEImportsEdgeCases(t *testing.T) {
	le := binary.LittleEndian

	// An import descriptor with both OriginalFirstThunk == 0 and FirstThunk == 0
	// must NOT walk RVA 0 (the DOS/PE headers) as fabricated imports.
	b := peSpec{imports: []peImport{{dll: "WS2_32.dll", names: []string{"WSAStartup"}}}}.build()
	peOff := bytes.Index(b, []byte("PE\x00\x00"))
	impRVA := le.Uint32(b[peOff+24+112+1*8:])
	rdataOff := le.Uint32(b[peOff+24+112+16*8+40+20:])
	impOff := int(rdataOff) + int(impRVA-peDataRVA)
	le.PutUint32(b[impOff+0:], 0)  // OriginalFirstThunk = 0
	le.PutUint32(b[impOff+16:], 0) // FirstThunk = 0
	s, im := read(t, b)
	if !slices.Contains(s.Warnings, "could not read: imported functions") {
		t.Errorf("zero thunk tables: warnings %q", s.Warnings)
	}
	if im.ImportTotal != 0 || len(im.Imports) != 0 {
		t.Errorf("zero thunk tables: fabricated %d imports %+v", im.ImportTotal, im.Imports)
	}

	// Legacy v1 delay-load descriptors (Attributes & 1 == 0) store VAs
	// (ImageBase + RVA) rather than RVAs.
	s, im = read(t, peSpec{pe32: true, imports: []peImport{
		{dll: "ADVAPI32.dll", names: []string{"RegSetValueExW"}, delay: true, delayVA: true},
		{dll: "WS2_32.dll", names: []string{"#23"}, delay: true, delayVA: true},
	}}.build())
	noWarnings(t, s)
	if !slices.Equal(im.Libraries, []string{"advapi32.dll", "ws2_32.dll"}) {
		t.Errorf("v1 delay-load libraries: got %q", im.Libraries)
	}
	want := []ImportGroup{
		{"network", []string{"ws2_32.dll#23"}, 1},
		{"system_configuration", []string{"RegSetValueEx"}, 1},
	}
	if im.ImportTotal != 2 || !reflect.DeepEqual(im.Imports, want) {
		t.Errorf("v1 delay-load imports: total=%d %+v, want %+v", im.ImportTotal, im.Imports, want)
	}

	// A 64-bit import thunk with corrupted high bits (31..62) must warn and not
	// silently alias to another RVA via & 0x7fffffff.
	b64 := peSpec{imports: []peImport{{dll: "KERNEL32.dll", names: []string{"WinExec"}}}}.build()
	peOff64 := bytes.Index(b64, []byte("PE\x00\x00"))
	impRVA64 := le.Uint32(b64[peOff64+24+112+1*8:])
	rdataOff64 := le.Uint32(b64[peOff64+24+112+16*8+40+20:])
	impOff64 := int(rdataOff64) + int(impRVA64-peDataRVA)
	thunkRVA := le.Uint32(b64[impOff64:])
	thunkOff := int(rdataOff64) + int(thunkRVA-peDataRVA)
	orig := le.Uint64(b64[thunkOff:])
	le.PutUint64(b64[thunkOff:], orig|(1<<32)) // set bit 32 (invalid RVA, not ordinal)
	s, im = read(t, b64)
	if !slices.Contains(s.Warnings, "could not read: imported functions") {
		t.Errorf("corrupt 64-bit thunk: warnings %q", s.Warnings)
	}
	if im.ImportTotal != 0 || len(im.Imports) != 0 {
		t.Errorf("corrupt 64-bit thunk: aliased into %d imports %+v", im.ImportTotal, im.Imports)
	}

	// PE32+ named thunks must have reserved bits 62..31 clear even when a section
	// is mapped at RVA 0x80000000.
	bHigh := peSpec{
		imports: []peImport{{dll: "KERNEL32.dll", names: []string{"ExitProcess"}}},
		extra:   []extraSection{{name: ".high", data: []byte("\x00\x00WinExec\x00"), flags: 0x40000040}},
	}.build()
	peOffH := bytes.Index(bHigh, []byte("PE\x00\x00"))
	secStartH := peOffH + 24 + 112 + 16*8
	le.PutUint32(bHigh[secStartH+2*40+12:], 0x80000000) // map .high at RVA 0x80000000
	impRVAH := le.Uint32(bHigh[peOffH+24+112+1*8:])
	rdataOffH := le.Uint32(bHigh[secStartH+1*40+20:])
	impOffH := int(rdataOffH) + int(impRVAH-peDataRVA)
	thunkRVAH := le.Uint32(bHigh[impOffH:])
	thunkOffH := int(rdataOffH) + int(thunkRVAH-peDataRVA)
	le.PutUint64(bHigh[thunkOffH:], 0x80000000) // bit 31 set (reserved in PE32+ named thunk)
	s, im = read(t, bHigh)
	if !slices.Contains(s.Warnings, "could not read: imported functions") {
		t.Errorf("reserved bit31 thunk: warnings %q", s.Warnings)
	}
	if im.ImportTotal != 0 || len(im.Imports) != 0 {
		t.Errorf("reserved bit31 thunk: parsed %d imports %+v", im.ImportTotal, im.Imports)
	}

	// A thunk whose target maps beyond EOF (declared SizeOfRawData > actual file)
	// must warn and must not increment ImportTotal with an empty name.
	bEOF := peSpec{pe32: true, imports: []peImport{
		{dll: "ADVAPI32.dll", names: []string{"RegSetValueExW"}, delay: true, delayVA: true},
	}}.build()
	peOffE := bytes.Index(bEOF, []byte("PE\x00\x00"))
	secStartE := peOffE + 24 + 96 + 16*8
	le.PutUint32(bEOF[secStartE+1*40+16:], 0x20000) // inflate .rdata SizeOfRawData past EOF
	delayRVAE := le.Uint32(bEOF[peOffE+24+96+13*8:])
	rdataOffE := le.Uint32(bEOF[secStartE+1*40+20:])
	delayOffE := int(rdataOffE) + int(delayRVAE-peDataRVA)
	intVA := le.Uint32(bEOF[delayOffE+16:])
	intOff := int(rdataOffE) + int((intVA-peBase)-peDataRVA)
	le.PutUint32(bEOF[intOff:], peBase+peDataRVA+0x10000) // maps inside inflated .rdata, beyond EOF
	s, im = read(t, bEOF)
	if !slices.Contains(s.Warnings, "could not read: imported functions") {
		t.Errorf("beyond-eof delay thunk: warnings %q", s.Warnings)
	}
	if im.ImportTotal != 0 || len(im.Imports) != 0 {
		t.Errorf("beyond-eof delay thunk: counted %d imports %+v", im.ImportTotal, im.Imports)
	}
}
