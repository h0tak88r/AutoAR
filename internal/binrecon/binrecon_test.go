package binrecon

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures: minimal but valid container headers crafted by hand, so the tests
// exercise the real std-library parse path without shipping opaque binary
// blobs or shelling out to a compiler.
// ─────────────────────────────────────────────────────────────────────────────

// buildELF64 writes a minimal valid little-endian x86-64 ELF with a NULL
// section, a .text section and a .shstrtab.
func buildELF64(t *testing.T) []byte {
	t.Helper()
	shstr := []byte("\x00.text\x00.shstrtab\x00") // names: .text@1, .shstrtab@7
	const ehSize = 64
	shstrOff := int64(ehSize)
	shoff := shstrOff + int64(len(shstr))

	var b bytes.Buffer
	// e_ident
	b.Write([]byte{0x7f, 'E', 'L', 'F', 2 /*ELFCLASS64*/, 1 /*little*/, 1 /*version*/, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	le := binary.LittleEndian
	w16 := func(v uint16) { var x [2]byte; le.PutUint16(x[:], v); b.Write(x[:]) }
	w32 := func(v uint32) { var x [4]byte; le.PutUint32(x[:], v); b.Write(x[:]) }
	w64 := func(v uint64) { var x [8]byte; le.PutUint64(x[:], v); b.Write(x[:]) }
	w16(2)  // e_type ET_EXEC
	w16(62) // e_machine EM_X86_64
	w32(1)  // e_version
	w64(0)  // e_entry
	w64(0)  // e_phoff
	w64(uint64(shoff))
	w32(0)      // e_flags
	w16(ehSize) // e_ehsize
	w16(0)      // e_phentsize
	w16(0)      // e_phnum
	w16(64)     // e_shentsize
	w16(3)      // e_shnum
	w16(2)      // e_shstrndx

	b.Write(shstr)

	shdr := func(name, typ uint32, flags, addr, off, size uint64) {
		w32(name)
		w32(typ)
		w64(flags)
		w64(addr)
		w64(off)
		w64(size)
		w32(0) // sh_link
		w32(0) // sh_info
		w64(0) // sh_addralign
		w64(0) // sh_entsize
	}
	shdr(0, 0, 0, 0, 0, 0)                                            // NULL
	shdr(1, 1 /*PROGBITS*/, 6, 0x1000, 0, 0x20)                       // .text
	shdr(7, 3 /*STRTAB*/, 0, 0, uint64(shstrOff), uint64(len(shstr))) // .shstrtab
	return b.Bytes()
}

// buildMachO64 writes a minimal valid little-endian x86-64 thin Mach-O with one
// LC_SEGMENT_64 (__TEXT) containing one section (__text).
func buildMachO64(t *testing.T) []byte {
	t.Helper()
	le := binary.LittleEndian
	var b bytes.Buffer
	w32 := func(v uint32) { var x [4]byte; le.PutUint32(x[:], v); b.Write(x[:]) }
	w64 := func(v uint64) { var x [8]byte; le.PutUint64(x[:], v); b.Write(x[:]) }
	name16 := func(s string) { var x [16]byte; copy(x[:], s); b.Write(x[:]) }

	const sizeofcmds = 72 + 80
	// mach_header_64
	w32(0xFEEDFACF) // magic MH_MAGIC_64
	w32(0x01000007) // cputype CPU_TYPE_X86_64
	w32(3)          // cpusubtype
	w32(2)          // filetype MH_EXECUTE
	w32(1)          // ncmds
	w32(sizeofcmds) // sizeofcmds
	w32(0)          // flags
	w32(0)          // reserved
	// LC_SEGMENT_64
	w32(0x19)        // cmd
	w32(sizeofcmds)  // cmdsize
	name16("__TEXT") // segname
	w64(0x100000000) // vmaddr
	w64(0x1000)      // vmsize
	w64(0)           // fileoff
	w64(0)           // filesize
	w32(7)           // maxprot
	w32(5)           // initprot
	w32(1)           // nsects
	w32(0)           // flags
	// section_64
	name16("__text") // sectname
	name16("__TEXT") // segname
	w64(0x100000f00) // addr
	w64(0x20)        // size
	w32(0)           // offset
	w32(4)           // align
	w32(0)           // reloff
	w32(0)           // nreloc
	w32(0x80000400)  // flags
	w32(0)           // reserved1
	w32(0)           // reserved2
	w32(0)           // reserved3
	return b.Bytes()
}

// buildPE64 writes a minimal valid x86-64 PE/COFF with one .text section and
// no optional header.
func buildPE64(t *testing.T) []byte {
	t.Helper()
	le := binary.LittleEndian
	buf := make([]byte, 0x80)
	buf[0], buf[1] = 'M', 'Z'
	le.PutUint32(buf[0x3c:], 0x40) // e_lfanew -> PE header at 0x40
	copy(buf[0x40:], []byte("PE\x00\x00"))

	coff := buf[0x44:]
	le.PutUint16(coff[0:], 0x8664) // Machine AMD64
	le.PutUint16(coff[2:], 1)      // NumberOfSections
	le.PutUint32(coff[4:], 0)      // TimeDateStamp
	le.PutUint32(coff[8:], 0)      // PointerToSymbolTable
	le.PutUint32(coff[12:], 0)     // NumberOfSymbols
	le.PutUint16(coff[16:], 0)     // SizeOfOptionalHeader
	le.PutUint16(coff[18:], 0x2)   // Characteristics EXECUTABLE_IMAGE

	sec := buf[0x58:]
	copy(sec[0:8], ".text")
	le.PutUint32(sec[8:], 0x100)       // VirtualSize
	le.PutUint32(sec[12:], 0x1000)     // VirtualAddress
	le.PutUint32(sec[16:], 0x200)      // SizeOfRawData
	le.PutUint32(sec[20:], 0)          // PointerToRawData
	le.PutUint32(sec[36:], 0x60000020) // Characteristics
	return buf
}

// ─────────────────────────────────────────────────────────────────────────────
// Format detection
// ─────────────────────────────────────────────────────────────────────────────

func TestDetectFormat(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want Format
	}{
		{"elf", buildELF64(t), FormatELF},
		{"macho-thin-64", buildMachO64(t), FormatMachO},
		{"pe", buildPE64(t), FormatPE},
		{"macho-magic-be-32", []byte{0xFE, 0xED, 0xFA, 0xCE, 0, 0, 0, 0}, FormatMachO},
		{"macho-magic-le-64", []byte{0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0}, FormatMachO},
		{"macho-fat", []byte{0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 1}, FormatMachO},
		{"unknown-text", []byte("just a text file\n"), FormatUnknown},
		{"too-short", []byte{0x7f, 'E'}, FormatUnknown},
		{"mz-without-pe", append([]byte{'M', 'Z'}, make([]byte, 100)...), FormatUnknown},
		{"empty", nil, FormatUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := DetectFormat(c.data); got != c.want {
				t.Fatalf("DetectFormat = %q, want %q", got, c.want)
			}
		})
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Full parse per format
// ─────────────────────────────────────────────────────────────────────────────

func sectionNames(rep *Report) []string {
	var out []string
	for _, s := range rep.Sections {
		out = append(out, s.Name)
	}
	return out
}

func hasString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestAnalyzeELF(t *testing.T) {
	rep, err := AnalyzeBytes("mini.elf", buildELF64(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != FormatELF {
		t.Fatalf("format = %q, want elf", rep.Format)
	}
	if len(rep.ParseWarnings) != 0 {
		t.Fatalf("unexpected parse warnings: %v", rep.ParseWarnings)
	}
	if !strings.Contains(rep.Arch, "X86_64") || !strings.Contains(rep.Arch, "64") {
		t.Errorf("arch = %q, want it to mention X86_64/64", rep.Arch)
	}
	names := sectionNames(rep)
	if !hasString(names, ".text") || !hasString(names, ".shstrtab") {
		t.Errorf("sections = %v, want .text and .shstrtab", names)
	}
}

func TestAnalyzeMachO(t *testing.T) {
	rep, err := AnalyzeBytes("mini.macho", buildMachO64(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != FormatMachO {
		t.Fatalf("format = %q, want macho", rep.Format)
	}
	if len(rep.ParseWarnings) != 0 {
		t.Fatalf("unexpected parse warnings: %v", rep.ParseWarnings)
	}
	if !strings.Contains(strings.ToLower(rep.Arch), "amd64") {
		t.Errorf("arch = %q, want Amd64", rep.Arch)
	}
	if names := sectionNames(rep); !hasString(names, "__TEXT,__text") {
		t.Errorf("sections = %v, want __TEXT,__text", names)
	}
}

func TestAnalyzePE(t *testing.T) {
	rep, err := AnalyzeBytes("mini.exe", buildPE64(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != FormatPE {
		t.Fatalf("format = %q, want pe", rep.Format)
	}
	if len(rep.ParseWarnings) != 0 {
		t.Fatalf("unexpected parse warnings: %v", rep.ParseWarnings)
	}
	if !strings.Contains(rep.Arch, "AMD64") {
		t.Errorf("arch = %q, want AMD64", rep.Arch)
	}
	if names := sectionNames(rep); !hasString(names, ".text") {
		t.Errorf("sections = %v, want .text", names)
	}
}

// A file whose magic matches but whose body is garbage must degrade to a parse
// warning — never a panic — and still return strings.
func TestAnalyzeMalformedELFNoPanic(t *testing.T) {
	data := append([]byte("\x7fELF"), bytes.Repeat([]byte{0xff}, 200)...)
	// Embed a recognizable string so we can confirm string extraction still ran.
	data = append(data, []byte("https://malformed.example.com/still-parsed")...)
	rep, err := AnalyzeBytes("broken", data, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != FormatELF {
		t.Fatalf("format = %q, want elf", rep.Format)
	}
	if len(rep.ParseWarnings) == 0 {
		t.Errorf("expected a parse warning for malformed ELF")
	}
	found := false
	for _, is := range rep.Interesting {
		if strings.Contains(is.Value, "malformed.example.com") && is.Category == "url" {
			found = true
		}
	}
	if !found {
		t.Errorf("string extraction should still flag the embedded URL; interesting=%v", rep.Interesting)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// String extraction
// ─────────────────────────────────────────────────────────────────────────────

func TestExtractStrings(t *testing.T) {
	data := []byte("ab\x00hello\x00\x01\x02world!\xffno") // runs: "ab"(2) "hello"(5) "world!"(6) "no"(2)
	got, total := extractStrings(data, 4, 100)
	if total != 2 {
		t.Fatalf("total = %d, want 2 (only hello and world! meet minLen 4)", total)
	}
	if !hasString(got, "hello") || !hasString(got, "world!") {
		t.Fatalf("got = %v, want hello and world!", got)
	}
	if hasString(got, "ab") || hasString(got, "no") {
		t.Fatalf("got = %v, short runs must be filtered", got)
	}

	// The cap limits returned strings but not the reported total.
	many := bytes.Repeat([]byte("abcd\x00"), 10)
	capped, total := extractStrings(many, 4, 3)
	if total != 10 || len(capped) != 3 {
		t.Fatalf("cap: len=%d total=%d, want len=3 total=10", len(capped), total)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Interesting-string flagging
// ─────────────────────────────────────────────────────────────────────────────

func TestClassifyInteresting(t *testing.T) {
	cases := []struct {
		s   string
		cat string // "" means not flagged
	}{
		{"https://api.example.com/v1/users", "url"},
		{"http://10.0.0.1:8080/admin", "url"},
		{"AKIAIOSFODNN7EXAMPLE", "secret"},
		{"api_key=deadbeefcafebabe1234", "secret"},
		{`"password": "hunter2secret"`, "secret"},
		{"ghp_0123456789abcdefghijABCDEFGHIJ012345", "secret"},
		{"-----BEGIN RSA PRIVATE KEY-----", "secret"},
		{"/usr/local/bin/secret-agent", "path"},
		{`C:\Windows\System32\config.sys`, "path"},
		{"just a normal sentence here", ""},
		{"GET", ""},
		{"/", ""},
	}
	for _, c := range cases {
		t.Run(c.s, func(t *testing.T) {
			cat, ok := classifyInteresting(c.s)
			if c.cat == "" {
				if ok {
					t.Fatalf("classify(%q) = %q, want not flagged", c.s, cat)
				}
				return
			}
			if !ok || cat != c.cat {
				t.Fatalf("classify(%q) = (%q,%v), want %q", c.s, cat, ok, c.cat)
			}
		})
	}
}

func TestFlagInterestingDedupeAndCap(t *testing.T) {
	strs := []string{
		"https://a.example.com", "https://a.example.com", // dup
		"https://b.example.com",
		"boring", "another boring line",
		"/etc/passwd",
	}
	got := flagInteresting(strs, 0)
	// 2 unique URLs + 1 path = 3
	if len(got) != 3 {
		t.Fatalf("flagInteresting = %d items, want 3: %v", len(got), got)
	}
	capped := flagInteresting(strs, 2)
	if len(capped) != 2 {
		t.Fatalf("cap to 2 = %d items", len(capped))
	}
}

// End-to-end on bytes: an unknown format still yields strings + interesting
// flags.
func TestAnalyzeBytesUnknownWithInteresting(t *testing.T) {
	data := []byte("random preamble\x00https://secret.example.com/token=abc\x00/opt/app/config\x00AKIAIOSFODNN7EXAMPLE\x00")
	rep, err := AnalyzeBytes("blob.bin", data, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != FormatUnknown {
		t.Fatalf("format = %q, want unknown", rep.Format)
	}
	cats := map[string]int{}
	for _, is := range rep.Interesting {
		cats[is.Category]++
	}
	if cats["url"] == 0 || cats["secret"] == 0 || cats["path"] == 0 {
		t.Fatalf("expected url, secret and path flags; got %v (%+v)", cats, rep.Interesting)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// File path entrypoint + limits
// ─────────────────────────────────────────────────────────────────────────────

func TestAnalyzeFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.elf")
	if err := os.WriteFile(path, buildELF64(t), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := Analyze(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != FormatELF {
		t.Fatalf("format = %q, want elf", rep.Format)
	}
	if rep.Path != path {
		t.Errorf("Path = %q, want %q", rep.Path, path)
	}
	if rep.Name != "sample.elf" {
		t.Errorf("Name = %q, want sample.elf", rep.Name)
	}
}

func TestAnalyzeFileErrors(t *testing.T) {
	dir := t.TempDir()

	if _, err := Analyze(filepath.Join(dir, "does-not-exist"), nil); err == nil {
		t.Error("missing file should error")
	}
	if _, err := Analyze(dir, nil); err == nil {
		t.Error("a directory should error")
	}

	big := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(big, make([]byte, 2048), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Analyze(big, &Options{MaxFileSize: 1024}); err == nil {
		t.Error("a file over MaxFileSize should be rejected")
	}
}
