package binaryintel

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUnknownFormat(t *testing.T) {
	class := append([]byte("\xca\xfe\xba\xbe\x00\x00\x00\x41"), make([]byte, 200)...) // Java 21
	noImages := append([]byte("\xca\xfe\xba\xbe\x00\x00\x00\x02"), make([]byte, 200)...)
	mz := append([]byte("MZ"), make([]byte, 200)...)
	for name, file := range map[string][]byte{
		"empty": nil, "short": []byte("\x7fEL"), "text": []byte("#!/bin/sh\necho hello\n"), "java class": class,
		"universal without images": noImages, "dos program": mz, "elf without header": []byte("\x7fELF\x02\x01\x01"),
		"elf class": append([]byte("\x7fELF\x07\x01"), make([]byte, 100)...), "elf order": append([]byte("\x7fELF\x02\x07"), make([]byte, 100)...),
		"zip": []byte("PK\x03\x04 and more bytes than a header needs, to be sure of it"),
	} {
		if s, err := Analyze(bytes.NewReader(file), int64(len(file)), Options{}); !errors.Is(err, ErrUnknownFormat) || s != nil {
			t.Errorf("%s: %v, %v", name, s, err)
		}
	}
}

func TestReadError(t *testing.T) {
	file := elfSpec{}.build()
	_, err := Analyze(bytes.NewReader(file), int64(len(file))+1, Options{})
	if !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, ErrUnknownFormat) {
		t.Errorf("got %v", err)
	}
}

// The program that runs this test is a real one, whatever the system.
func TestOwnBinary(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	s, err := Analyze(f, st.Size(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Warnings) > 0 || len(s.Images) != 1 {
		t.Fatalf("warnings %q, %d images", s.Warnings, len(s.Images))
	}
	im := s.Images[0]
	format := map[string]string{"windows": "pe", "darwin": "macho", "ios": "macho"}[runtime.GOOS]
	if format == "" {
		format = "elf"
	}
	arch := map[string]string{"386": "x86", "amd64": "x86_64"}[runtime.GOARCH]
	if arch == "" {
		arch = strings.TrimRight(runtime.GOARCH, "le")
	}
	if s.Format != format || !strings.HasPrefix(im.Arch, arch[:3]) || im.Type != "executable" {
		t.Errorf("%s %s %s", s.Format, im.Arch, im.Type)
	}
	version, _, _ := strings.Cut(runtime.Version(), " ")
	if h, _ := hintOf(im, "Go"); !strings.HasPrefix(h.Version, version) || !strings.Contains(h.Evidence, "GOARCH="+runtime.GOARCH) {
		t.Errorf("hint %+v, want %s", h, version)
	}
	if !strings.HasPrefix(im.Build.GoModule, "github.com/Autumn-27/artex") {
		t.Errorf("module %q", im.Build.GoModule)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, st.Size())); err != nil {
		t.Fatal(err)
	}
	if s.SHA256 != hex.EncodeToString(h.Sum(nil)) || s.Size != st.Size() || s.Schema != SchemaVersion {
		t.Errorf("hash %s, size %d, schema %s", s.SHA256, s.Size, s.Schema)
	}
}

func goInfo(inline bool, version, modules string) []byte {
	b := append([]byte(goMagic), 8, 0)
	b = append(b, make([]byte, 16)...)
	if inline {
		b[15] = 2
		b = binary.AppendUvarint(b, uint64(len(version)))
		b = append(b, version...)
		b = binary.AppendUvarint(b, uint64(len(modules)))
		return append(b, modules...)
	}
	return b
}

const testModules = "0123456789abcdefpath\tvendor.test/agent/cmd\nmod\tvendor.test/agent\tv1.2.3\t\n" +
	"dep\tgolang.org/x/net\tv0.1.0\th1:x=\ndep\tvendor.test/old\tv1.0.0\n=>\tvendor.test/fork\tv1.0.1\th1:y=\n" +
	"build\t-trimpath=true\nbuild\tCGO_ENABLED=0\nbuild\t-ldflags=\"-X main.key=/home/builder\"\n0123456789abcdef"

func TestGoBuildInfo(t *testing.T) {
	check := func(t *testing.T, file []byte) {
		t.Helper()
		s, im := read(t, file)
		noWarnings(t, s)
		want := Hint{Kind: "language", Name: "Go", Version: "go1.20.3", Evidence: "Go build information, 2 dependencies, -trimpath=true, CGO_ENABLED=0"}
		if h, _ := hintOf(im, "Go"); h != want {
			t.Errorf("got %+v", h)
		}
		if im.Build.GoModule != "vendor.test/agent@v1.2.3" {
			t.Errorf("module %q", im.Build.GoModule)
		}
		if im.PackageTotal != 2 || !slices.Equal(im.Packages, []string{"golang.org/x/net@v0.1.0", "vendor.test/fork@v1.0.1"}) {
			t.Errorf("%d packages %q", im.PackageTotal, im.Packages)
		}
	}
	// The mark alone, as in a program that looks for it, comes first.
	decoy := append([]byte(goMagic), "\x08\x02 nothing that is a version"...)
	decoy = append(decoy, make([]byte, 64-len(decoy))...)
	data := append(decoy, goInfo(true, "go1.20.3", testModules)...)
	check(t, elfSpec{data: data}.build())
	check(t, peSpec{data: data}.build())
	check(t, machoSpec{data: data}.build())

	// Before Go 1.18 the block held addresses of string headers.
	block := goInfo(false, "", "")
	info := append(slices.Clone(block), make([]byte, 32)...)
	info = append(info, "go1.20.3"...)
	info = append(info, testModules...)
	place := func(file []byte, address func(at int) uint64) []byte {
		at := bytes.Index(file, []byte(goMagic))
		le := binary.LittleEndian
		le.PutUint64(file[at+16:], address(at+32))
		le.PutUint64(file[at+24:], address(at+48))
		le.PutUint64(file[at+32:], address(at+64))
		le.PutUint64(file[at+40:], 8)
		le.PutUint64(file[at+48:], address(at+72))
		le.PutUint64(file[at+56:], uint64(len(testModules)))
		return file
	}
	check(t, place(elfSpec{data: info}.build(), func(at int) uint64 { return elfBase + uint64(at) }))
	pe := peSpec{data: info}.build()
	// The data stands 16 bytes behind the start of its section.
	start := bytes.Index(pe, []byte(goMagic)) - 16
	check(t, place(pe, func(at int) uint64 { return peBase + peDataRVA + uint64(at-start) }))

	for name, data := range map[string][]byte{
		"no version": goInfo(true, "1.20", testModules), "long version": goInfo(true, "go1"+strings.Repeat("9", maxName), testModules),
		"cut": goInfo(true, "go1.20.3", testModules)[:33], "bad pointer": block, "bad pointer size": append([]byte(goMagic), 200, 0),
	} {
		_, im := read(t, elfSpec{data: append(data, make([]byte, 40)...)}.build())
		if h, ok := hintOf(im, "Go"); ok {
			t.Errorf("%s: %+v", name, h)
		}
	}
}

func TestToolchain(t *testing.T) {
	const hash = "/rustc/82e1608dfa6e0b5569232559e3d385fea5a93112/library/core/src/panic.rs"
	crate := func(name string) string {
		return "/home/builder/.cargo/registry/src/index.crates.io-6f17d22bba15001f/" + name + "/src/lib.rs\x00"
	}
	for _, c := range []struct {
		want Hint
		file []byte
	}{
		{Hint{"compiler", "gcc", "13.2.0", ".comment: GCC: (Debian 13.2.0-5) 13.2.0"}, elfSpec{comment: "GCC: (Debian 13.2.0-5) 13.2.0\x00"}.build()},
		{Hint{"compiler", "clang", "17.0.6", ".comment: Debian clang version 17.0.6 (5)"}, elfSpec{comment: "\x00Debian clang version 17.0.6 (5)\x00"}.build()},
		{Hint{"compiler", "clang", "14.0.7", ".comment: Android (9352603, based on r450784d1) clang version 14.0.7"},
			elfSpec{comment: "Android (9352603, based on r450784d1) clang version 14.0.7\x00"}.build()},
		{Hint{"linker", "lld", "17.0.6", ".comment: Linker: LLD 17.0.6"}, elfSpec{comment: "GCC: x\x00Linker: LLD 17.0.6\x00"}.build()},
		{Hint{"linker", "mold", "2.4.0", ".comment: mold 2.4.0 (compatible with GNU ld)"}, elfSpec{comment: "mold 2.4.0 (compatible with GNU ld)\x00"}.build()},
		{Hint{"compiler", "rustc", "1.75.0", ".comment: rustc version 1.75.0 (82e1608df 2023-12-21)"}, elfSpec{comment: "rustc version 1.75.0 (82e1608df 2023-12-21)\x00"}.build()},
		{Hint{"language", "Rust", "", "/rustc/82e1608dfa6e0b5569232559e3d385fea5a93112"}, peSpec{data: []byte(hash + "\x00")}.build()},
		{Hint{"language", "Rust", "", "source paths of Rust packages"}, elfSpec{data: []byte(crate("serde-1.0.193"))}.build()},
		{Hint{"language", "Rust", "", "symbol _ZN4core9panicking5panic17h0123456789abcdefE"}, elfSpec{exports: []string{"_ZN4core9panicking5panic17h0123456789abcdefE"}}.build()},
		{Hint{"language", "Rust", "", "symbol _RNvCs1234_7mycrate3foo"}, elfSpec{exports: []string{"_RNvCs1234_7mycrate3foo"}}.build()},
		{Hint{"language", "C++", "", "symbol _ZNSt6vectorIiE17hello"}, elfSpec{imports: []string{"_ZNSt6vectorIiE17hello"}}.build()},
		{Hint{"language", "C++", "", "symbol _ZN5Agent17h0123456789abcdegE"}, elfSpec{imports: []string{"_ZN5Agent17h0123456789abcdegE"}}.build()},
		{Hint{"language", "C++", "", "symbol _ZN17h0123456789abcdef3runEv"}, elfSpec{imports: []string{"_ZN17h0123456789abcdef3runEv"}}.build()},
		{Hint{"language", "C++", "", "symbol ?run@Agent@@QEAAXXZ"}, peSpec{exports: []string{"?run@Agent@@QEAAXXZ"}}.build()},
		{Hint{"language", "C++", "", "symbol _ZN5Agent3runEv"}, machoSpec{exports: []string{"_ZN5Agent3runEv"}}.build()},
		{Hint{"language", "Swift", "", "symbol $s5Agent3runyyF"}, machoSpec{exports: []string{"$s5Agent3runyyF"}}.build()},
		{Hint{"language", "Swift", "", "Swift sections"}, machoSpec{sections: []string{"__TEXT,__swift5_types"}}.build()},
		{Hint{"language", "Objective-C", "", "Objective-C sections"}, machoSpec{sections: []string{"__DATA,__objc_classlist"}}.build()},
		{Hint{"language", "Go", "", "sections of the Go linker"}, elfSpec{extra: []extraSection{{name: ".gopclntab", data: []byte{1}}}}.build()},
		{Hint{"language", "Go", "", "sections of the Go linker"}, machoSpec{sections: []string{"__TEXT,__gopclntab"}}.build()},
		{Hint{"runtime", "libstdc++", "", "library libstdc++.so.6"}, elfSpec{needed: []string{"libstdc++.so.6"}}.build()},
		{Hint{"runtime", "libc++", "", "library /usr/lib/libc++.1.dylib"}, machoSpec{libs: []string{"/usr/lib/libc++.1.dylib"}}.build()},
		{Hint{"runtime", "Swift", "", "library /usr/lib/swift/libswiftCore.dylib"}, machoSpec{libs: []string{"/usr/lib/swift/libswiftCore.dylib"}}.build()},
		{Hint{"runtime", "Microsoft C++ runtime", "", "library msvcp140.dll"}, peSpec{imports: []peImport{{dll: "MSVCP140.dll", names: []string{"f"}}}}.build()},
		{Hint{"runtime", "Microsoft C runtime", "", "library vcruntime140.dll"}, peSpec{imports: []peImport{{dll: "VCRUNTIME140.dll", names: []string{"f"}}}}.build()},
		{Hint{"framework", "PyInstaller", "", "string _MEIPASS"}, peSpec{data: []byte("_MEIPASS2\x00")}.build()},
		{Hint{"framework", "Electron", "", "string ELECTRON_RUN_AS_NODE"}, elfSpec{data: []byte("ELECTRON_RUN_AS_NODE\x00")}.build()},
		{Hint{"packer", "UPX", "", "string packed with the UPX executable packer"},
			elfSpec{static: true, noSections: true, data: []byte("$Info: This file is packed with the UPX executable packer http://upx.sf.net $")}.build()},
	} {
		_, im := read(t, c.file)
		if h, _ := hintOf(im, c.want.Name); h != c.want {
			t.Errorf("got %+v, want %+v", h, c.want)
		}
		if !slices.IsSortedFunc(im.Toolchain, func(x, y Hint) int { return strings.Compare(x.Kind+"\x00"+x.Name, y.Kind+"\x00"+y.Name) }) {
			t.Errorf("not sorted: %v", im.Toolchain)
		}
	}

	_, im := read(t, elfSpec{data: []byte(crate("serde_json-1.0.108") + crate("hyper-0.14.27") + crate("hyper-0.14.27") + crate("rand-0.9.0-beta.1"))}.build())
	if im.PackageTotal != 3 || !slices.Equal(im.Packages, []string{"hyper@0.14.27", "rand@0.9.0-beta.1", "serde_json@1.0.108"}) {
		t.Errorf("%d crates %q", im.PackageTotal, im.Packages)
	}
	// A program that only mentions the packer has imports.
	if _, im := read(t, elfSpec{imports: []string{"puts"}, data: []byte("packed with the UPX executable packer\x00")}.build()); len(im.Toolchain) > 0 {
		t.Errorf("hints %v", im.Toolchain)
	}
	var many strings.Builder
	for i := range maxPackages + 5 {
		many.WriteString(crate(fmt.Sprintf("crate-%d.0.0", i)))
	}
	s, im := read(t, elfSpec{data: []byte(many.String())}.build())
	if im.PackageTotal != maxPackages+5 || len(im.Packages) != maxPackages || !slices.Equal(s.Truncated, []string{"packages"}) {
		t.Errorf("%d of %d packages, truncated %q", len(im.Packages), im.PackageTotal, s.Truncated)
	}
}

func random(n int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func TestSections(t *testing.T) {
	const alloc, write, exec, compressed = uint64(elf.SHF_ALLOC), uint64(elf.SHF_WRITE), uint64(elf.SHF_EXECINSTR), uint64(elf.SHF_COMPRESSED)
	noise, code := random(4096), bytes.Repeat([]byte("\x55\x48\x89\xe5\xc3\x90"), 1000)
	for _, c := range []struct {
		name string
		file []byte
		want []SectionNote
	}{
		{"plain", elfSpec{extra: []extraSection{{name: "odd", data: code, flags: alloc | exec}}}.build(), nil},
		{"short noise", elfSpec{extra: []extraSection{{name: "odd", data: noise[:entropyMin-1], flags: alloc}}}.build(), nil},
		{"compressed on purpose", elfSpec{extra: []extraSection{{name: ".debug_info", data: noise, flags: compressed}, {name: ".zdebug_line", data: noise}, {name: ".gnu.hash", data: noise, flags: alloc}}}.build(), nil},
		{"code with such a name", elfSpec{extra: []extraSection{{name: ".gnu.hash", data: noise, flags: alloc | exec}}}.build(),
			[]SectionNote{{Name: ".gnu.hash", Access: "r-x", Size: 4096, MemorySize: 4096, Entropy: 7.96, Reasons: []string{"high_entropy"}}}},
		{"noise", elfSpec{extra: []extraSection{{name: ".data", data: noise, flags: alloc | write}}}.build(),
			[]SectionNote{{Name: ".data", Access: "rw-", Size: 4096, MemorySize: 4096, Entropy: 7.96, Reasons: []string{"high_entropy"}}}},
		{"writable code", elfSpec{extra: []extraSection{{name: "stub", data: []byte("x"), flags: alloc | write | exec}}}.build(),
			[]SectionNote{{Name: "stub", Access: "rwx", Size: 1, MemorySize: 1, Reasons: []string{"writable_and_executable", "unusual_name"}}}},
		{"only in memory", elfSpec{extra: []extraSection{{name: "later", mem: largeMemory, flags: exec}}}.build(),
			[]SectionNote{{Name: "later", Access: "r-x", MemorySize: largeMemory, Reasons: []string{"code_only_in_memory", "unusual_name"}}}},
		{"little in memory", elfSpec{extra: []extraSection{{name: "later", mem: largeMemory - 1, flags: exec}}}.build(), nil},
		{"entry", peSpec{entry: 0x100000, extra: []extraSection{{name: ".stub", data: []byte("x"), flags: 0x60000020}}}.build(),
			[]SectionNote{{Name: ".stub", Access: "r-x", Size: 1, MemorySize: 1, Reasons: []string{"holds_entry_point", "unusual_name"}}}},
		{"usual entry", peSpec{entry: 0x1010}.build(), nil},
	} {
		s, im := read(t, c.file)
		noWarnings(t, s)
		if !reflect.DeepEqual(im.Sections, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, im.Sections, c.want)
		}
	}
	// A library has no entry point of its own.
	if _, im := read(t, peSpec{flags: 0x2000, entry: 0x100000, extra: []extraSection{{name: ".stub", data: []byte("x"), flags: 0x60000020}}}.build()); im.Sections != nil {
		t.Errorf("library: %+v", im.Sections)
	}

	var many []extraSection
	for range maxSections + 1 {
		many = append(many, extraSection{name: "x", data: []byte("x"), flags: alloc | write | exec})
	}
	s, im := read(t, elfSpec{extra: many}.build())
	if len(im.Sections) != maxSections || !slices.Equal(s.Truncated, []string{"sections"}) {
		t.Errorf("%d sections, truncated %q", len(im.Sections), s.Truncated)
	}
}

func TestPackers(t *testing.T) {
	const code = 0x60000020
	noise := random(4096)
	for section, packer := range map[string]string{"UPX0": "UPX", "UPX1": "UPX", ".aspack": "ASPack", ".themida": "Themida", ".vmp0": "VMProtect",
		".MPRESS1": "MPRESS", ".petite": "Petite"} {
		_, im := read(t, peSpec{extra: []extraSection{{name: section, data: noise, flags: code}}}.build())
		if h, _ := hintOf(im, packer); h.Kind != "packer" || h.Evidence != "section "+section {
			t.Errorf("%s: %v", section, im.Toolchain)
		}
		if h, ok := hintOf(im, "unknown"); ok {
			t.Errorf("%s: also %v", section, h)
		}
	}
	imports := func(n int) []peImport {
		im := peImport{dll: "a.dll"}
		for i := range n {
			im.names = append(im.names, fmt.Sprintf("f%d", i))
		}
		return []peImport{im}
	}
	for _, c := range []struct {
		name string
		want bool
		spec peSpec
	}{
		{"code that looks encrypted", true, peSpec{imports: imports(19), extra: []extraSection{{name: "abc", data: noise, flags: code}}}},
		{"many imports", false, peSpec{imports: imports(20), extra: []extraSection{{name: "abc", data: noise, flags: code}}}},
		{"data", false, peSpec{extra: []extraSection{{name: "abc", data: noise, flags: 0x40000040}}}},
	} {
		_, im := read(t, c.spec.build())
		if h, ok := hintOf(im, "unknown"); ok != c.want {
			t.Errorf("%s: %v", c.name, h)
		}
	}
	// Without section headers the segments are judged.
	_, im := read(t, elfSpec{static: true, noSections: true, wx: true, data: random(64 << 10)}.build())
	if h, _ := hintOf(im, "unknown"); h.Kind != "packer" {
		t.Errorf("segments: %v", im.Toolchain)
	}
	if len(im.Sections) != 1 || !slices.Equal(im.Sections[0].Reasons, []string{"writable_and_executable", "high_entropy"}) {
		t.Errorf("segments: %+v", im.Sections)
	}
}

func TestImportNames(t *testing.T) {
	elfFile := func(name string) []byte { return elfSpec{imports: []string{name}}.build() }
	peFile := func(name string) []byte {
		return peSpec{imports: []peImport{{dll: "a.dll", names: []string{name}}}}.build()
	}
	machoFile := func(name string) []byte { return machoSpec{imports: []string{name}}.build() }
	for _, c := range []struct {
		file           func(string) []byte
		name, category string
		symbol         string
	}{
		{elfFile, "strcpy", "unbounded_copy", "strcpy"},
		{elfFile, "strcpy@GLIBC_2.2.5", "unbounded_copy", "strcpy"},
		{elfFile, "__isoc99_scanf", "unbounded_copy", "scanf"},
		{elfFile, "__isoc23_fscanf", "unbounded_copy", "fscanf"},
		{elfFile, "__strcpy_chk", "", ""},
		{elfFile, "__printf_chk", "format_string", "printf"},
		{elfFile, "_system", "", ""},
		{elfFile, "CreateProcessW", "", ""},
		{elfFile, "strncpy", "", ""},
		{elfFile, "mktemp", "temp_files", "mktemp"},
		{elfFile, "setuid", "privileges", "setuid"},
		{elfFile, "chmod", "file_permissions", "chmod"},
		{elfFile, "ptrace", "process_access", "ptrace"},
		{elfFile, "SSL_CTX_set_verify", "tls_verification", "SSL_CTX_set_verify"},
		{elfFile, "MD5_Init", "weak_crypto", "MD5_Init"},
		{elfFile, "rand", "weak_random", "rand"},
		{elfFile, "PyMarshal_ReadObjectFromString", "deserialization", "PyMarshal_ReadObjectFromString"},
		{peFile, "CreateProcessW", "command_execution", "CreateProcess"},
		{peFile, "CreateProcessAsUserA", "command_execution", "CreateProcessAsUser"},
		{peFile, "_popen", "command_execution", "popen"},
		{peFile, "VirtualProtect", "dynamic_code", "VirtualProtect"},
		{peFile, "CreateServiceW", "system_configuration", "CreateService"},
		{peFile, "CreateWindowW", "", ""},
		{peFile, "A", "", ""},
		{machoFile, "system", "command_execution", "system"},
		{machoFile, "popen$DARWIN_EXTSN", "command_execution", "popen"},
		{machoFile, "SecTrustEvaluate", "tls_verification", "SecTrustEvaluate"},
	} {
		_, im := read(t, c.file(c.name))
		var want []ImportGroup
		if c.category != "" {
			want = []ImportGroup{{c.category, []string{c.symbol}, 1}}
		}
		if im.ImportTotal != 1 || !reflect.DeepEqual(im.Imports, want) {
			t.Errorf("%s: %d, %v", c.name, im.ImportTotal, im.Imports)
		}
	}
	total := 0
	for _, names := range importTable {
		total += len(strings.Fields(names))
	}
	if total != len(importCategory) {
		t.Errorf("a name stands in two categories: %d names, %d entries", total, len(importCategory))
	}
}

// A name that is not in the table is never kept, whatever it looks like.
func TestOtherImportNamesAreDropped(t *testing.T) {
	const name = "ws2_32.dll#\x1b[31m password=Hunter2-abcdef"
	for format, file := range map[string][]byte{
		"elf":   elfSpec{imports: []string{name, "ws2_32.dll#7", "system"}}.build(),
		"macho": machoSpec{imports: []string{name, "wsock32.dll#7", "system"}}.build(),
		"pe":    peSpec{imports: []peImport{{dll: "ws2_32.dll#x", names: []string{"#5"}}, {dll: "a.dll", names: []string{name, "#5", "system"}}}}.build(),
	} {
		_, im := read(t, file)
		if want := []ImportGroup{{"command_execution", []string{"system"}, 1}}; !reflect.DeepEqual(im.Imports, want) || im.ImportTotal < 3 {
			t.Errorf("%s: %d imports, %v", format, im.ImportTotal, im.Imports)
		}
	}
}

func TestImportAndExportLimits(t *testing.T) {
	var ordinals peImport
	ordinals.dll = "WS2_32.dll"
	var exports []string
	for i := range maxGroup + 3 {
		ordinals.names = append(ordinals.names, fmt.Sprintf("#%d", i+1))
	}
	for i := range maxExports + 3 {
		exports = append(exports, fmt.Sprintf("f%03d", i))
	}
	s, im := read(t, peSpec{imports: []peImport{ordinals}, exports: exports}.build())
	if len(im.Imports) != 1 || len(im.Imports[0].Symbols) != maxGroup || im.Imports[0].Total != maxGroup+3 {
		t.Errorf("imports %v", im.Imports)
	}
	if len(im.Exports) != maxExports || im.ExportTotal != maxExports+3 {
		t.Errorf("%d of %d exports", len(im.Exports), im.ExportTotal)
	}
	if !slices.Equal(s.Truncated, []string{"exports", "imports"}) {
		t.Errorf("truncated %q", s.Truncated)
	}
}

// Names of the file are shown without control or direction characters, clipped
// and redacted.
func TestNamesAreCleaned(t *testing.T) {
	key := "AKIA" + strings.Repeat("Q", 16)
	_, im := read(t, elfSpec{needed: []string{"lib\x1b[31m\nred.so", "lib\u202egpj.so", "\xff\xfe.so", strings.Repeat("l", 400)},
		exports: []string{"f_" + strings.Repeat("e", 400), "x " + key}, interp: "/lib/" + key + "/ld.so"}.build())
	for _, name := range slices.Concat(im.Libraries, im.Exports, []string{im.ABI.Interpreter}) {
		if len([]rune(name)) > maxText || strings.Contains(name, key) || strings.ContainsAny(name, "\x1b\n\u202e") || strings.ToValidUTF8(name, "") != name {
			t.Errorf("unsafe name %q", name)
		}
	}
	if len(im.Libraries) != 4 || len(im.Exports) != 2 {
		t.Errorf("%d libraries, %d exports", len(im.Libraries), len(im.Exports))
	}
}

func TestDeadline(t *testing.T) {
	file := elfSpec{interp: testInterp, imports: []string{"system"}, data: []byte("https://api.vendor.test/v1\x00")}.build()
	s, err := Analyze(bytes.NewReader(file), int64(len(file)), Options{Deadline: time.Unix(1, 0)})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(file)
	if s.SHA256 != hex.EncodeToString(sum[:]) {
		t.Error("the hash is not complete")
	}
	if len(s.Endpoints) > 0 || !slices.Equal(s.Truncated, []string{"endpoints", "secrets", "strings"}) ||
		!slices.Contains(s.Warnings, "time limit reached before: strings") || !slices.Contains(s.Warnings, "time limit reached before: program headers") {
		t.Errorf("endpoints %v, truncated %q, warnings %q", s.Endpoints, s.Truncated, s.Warnings)
	}
	for _, c := range s.Images[0].Hardening {
		if c.State != Unknown {
			t.Errorf("%s is %s", c.Name, c.State)
		}
	}
	s, err = Analyze(bytes.NewReader(file), int64(len(file)), Options{Deadline: time.Now().Add(time.Hour)})
	if err != nil || len(s.Warnings) > 0 || len(s.Endpoints) != 1 {
		t.Errorf("with time left: %v, %+v", err, s)
	}
}

// The language decides what a missing stack check means, so an unread end of
// the file leaves it open.
func TestCanaryNeedsTheWholeFile(t *testing.T) {
	a := &analysis{warnings: map[string]bool{}, truncated: map[string]bool{}}
	im := a.newImage(nil, 0, 0)
	im.Linking, im.Symbols = "dynamic", Present
	im.canaryCheck(func() bool { return false }, false)
	if got := im.Hardening[0]; got.State != Unknown || !strings.Contains(got.Detail, "not read to its end") {
		t.Errorf("got %+v", got)
	}
}

func fixtures() map[string][]byte {
	text := []byte("https://user:pass@api.vendor.test/v1/items\x00/bin/sh -c id\x00_MEIPASS2\x00")
	full := elfSpec{interp: testInterp, needed: []string{"libc.so.6"}, runpath: ref("$ORIGIN"), imports: []string{"system", "__stack_chk_fail"},
		exports: []string{"f"}, versions: []string{"GLIBC_2.34"}, features: 3, buildID: []byte{1, 2}, relro: true, flags1: 1, symtab: []string{"main"},
		comment: "GCC: (x) 13.2.0\x00", gnuHash: true, data: append(goInfo(true, "go1.20.3", testModules), text...)}
	narrow := full
	narrow.bits, narrow.big, narrow.gnuHash = 32, true, false
	pe := peSpec{pdb: `C:\a.pdb`, exFlags: 1, config: true, cookie: 1, guard: 0x100, dllFlags: 0x4160, clr: 1, rich: true, cert: text, data: text,
		imports: []peImport{{dll: "kernel32.dll", names: []string{"WinExec", "#4"}}, {dll: "b.dll", names: []string{"f"}, delay: true}},
		exports: []string{"g"}, unnamed: 1, coff: []string{"long_section_name"}, extra: []extraSection{{name: "/4", data: random(1500), flags: 0xe0000020}}}
	pe32 := pe
	pe32.pe32 = true
	macho := machoSpec{libs: []string{libSystem}, rpaths: []string{"@rpath"}, imports: []string{"system"}, exports: []string{"f"}, locals: []string{"l"},
		uuid: make([]byte, 16), platform: 1, tools: []uint32{3, 1}, encrypt: 1, signed: true, team: "TEAM", plist: plist("<key>a</key><true/>"), data: text,
		sections: []string{"__DATA,__objc_classlist"}}
	macho32 := macho
	macho32.bits, macho32.big = 32, true
	return map[string][]byte{"elf64": full.build(), "elf32": narrow.build(), "pe64": pe.build(), "pe32": pe32.build(),
		"macho64": macho.build(), "macho32": macho32.build(), "universal": universal(false, macho32.build(), macho.build())}
}

// Damaged files give a result or a known error, in bounded time, and the same
// one each time.
func TestDamage(t *testing.T) {
	try := func(t *testing.T, what string, file []byte) {
		t.Helper()
		s, err := Analyze(bytes.NewReader(file), int64(len(file)), Options{})
		if err != nil {
			if !errors.Is(err, ErrUnknownFormat) {
				t.Fatalf("%s: %v", what, err)
			}
			return
		}
		for _, w := range s.Warnings {
			// A panic becomes a warning too, but none may be needed.
			if w == "could not read: summary" || w == "could not read: strings" {
				t.Fatalf("%s: %s", what, w)
			}
		}
		if len(s.Images) == 0 || len(s.Images) > maxImages {
			t.Fatalf("%s: %d images", what, len(s.Images))
		}
	}
	for name, file := range fixtures() {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			step, flips := 7, 3000
			if raceEnabled {
				step, flips = 7*7, 300
			}
			for n := 0; n < len(file); n += step {
				try(t, fmt.Sprintf("cut at %d", n), file[:n])
			}
			r := rand.New(rand.NewPCG(uint64(len(file)), 7))
			for i := range flips {
				b := slices.Clone(file)
				for range 1 + r.IntN(4) {
					at := r.IntN(len(b))
					if r.IntN(2) == 0 { // most facts are in the headers
						at = r.IntN(min(len(b), 600))
					}
					b[at] = byte(r.Uint32())
				}
				try(t, fmt.Sprintf("flip %d", i), b)
			}
			if d := time.Since(start); d > 2*slow {
				t.Errorf("took %v", d)
			}
		})
	}
}

func TestSameResultEachTime(t *testing.T) {
	for name, file := range fixtures() {
		var first []byte
		for range 5 {
			s, err := Analyze(bytes.NewReader(file), int64(len(file)), Options{})
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			if first == nil {
				first = b
			} else if !bytes.Equal(first, b) {
				t.Fatalf("%s: two results\n%s\n%s", name, first, b)
			}
		}
	}
}

// Tables whose entries all name the same long string must not multiply it.
func TestTablesThatShareOneLongName(t *testing.T) {
	name := "_ZN" + strings.Repeat("17h", 1<<20/3) // as long names of Rust begin
	names := make([]string, 60000)
	file := elfSpec{exports: names, data: []byte(name)}.build()
	// Point every symbol at the start of the string table, which gets long.
	le := binary.LittleEndian
	at := bytes.Index(file, []byte(name))
	dynstr := false
	for i := 0; i+16 <= len(file); i += 16 {
		switch le.Uint64(file[i:]) {
		case uint64(elf.DT_STRTAB):
			if le.Uint64(file[i+8:]) >= elfBase {
				le.PutUint64(file[i+8:], elfBase+uint64(at))
				dynstr = true
			}
		case uint64(elf.DT_STRSZ):
			if dynstr {
				le.PutUint64(file[i+8:], uint64(len(name)))
			}
		}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	_, im := read(t, file)
	runtime.ReadMemStats(&after)
	if im.ExportTotal != len(names) {
		t.Fatalf("%d exports", im.ExportTotal)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 200<<20 {
		t.Errorf("allocated %d MiB", n>>20)
	}
	if d := time.Since(start); d > slow {
		t.Errorf("took %v", d)
	}
}

func TestPanicCostsOnePart(t *testing.T) {
	a := &analysis{warnings: map[string]bool{}, truncated: map[string]bool{}}
	done := false
	a.part("one", func() { panic("x") })
	a.part("two", func() { done = true })
	if !done || !reflect.DeepEqual(a.warnings, map[string]bool{"could not read: one": true}) {
		t.Errorf("done %v, warnings %v", done, a.warnings)
	}
}

// lateReader ends the time, or breaks the scan, when a place of the file is read.
type lateReader struct {
	io.ReaderAt
	after int64
	stop  func()
}

func (r lateReader) ReadAt(b []byte, off int64) (int, error) {
	if off >= r.after {
		r.stop()
	}
	return r.ReaderAt.ReadAt(b, off)
}

func TestScanStopsInBigFile(t *testing.T) {
	file := append(elfSpec{data: []byte("https://first.vendor.test\x00" + fakeKey("\n") + "\x00")}.build(), make([]byte, 5*windowSize)...)
	copy(file[4*windowSize:], "https://last.vendor.test\x00")
	size, want := int64(len(file)), sha256.Sum256(file)
	for _, panics := range []bool{false, true} {
		for _, c := range []struct {
			after     int64
			endpoints int
		}{{0, 0}, {2 * windowSize, 1}, {5 * windowSize, 2}, {size, 2}} {
			a := &analysis{warnings: map[string]bool{}, truncated: map[string]bool{}}
			s := newScanner(a)
			stop := func() { a.deadline = time.Unix(1, 0) }
			if panics {
				stop = func() { s.perNote, s.seen = nil, nil } // the next find panics
			}
			sum := sha256.New()
			if err := s.run(lateReader{bytes.NewReader(file), c.after, stop}, size, sum); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(sum.Sum(nil), want[:]) {
				t.Errorf("panics=%v after %d: the hash is not complete", panics, c.after)
			}
			if panics {
				if found := c.after < 5*windowSize; found == s.complete || found != a.warnings["could not read: strings"] {
					t.Errorf("after %d: complete %v, warnings %v", c.after, s.complete, a.warnings)
				}
				continue
			}
			if c.after == size {
				stop() // between the scan and the private keys
			}
			endpoints, secrets, _ := s.result(bytes.NewReader(file), size)
			if len(endpoints) != c.endpoints || len(secrets) > 0 || !a.truncated["secrets"] || len(a.warnings) == 0 {
				t.Errorf("after %d: endpoints %v, secrets %v, truncated %v, warnings %v", c.after, endpoints, secrets, a.truncated, a.warnings)
			}
		}
	}
}

func TestRecords(t *testing.T) {
	file := make([]byte, 20000*4)
	for i := range 20000 {
		binary.LittleEndian.PutUint32(file[4*i:], uint32(i))
	}
	a := &analysis{warnings: map[string]bool{}}
	im := a.newImage(bytes.NewReader(file), 0, int64(len(file)))
	next := uint32(1)
	if !im.records(4, 19999, 4, func(b []byte) {
		if got := binary.LittleEndian.Uint32(b); got != next || len(b) != 4 {
			t.Fatalf("got %d, want %d", got, next)
		}
		next++
	}) || next != 20000 {
		t.Errorf("stopped at %d", next)
	}
	for _, c := range [][3]uint64{{0, 0, 4}, {4, 20000, 4}, {1 << 63, 1, 4}, {0, maxTable, 4}} {
		if im.records(c[0], c[1], c[2], func([]byte) { t.Errorf("%v: an entry", c) }) {
			t.Errorf("%v was read", c)
		}
	}
	// The time can end inside of a large table.
	next = 0
	if im.records(0, 20000, 4, func([]byte) { next++; a.deadline = time.Unix(1, 0) }) || next != 8192 ||
		!a.warnings["time limit reached before: the end of a table"] {
		t.Errorf("%d entries after the end of the time, warnings %v", next, a.warnings)
	}
}
