package binaryintel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const libSystem = "/usr/lib/libSystem.B.dylib"

func TestMachOHardening(t *testing.T) {
	const pie, stackExec, heapNX = 0x200000, 0x20000, 0x1000000
	const adHoc, restrict, libVal, runtime = 0x2, 0x800, 0x2000, 0x10000
	key := func(name, value string) string { return "<key>" + name + "</key>" + value }
	noValidation := plist(key("com.apple.security.cs.disable-library-validation", "<true/>"))
	for _, c := range []struct {
		check, state, detail string
		spec                 machoSpec
	}{
		{"pie", Present, "MH_PIE", machoSpec{flags: pie}},
		{"pie", Absent, "not set", machoSpec{}},
		{"pie", NotApplicable, "main program", machoSpec{typ: 6}},
		{"nx_stack", Present, "not set", machoSpec{}},
		{"nx_stack", Absent, "ALLOW_STACK_EXECUTION", machoSpec{flags: stackExec}},
		{"nx_heap", Present, "default for 64-bit", machoSpec{}},
		{"nx_heap", Present, "MH_NO_HEAP_EXECUTION", machoSpec{bits: 32, flags: heapNX}},
		{"nx_heap", Absent, "not set", machoSpec{bits: 32}},
		{"stack_canary", Present, "refers to", machoSpec{imports: []string{"__stack_chk_fail"}}},
		{"stack_canary", Absent, "though the symbol table", machoSpec{libs: []string{libSystem}, imports: []string{"puts"}, locals: []string{"helper"}}},
		{"stack_canary", Unknown, "stripped", machoSpec{libs: []string{libSystem}, imports: []string{"puts"}}},
		{"stack_canary", Unknown, "static", machoSpec{locals: []string{"helper"}}},
		{"stack_canary", Unknown, "could not be read", machoSpec{noSymtab: true}},
		{"stack_canary", NotApplicable, "Go", machoSpec{sections: []string{"__DATA,__go_buildinfo"}}},
		{"arc", NotApplicable, "no Objective-C", machoSpec{}},
		{"arc", Present, "imported", machoSpec{sections: []string{"__DATA,__objc_imageinfo"}, imports: []string{"objc_release"}}},
		{"arc", Present, "imported", machoSpec{sections: []string{"__DATA,__objc_classlist"}, imports: []string{"objc_storeStrong"}}},
		{"arc", Absent, "without calls", machoSpec{sections: []string{"__DATA,__objc_classlist"}, imports: []string{"objc_msgSend"}}},
		{"arc", Absent, "without calls", machoSpec{imports: []string{"OBJC_CLASS_$_NSObject"}}},
		{"arc", Unknown, "could not be read", machoSpec{sections: []string{"__DATA,__objc_classlist"}, noSymtab: true}},
		{"code_signature", Absent, "no code signature", machoSpec{}},
		{"code_signature", Partial, "ad hoc", machoSpec{signed: true, csFlags: adHoc}},
		{"code_signature", Present, "team ABCDE12345; the signature was not verified", machoSpec{signed: true, team: "ABCDE12345"}},
		{"code_signature", Present, "without a team id", machoSpec{signed: true}},
		{"hardened_runtime", Absent, "not signed", machoSpec{}},
		{"hardened_runtime", Absent, "not set", machoSpec{signed: true}},
		{"hardened_runtime", Present, "CS_RUNTIME", machoSpec{signed: true, csFlags: runtime}},
		{"hardened_runtime", Present, "CS_RUNTIME", machoSpec{signed: true, csFlags: runtime, second: true}},
		{"hardened_runtime", NotApplicable, "macOS protection", machoSpec{signed: true, platform: 2}},
		{"hardened_runtime", NotApplicable, "macOS protection", machoSpec{platform: 2}},
		{"hardened_runtime", NotApplicable, "main program", machoSpec{signed: true, typ: 6}},
		{"hardened_runtime", NotApplicable, "main program", machoSpec{typ: 8}},
		{"library_validation", Absent, "not signed", machoSpec{}},
		{"library_validation", Absent, "neither", machoSpec{signed: true}},
		{"library_validation", Present, "same team", machoSpec{signed: true, csFlags: runtime}},
		{"library_validation", Present, "same team", machoSpec{signed: true, csFlags: libVal}},
		{"library_validation", Absent, "by an entitlement", machoSpec{signed: true, csFlags: runtime, plist: noValidation}},
		{"library_validation", NotApplicable, "macOS protection", machoSpec{signed: true, platform: 2}},
		{"library_validation", NotApplicable, "main program", machoSpec{signed: true, typ: 6}},
		{"library_validation", NotApplicable, "main program", machoSpec{typ: 8}},
		{"restrict", Absent, "no __RESTRICT", machoSpec{}},
		{"restrict", Present, "ignored", machoSpec{sections: []string{"__RESTRICT,__restrict"}}},
		{"restrict", Present, "ignored", machoSpec{signed: true, csFlags: restrict}},
		{"encryption", NotApplicable, "no encryption command", machoSpec{}},
		{"encryption", Absent, "switched off", machoSpec{encrypt: 1}},
		{"encryption", Present, "cannot be read here", machoSpec{encrypt: 2}},
		{"encryption", Present, "cannot be read here", machoSpec{bits: 32, encrypt: 2}},
		{"safe_entitlements", NotApplicable, "not signed", machoSpec{}},
		{"safe_entitlements", Present, "none of", machoSpec{signed: true}},
		{"safe_entitlements", Absent, "weakened by com.apple.security.cs.disable-library-validation", machoSpec{signed: true, plist: noValidation}},
		{"safe_entitlements", Absent, "weakened by com.apple.security.cs.allow-dyld-environment-variables, com.apple.security.cs.allow-jit, " +
			"com.apple.security.cs.allow-unsigned-executable-memory, com.apple.security.get-task-allow",
			machoSpec{signed: true, plist: plist(key("com.apple.security.get-task-allow", "<true/>") + key("com.apple.security.cs.allow-jit", "<true/>") +
				key("com.apple.security.cs.allow-unsigned-executable-memory", "<true/>") + key("com.apple.security.cs.allow-dyld-environment-variables", "<true/>"))}},
		{"safe_entitlements", Present, "none of", machoSpec{signed: true, plist: plist(key("com.apple.security.cs.allow-jit", "<false/>"))}},
	} {
		s, im := read(t, c.spec.build())
		noWarnings(t, s)
		if got := state(t, im, c.check); got.State != c.state || !strings.Contains(got.Detail, c.detail) {
			t.Errorf("%s: got %s (%s), want %s (%s)", c.check, got.State, got.Detail, c.state, c.detail)
		}
		if len(im.Hardening) != 11 {
			t.Errorf("%d checks", len(im.Hardening))
		}
	}
}

func TestMachOFacts(t *testing.T) {
	for _, bits := range []int{32, 64} {
		for _, big := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d big=%v", bits, big), func(t *testing.T) {
				s, im := read(t, machoSpec{bits: bits, big: big, libs: []string{libSystem, "@rpath/libFoo.dylib"}, rpaths: []string{"@loader_path/../Frameworks"},
					imports: []string{"system", "strcpy$UNIX2003", "puts"}, exports: []string{"plugin", "main"}, locals: []string{"helper"},
					uuid: []byte("0123456789abcdef"), platform: 1, tools: []uint32{3, 0x03fb0000, 1, 0x000f0001}}.build())
				noWarnings(t, s)
				order, arch := "little", "x86"
				if big {
					order = "big"
				}
				if bits == 64 {
					arch = "x86_64"
				}
				if s.Format != "macho" || im.Bits != bits || im.ByteOrder != order || im.Arch != arch || im.Type != "executable" ||
					im.Linking != "dynamic" || im.Symbols != Present || im.SectionTotal != 1 {
					t.Errorf("identity %+v", im)
				}
				if want := (ABI{OS: "macos", Interpreter: "/usr/lib/dyld", MinOS: "11.0", SDK: "14.2.1"}); im.ABI != want {
					t.Errorf("abi %+v", im.ABI)
				}
				if im.Build.UUID != "30313233343536373839616263646566" {
					t.Errorf("uuid %q", im.Build.UUID)
				}
				if !slices.Equal(im.Libraries, []string{libSystem, "@rpath/libFoo.dylib"}) || !slices.Equal(im.RunPaths, []string{"@loader_path/../Frameworks"}) {
					t.Errorf("libraries %q, run paths %q", im.Libraries, im.RunPaths)
				}
				want := []ImportGroup{{"command_execution", []string{"system"}, 1}, {"unbounded_copy", []string{"strcpy"}, 1}}
				if im.ImportTotal != 3 || !reflect.DeepEqual(im.Imports, want) {
					t.Errorf("%d imports %v", im.ImportTotal, im.Imports)
				}
				if im.ExportTotal != 2 || !slices.Equal(im.Exports, []string{"main", "plugin"}) {
					t.Errorf("%d exports %q", im.ExportTotal, im.Exports)
				}
				if h, _ := hintOf(im, "ld"); h.Kind != "linker" || h.Version != "1019.0" {
					t.Errorf("linker %+v", h)
				}
				if h, _ := hintOf(im, "clang"); h.Kind != "compiler" || h.Version != "15.0.1" {
					t.Errorf("compiler %+v", h)
				}
			})
		}
	}
	_, im := read(t, machoSpec{cpu: 0x0100000c, sub: 0x80000002, typ: 8, minMac: 0x000a0d00}.build())
	if im.Arch != "arm64e" || im.Type != "bundle" || im.ABI.OS != "macos" || im.ABI.MinOS != "10.13" || im.Linking != "static" {
		t.Errorf("arm64e bundle: %+v", im)
	}
}

func TestMachOEntitlements(t *testing.T) {
	entries := "<key>z.last</key><string>customer name</string><key>app.on</key><true/><key>app.off</key><false/>" +
		"<key>groups</key><array><string>TEAM.group</string><true/></array><key>nested</key><dict><key>inner</key><true/></dict>"
	s, im := read(t, machoSpec{signed: true, plist: plist(entries)}.build())
	noWarnings(t, s)
	if want := []string{"app.off", "app.on=true", "groups", "nested", "z.last"}; !slices.Equal(im.Entitlements, want) {
		t.Errorf("got %q, want %q", im.Entitlements, want)
	}
	const runtime = 0x10000
	for name, list := range map[string]string{
		"deep":             plist("<key>a</key>" + strings.Repeat("<array>", 5000) + strings.Repeat("</array>", 5000)),
		"cut":              "<plist><dict><key>a</key",
		"entity":           plist("<key>&unknown;</key><true/>"),
		"nested-key":       plist("<key>com.apple.security.cs.disable-library-<string>validation</string></key><true/>"),
		"consecutive-keys": plist("<key>com.example.a</key><key>com.example.b</key><true/>"),
		"trailing-key":     plist("<key>com.example.a</key><true/><key>com.example.dangling</key>"),
		"large":            plist(strings.Repeat(" ", maxMachO)),
		"empty":            " ",
	} {
		s, im := read(t, machoSpec{signed: true, csFlags: runtime, plist: list}.build())
		if !slices.Equal(s.Warnings, []string{"could not read: entitlements"}) {
			t.Errorf("%s: warnings %q", name, s.Warnings)
		}
		for _, check := range []string{"safe_entitlements", "library_validation"} {
			if got := state(t, im, check); got.State != Unknown {
				t.Errorf("%s: %s got %s (%s), want %s", name, check, got.State, got.Detail, Unknown)
			}
		}
	}

	// Unread trailing XML must not hide a weakening entitlement parsed before the error.
	s, im = read(t, machoSpec{signed: true, csFlags: runtime,
		plist: `<plist version="1.0"><dict><key>com.apple.security.cs.disable-library-validation</key><true/><key>cut`}.build())
	if !slices.Equal(s.Warnings, []string{"could not read: entitlements"}) {
		t.Errorf("partial cut: warnings %q", s.Warnings)
	}
	for _, check := range []string{"safe_entitlements", "library_validation"} {
		if got := state(t, im, check); got.State != Absent {
			t.Errorf("partial cut: %s got %s (%s), want %s", check, got.State, got.Detail, Absent)
		}
	}

	// Truncating the displayed list at maxListed must neither mutate the last
	// false entitlement into =true nor hide weakening entitlements past the cap.
	var sb strings.Builder
	for i := range maxListed - 1 {
		fmt.Fprintf(&sb, "<key>com.example.k%03d</key><false/>", i)
	}
	sb.WriteString("<key>com.apple.security.cs.allow-jit</key><false/>")
	sb.WriteString("<key>com.example.extra</key><true/>")
	s, im = read(t, machoSpec{signed: true, csFlags: runtime, plist: plist(sb.String())}.build())
	noWarnExcept := len(s.Warnings) == 0 && slices.Equal(s.Truncated, []string{"entitlements"})
	if len(im.Entitlements) != maxListed || !noWarnExcept {
		t.Errorf("false at cap: %d entitlements, warnings %q, truncated %q", len(im.Entitlements), s.Warnings, s.Truncated)
	}
	if slices.Contains(im.Entitlements, "com.apple.security.cs.allow-jit=true") {
		t.Errorf("false entitlement at cap was mutated to =true")
	}
	if got := state(t, im, "safe_entitlements"); got.State != Present {
		t.Errorf("false at cap: safe_entitlements got %s (%s), want %s", got.State, got.Detail, Present)
	}

	sb.Reset()
	for i := range maxListed {
		fmt.Fprintf(&sb, "<key>com.example.k%03d</key><true/>", i)
	}
	sb.WriteString("<key>com.apple.security.cs.disable-library-validation</key><true/>")
	sb.WriteString("<key>com.apple.security.get-task-allow</key><true/>")
	s, im = read(t, machoSpec{signed: true, csFlags: runtime, plist: plist(sb.String())}.build())
	if len(im.Entitlements) != maxListed || !slices.Equal(s.Truncated, []string{"entitlements"}) {
		t.Errorf("weakening past cap: %d entitlements, truncated %q", len(im.Entitlements), s.Truncated)
	}
	if got := state(t, im, "library_validation"); got.State != Absent {
		t.Errorf("weakening past cap: library_validation got %s (%s), want %s", got.State, got.Detail, Absent)
	}
	if got := state(t, im, "safe_entitlements"); got.State != Absent ||
		!strings.Contains(got.Detail, "com.apple.security.cs.disable-library-validation") ||
		!strings.Contains(got.Detail, "com.apple.security.get-task-allow") {
		t.Errorf("weakening past cap: safe_entitlements got %s (%s)", got.State, got.Detail)
	}

	// DER-only entitlements cannot be checked here and must fail closed as unknown;
	// a DER blob alongside a readable XML plist keeps normal results without warnings.
	s, im = read(t, machoSpec{signed: true, csFlags: runtime, der: []byte{0x30, 0x00}}.build())
	if !slices.Equal(s.Warnings, []string{"could not read: entitlements"}) {
		t.Errorf("der-only: warnings %q", s.Warnings)
	}
	for _, check := range []string{"safe_entitlements", "library_validation"} {
		if got := state(t, im, check); got.State != Unknown {
			t.Errorf("der-only: %s got %s (%s), want %s", check, got.State, got.Detail, Unknown)
		}
	}
	s, im = read(t, machoSpec{signed: true, csFlags: runtime, plist: plist("<key>com.example.ok</key><true/>"), der: []byte{0x30, 0x00}}.build())
	noWarnings(t, s)
	for _, check := range []string{"safe_entitlements", "library_validation"} {
		if got := state(t, im, check); got.State != Present {
			t.Errorf("xml+der: %s got %s (%s), want %s", check, got.State, got.Detail, Present)
		}
	}

	// A damaged entitlements slot in an otherwise readable SuperBlob must not report Present.
	damaged := machoSpec{signed: true, csFlags: runtime, plist: plist("<key>com.apple.security.get-task-allow</key><true/>")}.build()
	at := bytes.Index(damaged, []byte{0xfa, 0xde, 0x71, 0x71})
	binary.BigEndian.PutUint32(damaged[at+4:], 0xffffffff)
	s, im = read(t, damaged)
	if !slices.Contains(s.Warnings, "could not read: code signature") {
		t.Errorf("damaged slot: warnings %q", s.Warnings)
	}
	for _, check := range []string{"safe_entitlements", "library_validation"} {
		if got := state(t, im, check); got.State != Unknown {
			t.Errorf("damaged slot: %s got %s (%s), want %s", check, got.State, got.Detail, Unknown)
		}
	}
}

func TestUniversal(t *testing.T) {
	intel := machoSpec{exports: []string{"intel"}, data: []byte("go buildinf https://one.vendor.test/a\x00")}.build()
	arm := machoSpec{cpu: 0x0100000c, exports: []string{"arm"}, libs: []string{libSystem}, data: []byte("_MEIPASS2\x00")}.build()
	for _, wide := range []bool{false, true} {
		file := universal(wide, intel, arm)
		s, err := Analyze(bytes.NewReader(file), int64(len(file)), Options{})
		if err != nil {
			t.Fatal(err)
		}
		noWarnings(t, s)
		if s.Format != "macho" || len(s.Images) != 2 {
			t.Fatalf("%s with %d images", s.Format, len(s.Images))
		}
		x, a := s.Images[0], s.Images[1]
		if x.Arch != "x86_64" || x.Offset != 0x1000 || !slices.Equal(x.Exports, []string{"intel"}) || x.Linking != "static" {
			t.Errorf("first %+v", x)
		}
		if a.Arch != "arm64" || a.Offset <= x.Offset || !slices.Equal(a.Exports, []string{"arm"}) || a.Linking != "dynamic" {
			t.Errorf("second %+v", a)
		}
		// What a string says about the toolchain belongs to the image that holds it.
		if _, ok := hintOf(x, "PyInstaller"); ok {
			t.Error("hint in the wrong image")
		}
		if _, ok := hintOf(a, "PyInstaller"); !ok {
			t.Error("no hint in the second image")
		}
	}

	patch := func(change func(b []byte)) []byte {
		b := universal(false, intel, arm)
		change(b)
		return b
	}
	be := binary.BigEndian
	for _, c := range []struct {
		name, warning, cut string
		images             int
		file               []byte
	}{
		{"too many", "", "images", maxImages, universal(false, intel, intel, intel, arm, arm)},
		{"nested", "an architecture that is no Mach-O image", "", 1, universal(false, universal(false, arm), intel)},
		{"overlap", "architectures that overlap", "", 1, patch(func(b []byte) { be.PutUint32(b[28+8:], 0x1800) })},
		{"same twice", "architectures that overlap", "", 1, patch(func(b []byte) { be.PutUint32(b[28+8:], 0x1000) })},
		{"outside", "an architecture outside of the file", "", 1, patch(func(b []byte) { be.PutUint32(b[28+12:], 1<<30) })},
		{"count", "an architecture outside of the file", "", 2, patch(func(b []byte) { be.PutUint32(b[4:], 40) })},
		{"most", "an architecture outside of the file", "", 2, patch(func(b []byte) { be.PutUint32(b[4:], 44) })},
	} {
		s, err := Analyze(bytes.NewReader(c.file), int64(len(c.file)), Options{})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if len(s.Images) != c.images || c.warning != "" && !slices.Contains(s.Warnings, "could not read: "+c.warning) ||
			c.cut != "" && !slices.Contains(s.Truncated, c.cut) {
			t.Errorf("%s: %d images, warnings %q, truncated %q", c.name, len(s.Images), s.Warnings, s.Truncated)
		}
	}
}

// The number of images tells a universal file from a Java class file.
func TestUniversalCount(t *testing.T) {
	file := universal(false, machoSpec{}.build())
	binary.BigEndian.PutUint32(file[4:], 45)
	if _, err := Analyze(bytes.NewReader(file), int64(len(file)), Options{}); !errors.Is(err, ErrUnknownFormat) {
		t.Errorf("got %v", err)
	}
}

func TestMachODamagedHeaders(t *testing.T) {
	good := machoSpec{signed: true, imports: []string{"puts"}, libs: []string{libSystem}, data: make([]byte, 2*maxMachO)}.build()
	le := binary.LittleEndian
	for _, c := range []struct {
		name, warning string
		unknown       []string
		change        func(b []byte)
	}{
		{"size of the commands", "load commands", []string{"pie", "nx_stack", "nx_heap", "stack_canary", "arc", "code_signature", "hardened_runtime",
			"library_validation", "restrict", "encryption", "safe_entitlements"}, func(b []byte) { le.PutUint32(b[20:], 1<<30) }},
		{"size of the commands in a large file", "load commands", []string{"pie"}, func(b []byte) { le.PutUint32(b[20:], maxMachO+1) }},
		{"count of the commands", "load commands", nil, func(b []byte) { le.PutUint32(b[16:], 100) }},
		{"signature", "code signature", []string{"code_signature", "hardened_runtime", "library_validation", "safe_entitlements"},
			func(b []byte) { copy(b[bytes.Index(b, []byte{0xfa, 0xde, 0x0c, 0xc0}):], "none") }},
		{"code directory", "code signature", []string{"code_signature"},
			func(b []byte) { le.PutUint32(b[bytes.Index(b, []byte{0xfa, 0xde, 0x0c, 0x02})+4:], 0xffffffff) }},
	} {
		b := slices.Clone(good)
		c.change(b)
		s, im := read(t, b)
		if !slices.Equal(s.Warnings, []string{"could not read: " + c.warning}) {
			t.Errorf("%s: warnings %q", c.name, s.Warnings)
		}
		for _, name := range c.unknown {
			if got := state(t, im, name); got.State != Unknown {
				t.Errorf("%s: %s is %s (%s)", c.name, name, got.State, got.Detail)
			}
		}
	}
}
