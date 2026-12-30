package binaryintel

import (
	"bytes"
	"cmp"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"slices"
	"strings"
)

// machoFacts is what the checks of a Mach-O image need beyond the common part.
type machoFacts struct {
	is      bool
	read    bool // the load commands were read
	typ     macho.Type
	flags   uint32
	symbols bool // the symbol table was read

	restrict    bool // a __RESTRICT,__restrict section
	objc        bool
	swift       bool
	goSection   bool
	encryptInfo bool
	encrypted   bool

	signature          bool // there is one
	signed             bool // and its code directory was read
	csFlags            uint32
	team               string
	entitlementsUnread bool            // entitlements or signature slots could not be read
	weakening          map[string]bool // weakening entitlements set to true, even past maxListed
}

// Load commands and values debug/macho has no name for.
const (
	reqDyld = 0x80000000

	cmdLoadDylinker  = 0xe // debug/macho names the command of the loader itself
	cmdWeakDylib     = 0x18 | reqDyld
	cmdReexportDylib = 0x1f | reqDyld
	cmdLazyDylib     = 0x20
	cmdUpwardDylib   = 0x23 | reqDyld
	cmdRpath         = 0x1c | reqDyld
	cmdUUID          = 0x1b
	cmdCodeSignature = 0x1d
	cmdEncryption32  = 0x21
	cmdEncryption64  = 0x2c
	cmdMinMacOS      = 0x24
	cmdMinIOS        = 0x25
	cmdMinTvOS       = 0x2f
	cmdMinWatchOS    = 0x30
	cmdBuildVersion  = 0x32
	cmdMain          = 0x28 | reqDyld

	csAdHoc             = 0x2
	csRestrict          = 0x800
	csLibraryValidation = 0x2000
	csRuntime           = 0x10000
)

var machoArch = map[macho.Cpu]string{
	macho.Cpu386: "x86", macho.CpuAmd64: "x86_64", macho.CpuArm: "arm", macho.CpuArm64: "arm64",
	macho.CpuPpc: "ppc", macho.CpuPpc64: "ppc64",
}

var machoType = map[macho.Type]string{
	macho.TypeObj: "object", macho.TypeExec: "executable", macho.TypeDylib: "shared_library", macho.TypeBundle: "bundle",
	4: "core", 7: "dynamic_linker", 10: "debug_symbols", 11: "driver",
}

var machoPlatform = map[uint32]string{
	1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 5: "bridgeos", 6: "mac_catalyst", 7: "ios_simulator",
	8: "tvos_simulator", 9: "watchos_simulator", 10: "driverkit", 11: "visionos", 12: "visionos_simulator",
}

// machoLeast is the shortest form of each load command that is read.
var machoLeast = map[uint32]int{
	uint32(macho.LoadCmdSegment): 56, uint32(macho.LoadCmdSegment64): 72, uint32(macho.LoadCmdSymtab): 24,
	uint32(macho.LoadCmdDylib): 12, cmdWeakDylib: 12, cmdReexportDylib: 12, cmdLazyDylib: 12, cmdUpwardDylib: 12,
	cmdLoadDylinker: 12, cmdRpath: 12, cmdUUID: 24, cmdCodeSignature: 16,
	cmdEncryption32: 20, cmdEncryption64: 20, cmdMinMacOS: 16, cmdMinIOS: 16, cmdMinTvOS: 16, cmdMinWatchOS: 16,
	cmdBuildVersion: 24, cmdMain: 16,
}

// openUniversal reads the images of a universal file. A Java class file starts
// with the same number, followed by its version, which is 45 or more.
func (a *analysis) openUniversal(r io.ReaderAt, size int64) (images []*image) {
	const maxCount = 44
	v := view{r: r, size: size}
	h := v.at(0, 8)
	if h == nil {
		return nil
	}
	entry := uint64(20)
	switch count := binary.BigEndian.Uint32(h[4:]); {
	case count == 0 || count > maxCount:
		return nil
	case binary.BigEndian.Uint32(h) == macho.MagicFat+1:
		entry = 32
	case binary.BigEndian.Uint32(h) != macho.MagicFat:
		return nil
	}
	type slice struct{ off, size uint64 }
	var list []slice
	for i := range uint64(binary.BigEndian.Uint32(h[4:])) {
		b := v.at(8+i*entry, entry)
		if b == nil {
			a.warn("table of architectures")
			break
		}
		s := slice{uint64(binary.BigEndian.Uint32(b[8:])), uint64(binary.BigEndian.Uint32(b[12:]))}
		if entry == 32 {
			s = slice{binary.BigEndian.Uint64(b[8:]), binary.BigEndian.Uint64(b[16:])}
		}
		if s.off == 0 || !v.holds(s.off, s.size) {
			a.warn("an architecture outside of the file")
			continue
		}
		list = append(list, s)
	}
	slices.SortFunc(list, func(x, y slice) int { return cmp.Compare(x.off, y.off) })
	end := uint64(0)
	for _, s := range list {
		if s.off < end {
			a.warn("architectures that overlap")
			continue
		}
		if len(images) == maxImages {
			a.cut("images")
			break
		}
		// Only a plain image is read: a universal file inside of one is not valid.
		im := a.newImage(r, int64(s.off), int64(s.size))
		if !im.openMachO() {
			a.warn("an architecture that is no Mach-O image")
			continue
		}
		images, end = append(images, im), s.off+s.size
	}
	return images
}

func (im *image) openMachO() bool {
	h := im.at(0, 28)
	if h == nil {
		return false
	}
	im.ByteOrder = "little"
	switch {
	case binary.LittleEndian.Uint32(h) == macho.Magic32:
		im.Bits = 32
	case binary.LittleEndian.Uint32(h) == macho.Magic64:
		im.Bits = 64
	case binary.BigEndian.Uint32(h) == macho.Magic32:
		im.Bits, im.order, im.ByteOrder = 32, binary.BigEndian, "big"
	case binary.BigEndian.Uint32(h) == macho.Magic64:
		im.Bits, im.order, im.ByteOrder = 64, binary.BigEndian, "big"
	default:
		return false
	}
	im.macho.is = true
	cpu, sub := macho.Cpu(im.order.Uint32(h[4:])), im.order.Uint32(h[8:])&0xffffff
	im.Arch = machoArch[cpu]
	switch {
	case im.Arch == "":
		im.Arch = fmt.Sprintf("machine 0x%x", uint32(cpu))
	case cpu == macho.CpuArm64 && sub == 2:
		im.Arch = "arm64e"
	}
	im.macho.typ, im.macho.flags = macho.Type(im.order.Uint32(h[12:])), im.order.Uint32(h[24:])
	if im.Type = machoType[im.macho.typ]; im.Type == "" {
		im.Type = fmt.Sprintf("type %d", im.macho.typ)
	}
	im.Linking, im.Symbols = "static", Unknown
	im.a.part("load commands", func() { im.machoCommands(uint64(im.order.Uint32(h[16:])), uint64(im.order.Uint32(h[20:]))) })
	im.hard = im.machoChecks
	return true
}

func (im *image) machoCommands(count, size uint64) {
	start := uint64(28)
	if im.Bits == 64 {
		start = 32
	}
	cmds := im.at(start, size)
	if count > maxHeaders || size > maxMachO || cmds == nil {
		im.a.warn("load commands")
		return
	}
	im.macho.read = true
	entry, hasEntry := uint64(0), false
	u32 := func(b []byte, at int) uint64 { return uint64(im.order.Uint32(b[at:])) }
	for range count {
		if len(cmds) < 8 {
			im.a.warn("load commands")
			return
		}
		n := u32(cmds, 4)
		if n < 8 || n > uint64(len(cmds)) {
			im.a.warn("load commands")
			return
		}
		b := cmds[:n]
		cmds = cmds[n:]
		cmd := im.order.Uint32(b)
		if len(b) < machoLeast[cmd] {
			im.a.warn("a load command")
			continue
		}
		switch cmd {
		case uint32(macho.LoadCmdSegment), uint32(macho.LoadCmdSegment64):
			im.machoSegment(b)
		case uint32(macho.LoadCmdSymtab):
			im.a.part("symbol table", func() { im.machoSymbols(u32(b, 8), u32(b, 12), u32(b, 16), u32(b, 20)) })
		case uint32(macho.LoadCmdDylib), cmdWeakDylib, cmdReexportDylib, cmdLazyDylib, cmdUpwardDylib:
			im.Linking = "dynamic"
			im.addLibrary(cstr(b, u32(b, 8)))
		case cmdLoadDylinker:
			im.Linking = "dynamic"
			im.ABI.Interpreter = clean(cstr(b, u32(b, 8)))
		case cmdRpath:
			im.RunPaths = im.limit(im.RunPaths, clean(cstr(b, u32(b, 8))), "run_paths")
		case cmdUUID:
			im.Build.UUID = hex.EncodeToString(b[8:24])
		case cmdCodeSignature:
			im.macho.signature = true
			im.a.part("code signature", func() { im.machoSignature(u32(b, 8), u32(b, 12)) })
		case cmdEncryption32, cmdEncryption64:
			im.macho.encryptInfo, im.macho.encrypted = true, u32(b, 16) != 0
		case cmdMinMacOS, cmdMinIOS, cmdMinTvOS, cmdMinWatchOS:
			im.ABI.OS = map[uint32]string{cmdMinMacOS: "macos", cmdMinIOS: "ios", cmdMinTvOS: "tvos", cmdMinWatchOS: "watchos"}[cmd]
			im.ABI.MinOS, im.ABI.SDK = machoVersion(u32(b, 8)), machoVersion(u32(b, 12))
		case cmdBuildVersion:
			im.ABI.OS = machoPlatform[uint32(u32(b, 8))]
			im.ABI.MinOS, im.ABI.SDK = machoVersion(u32(b, 12)), machoVersion(u32(b, 16))
			for t := b[24:]; len(t) >= 8; t = t[8:] {
				switch version := machoVersion(u32(t, 4)); u32(t, 0) {
				case 1:
					im.hint("compiler", "clang", version, "build version command")
				case 2:
					im.hint("compiler", "swift", version, "build version command")
				case 3:
					im.hint("linker", "ld", version, "build version command")
				case 4:
					im.hint("linker", "lld", version, "build version command")
				}
			}
		case cmdMain:
			entry, hasEntry = im.order.Uint64(b[8:]), true
		}
	}
	if hasEntry {
		// The command counts from the start of the image, as the file does.
		for _, g := range im.loads {
			if entry >= g.off && entry-g.off < g.size {
				im.entry = g.addr + (entry - g.off)
			}
		}
	}
	im.SectionTotal = len(im.regions)
	if len(im.regions) == 0 {
		im.regions = im.loads
	}
}

// machoVersion writes the packed form of a version, 0x000b0100, as 11.1.
func machoVersion(v uint64) string {
	if v == 0 {
		return ""
	}
	s := fmt.Sprintf("%d.%d", v>>16, v>>8&0xff)
	if v&0xff != 0 {
		s += fmt.Sprintf(".%d", v&0xff)
	}
	return s
}

func (im *image) machoSegment(b []byte) {
	ptr := im.Bits / 8
	wide := im.order.Uint32(b) == uint32(macho.LoadCmdSegment64)
	if wide != (im.Bits == 64) {
		im.a.warn("a load command")
		return
	}
	tail := 24 + 4*ptr
	prot := im.order.Uint32(b[tail+4:]) // the initial one
	seg := region{name: cstr(b[8:24], 0), addr: im.word(b[24:]), mem: im.word(b[24+ptr:]),
		off: im.word(b[24+2*ptr:]), size: im.word(b[24+3*ptr:]), read: prot&1 != 0, write: prot&2 != 0, exec: prot&4 != 0}
	im.loads = append(im.loads, seg)
	step := 32 + 2*ptr + 28
	if wide {
		step = 80
	}
	rest := b[tail+16:]
	for range im.order.Uint32(b[tail+8:]) {
		if len(rest) < step || len(im.regions) == maxHeaders {
			im.a.warn("sections of a segment")
			return
		}
		s := rest[:step]
		rest = rest[step:]
		size, tail := im.word(s[32+ptr:]), 32+2*ptr
		flags := im.order.Uint32(s[tail+16:])
		name := cstr(s[:16], 0)
		g := region{name: seg.name + "," + name, addr: im.word(s[32:]), mem: size, off: uint64(im.order.Uint32(s[tail:])), size: size,
			read: seg.read, write: seg.write, exec: seg.exec && flags&0x80000400 != 0} // holds instructions
		if kind := flags & 0xff; kind == 1 || kind == 12 || kind == 18 {
			g.size = 0 // filled with zeros
		}
		im.regions = append(im.regions, g)
		switch {
		case seg.name == "__RESTRICT" && name == "__restrict":
			im.macho.restrict = true
		case name == "__objc_classlist", name == "__objc_imageinfo", name == "__image_info":
			im.macho.objc = true
		case strings.HasPrefix(name, "__swift5_"):
			im.macho.swift = true
		case name == "__go_buildinfo", name == "__gopclntab":
			im.macho.goSection = true
		}
	}
}

func (im *image) machoSymbols(off, count, strOff, strSize uint64) {
	size := uint64(12)
	if im.Bits == 64 {
		size = 16
	}
	im.Symbols = "stripped"
	if count == 0 {
		im.macho.symbols = true
		return
	}
	strs := im.at(strOff, strSize)
	im.macho.symbols = strs != nil && im.records(off, count, size, func(table []byte) {
		typ := table[4]
		if typ&0xe0 != 0 {
			im.Symbols = Present // a debugging entry
			return
		}
		name := cstr(strs, uint64(im.order.Uint32(table)))
		name = strings.TrimPrefix(name, "_")
		external, undefined := typ&1 != 0, typ&0x0e == 0
		switch {
		case name == "":
		case !external:
			// strip leaves one name of its own.
			if !strings.HasPrefix(name, "radr://") {
				im.Symbols = Present
			}
		case undefined:
			im.addImport(name)
		case typ&0x10 == 0: // not private to the image
			im.addExport(name)
		}
	})
	if !im.macho.symbols {
		im.Symbols = Unknown
		im.a.warn("symbol table")
	}
}

// machoSignature reads the code directory and the entitlements. It does not
// verify anything.
func (im *image) machoSignature(off, size uint64) {
	const superBlob, codeDirectory, entitlements, entitlementsDER = 0xfade0cc0, 0xfade0c02, 0xfade7171, 0xfade7172
	be := binary.BigEndian // whatever the image uses
	b := im.at(off, size)
	if len(b) < 12 || be.Uint32(b) != superBlob {
		im.a.warn("code signature")
		return
	}
	im.sigOff, im.sigEnd = off, off+size
	count := uint64(be.Uint32(b[8:]))
	if count > 64 {
		im.a.warn("code signature")
		im.macho.entitlementsUnread = true
	}
	xmlEntitlements, hasDER := false, false
	for i := range min(count, 64) {
		if 12+8*i+8 > uint64(len(b)) {
			im.a.warn("code signature")
			im.macho.entitlementsUnread = true
			break
		}
		at := uint64(be.Uint32(b[12+8*i+4:]))
		if at+8 > uint64(len(b)) {
			im.a.warn("code signature")
			im.macho.entitlementsUnread = true
			continue
		}
		blob := b[at:]
		n := uint64(be.Uint32(blob[4:]))
		if n < 8 || n > uint64(len(blob)) {
			im.a.warn("code signature")
			im.macho.entitlementsUnread = true
			continue
		}
		blob = blob[:n]
		switch be.Uint32(blob) {
		case codeDirectory:
			if len(blob) < 44 || im.macho.signed {
				continue // the first directory is the primary one
			}
			im.macho.signed = true
			im.macho.csFlags = be.Uint32(blob[12:])
			if be.Uint32(blob[8:]) >= 0x20200 && len(blob) >= 52 && be.Uint32(blob[48:]) != 0 {
				im.macho.team = clean(cstr(blob, uint64(be.Uint32(blob[48:]))))
			}
		case entitlements:
			if len(blob) > maxMachO || !im.machoEntitlements(blob[8:]) {
				im.macho.entitlementsUnread = true
				im.a.warn("entitlements")
			} else {
				xmlEntitlements = true
			}
		case entitlementsDER:
			hasDER = true
		}
	}
	if hasDER && !xmlEntitlements {
		im.macho.entitlementsUnread = true
		im.a.warn("entitlements")
	}
}

// machoEntitlements lists the keys of the property list. Only the value true is
// shown: others can name customers or systems.
func (im *image) machoEntitlements(plist []byte) bool {
	const maxDepth = 32
	d := xml.NewDecoder(bytes.NewReader(plist))
	list := im.Entitlements
	depth := 0
	inPlist, inRootDict, sawRootDict := false, false, false
	inKey, key, keyCut := false, "", false
	pendingKey, pendingIdx, expectVal := "", -1, false
	finish := func() {
		slices.Sort(list)
		im.Entitlements = list
	}
	for {
		tok, err := d.Token()
		if err != nil {
			finish()
			return err == io.EOF && sawRootDict
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth++; depth > maxDepth || inKey {
				finish()
				return false
			}
			// plist, dict, then the keys and values of the outer dictionary
			switch depth {
			case 1:
				inPlist = t.Name.Local == "plist"
			case 2:
				if inPlist && t.Name.Local == "dict" {
					inRootDict = true
					sawRootDict = true
				}
			case 3:
				if !inRootDict {
					continue
				}
				if t.Name.Local == "key" {
					if expectVal {
						finish()
						return false
					}
					inKey, key, keyCut = true, "", false
					pendingIdx = -1
					continue
				}
				if expectVal && t.Name.Local == "true" {
					if pendingIdx >= 0 {
						list[pendingIdx] += "=true"
					}
					if !keyCut && slices.Contains(weakening, pendingKey) {
						if im.macho.weakening == nil {
							im.macho.weakening = map[string]bool{}
						}
						im.macho.weakening[pendingKey] = true
					}
				}
				expectVal, pendingIdx = false, -1
			}
		case xml.CharData:
			if inKey {
				if rem := maxName - len(key); rem > 0 {
					if len(t) > rem {
						keyCut = true
					}
					key += string(t[:min(len(t), rem)])
				} else if len(t) > 0 {
					keyCut = true
				}
			}
		case xml.EndElement:
			if inKey && depth == 3 {
				pendingKey = key
				if len(list) == maxListed {
					im.a.cut("entitlements")
					pendingIdx = -1
				} else {
					pendingIdx = len(list)
					list = append(list, clean(key))
				}
				expectVal = true
				inKey = false
			}
			switch depth {
			case 2:
				if inRootDict && expectVal {
					finish()
					return false
				}
				inRootDict = false
				expectVal, pendingIdx = false, -1
			case 1:
				inPlist = false
			}
			depth--
		}
	}
}

// weakening are the entitlements that take a protection from the process.
var weakening = []string{
	"com.apple.security.cs.allow-dyld-environment-variables",
	"com.apple.security.cs.allow-jit",
	"com.apple.security.cs.allow-unsigned-executable-memory",
	"com.apple.security.cs.debugger",
	"com.apple.security.cs.disable-executable-page-protection",
	"com.apple.security.cs.disable-library-validation",
	"com.apple.security.get-task-allow",
	"get-task-allow",
}

func (im *image) entitled(key string) bool {
	return im.macho.weakening[key] || slices.Contains(im.Entitlements, key+"=true")
}

func (im *image) machoChecks() {
	if im.Type == "object" || im.Type == "core" || im.Type == "debug_symbols" {
		return
	}
	if !im.macho.read {
		for _, name := range []string{"pie", "nx_stack", "nx_heap", "stack_canary", "arc", "code_signature",
			"hardened_runtime", "library_validation", "restrict", "encryption", "safe_entitlements"} {
			im.check(name, Unknown, "the load commands could not be read")
		}
		return
	}
	switch {
	case im.macho.typ != macho.TypeExec:
		im.check("pie", NotApplicable, "only a main program carries the flag; other images are always relocatable")
	case im.macho.flags&macho.FlagPIE != 0:
		im.check("pie", Present, "MH_PIE")
	default:
		im.check("pie", Absent, "MH_PIE is not set")
	}
	if im.macho.flags&macho.FlagAllowStackExecution != 0 {
		im.check("nx_stack", Absent, "MH_ALLOW_STACK_EXECUTION")
	} else {
		im.check("nx_stack", Present, "MH_ALLOW_STACK_EXECUTION is not set")
	}
	switch {
	case im.macho.flags&macho.FlagNoHeapExecution != 0:
		im.check("nx_heap", Present, "MH_NO_HEAP_EXECUTION")
	case im.Bits == 64:
		im.check("nx_heap", Present, "the default for 64-bit processes")
	default:
		im.check("nx_heap", Absent, "MH_NO_HEAP_EXECUTION is not set")
	}
	im.canaryCheck(func() bool { return false }, !im.macho.symbols)
	switch {
	case im.names["arc"]:
		im.check("arc", Present, "calls of automatic reference counting are imported")
	case !im.macho.objc && im.mangled["Objective-C"] == "":
		im.check("arc", NotApplicable, "no Objective-C")
	case !im.macho.symbols:
		im.check("arc", Unknown, "the symbols could not be read")
	default:
		im.check("arc", Absent, "Objective-C without calls of automatic reference counting")
	}
	im.signatureChecks()
	switch {
	case !im.macho.encryptInfo:
		im.check("encryption", NotApplicable, "no encryption command")
	case im.macho.encrypted:
		im.check("encryption", Present, "part of the code is encrypted and cannot be read here")
	default:
		im.check("encryption", Absent, "an encryption command that is switched off")
	}
}

func (im *image) signatureChecks() {
	flag := func(f uint32) bool { return im.macho.csFlags&f != 0 }
	// Why the file is not asked for the hardened runtime and library validation.
	exempt := ""
	switch {
	case im.macho.typ != macho.TypeExec:
		exempt = "the signature of the main program decides"
	case im.ABI.OS != "" && im.ABI.OS != "macos" && im.ABI.OS != "mac_catalyst":
		exempt = "a macOS protection; this system enforces its own"
	}
	switch {
	case im.macho.signature && !im.macho.signed:
		for _, name := range []string{"code_signature", "hardened_runtime", "library_validation", "safe_entitlements"} {
			im.check(name, Unknown, "the code signature could not be read")
		}
	case !im.macho.signed:
		im.check("code_signature", Absent, "no code signature")
		for _, name := range []string{"hardened_runtime", "library_validation"} {
			if exempt != "" {
				im.check(name, NotApplicable, exempt)
			} else {
				im.check(name, Absent, "not signed")
			}
		}
		im.check("safe_entitlements", NotApplicable, "not signed")
	default:
		switch {
		case flag(csAdHoc):
			im.check("code_signature", Partial, "ad hoc: it names no developer")
		case im.macho.team != "":
			im.check("code_signature", Present, "team "+im.macho.team+"; the signature was not verified")
		default:
			im.check("code_signature", Present, "without a team id; the signature was not verified")
		}
		switch {
		case exempt != "":
			im.check("hardened_runtime", NotApplicable, exempt)
		case flag(csRuntime):
			im.check("hardened_runtime", Present, "CS_RUNTIME")
		default:
			im.check("hardened_runtime", Absent, "CS_RUNTIME is not set")
		}
		switch disabled := im.entitled("com.apple.security.cs.disable-library-validation"); {
		case exempt != "":
			im.check("library_validation", NotApplicable, exempt)
		case !flag(csRuntime) && !flag(csLibraryValidation):
			im.check("library_validation", Absent, "neither CS_REQUIRE_LV nor the hardened runtime")
		case disabled:
			im.check("library_validation", Absent, "switched off by an entitlement")
		case im.macho.entitlementsUnread:
			im.check("library_validation", Unknown, "the entitlements could not be read")
		default:
			im.check("library_validation", Present, "only libraries of Apple or of the same team are loaded")
		}
		var weak []string
		for _, key := range weakening {
			if im.entitled(key) {
				weak = append(weak, key)
			}
		}
		switch {
		case len(weak) > 0:
			im.check("safe_entitlements", Absent, "weakened by "+strings.Join(weak, ", "))
		case im.macho.entitlementsUnread:
			im.check("safe_entitlements", Unknown, "the entitlements could not be read")
		default:
			im.check("safe_entitlements", Present, "none of the entitlements that weaken the process")
		}
	}
	if im.macho.restrict || flag(csRestrict) {
		im.check("restrict", Present, "loader variables are ignored")
	} else {
		im.check("restrict", Absent, "no __RESTRICT segment; the hardened runtime has the same effect")
	}
}
