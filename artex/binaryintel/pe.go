package binaryintel

import (
	"debug/pe"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// maxSymbols bounds the imported or exported functions of one PE file: each one
// is a read of its own.
const maxSymbols = 1 << 17

// peFacts is what the checks of a PE image need beyond the common part.
type peFacts struct {
	is        bool
	header    bool // the optional header was read
	machine   uint16
	flags     uint16 // of the file header
	dllFlags  uint16
	exFlags   uint32 // extended characteristics of the debug directory
	imageBase uint64
	sector    uint64 // the loader rounds places in the file down to a multiple
	symbols   region // COFF string table, for long section names
	dirs      [16]region
	linker    string
	rich      bool

	loadConfig   bool
	configRead   bool // false when the directory is there but cannot be read
	debugRead    bool // false when the debug directory cannot be read completely
	cookie       uint64
	handlerTable uint64
	handlers     uint64
	guardFlags   uint32

	managed bool
	ilOnly  bool
}

var peArch = map[uint16]string{
	pe.IMAGE_FILE_MACHINE_I386: "x86", pe.IMAGE_FILE_MACHINE_AMD64: "x86_64",
	pe.IMAGE_FILE_MACHINE_ARM: "arm", pe.IMAGE_FILE_MACHINE_ARMNT: "arm",
	pe.IMAGE_FILE_MACHINE_ARM64: "arm64", pe.IMAGE_FILE_MACHINE_EBC: "ebc",
	pe.IMAGE_FILE_MACHINE_RISCV64: "riscv",
}

var peSubsystem = map[uint16]string{
	pe.IMAGE_SUBSYSTEM_NATIVE: "native", pe.IMAGE_SUBSYSTEM_WINDOWS_GUI: "windows_gui",
	pe.IMAGE_SUBSYSTEM_WINDOWS_CUI: "windows_console", pe.IMAGE_SUBSYSTEM_POSIX_CUI: "posix_console",
	pe.IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:  "windows_ce",
	pe.IMAGE_SUBSYSTEM_EFI_APPLICATION: "efi_application", pe.IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: "efi_boot_driver",
	pe.IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER: "efi_runtime_driver", pe.IMAGE_SUBSYSTEM_EFI_ROM: "efi_rom",
	pe.IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION: "windows_boot_application",
}

// openPE reads the headers, then every directory it can. An MZ file without a
// PE header is not taken.
func (im *image) openPE() bool {
	dos := im.at(0, 64)
	if dos == nil {
		return false
	}
	start := uint64(binary.LittleEndian.Uint32(dos[0x3c:]))
	h := im.at(start, 24+2)
	if h == nil || string(h[:4]) != "PE\x00\x00" {
		return false
	}
	switch im.order.Uint16(h[24:]) {
	case 0x10b:
		im.Bits = 32
	case 0x20b:
		im.Bits = 64
	default:
		return false
	}
	im.pe.is, im.ByteOrder = true, "little"
	im.pe.machine, im.pe.flags = im.order.Uint16(h[4:]), im.order.Uint16(h[22:])
	im.Arch = peArch[im.pe.machine]
	if im.Arch == "" {
		im.Arch = fmt.Sprintf("machine 0x%x", im.pe.machine)
	}
	im.Linking, im.Symbols = "static", "stripped"
	sections, optSize := uint64(im.order.Uint16(h[6:])), uint64(im.order.Uint16(h[20:]))
	if at, n := uint64(im.order.Uint32(h[12:])), uint64(im.order.Uint32(h[16:])); at != 0 && n != 0 && at+18*n < uint64(im.size) {
		im.Symbols = Present
		im.pe.symbols = region{off: at + 18*n, size: uint64(im.size) - at - 18*n}
	}
	im.a.part("optional header", func() { im.peOptional(start+24, optSize) })
	im.a.part("section headers", func() { im.peSections(start+24+optSize, sections) })
	im.a.part("rich header", func() { im.peRich(start) })
	im.a.part("import directory", func() { im.peImports(im.pe.dirs[pe.IMAGE_DIRECTORY_ENTRY_IMPORT], 20, 12, 0, 16, false) })
	im.a.part("delayed import directory", func() {
		im.peImports(im.pe.dirs[pe.IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT], 32, 4, 16, 12, true)
	})
	im.a.part("export directory", im.peExports)
	im.a.part("load configuration", im.peLoadConfig)
	im.a.part("debug directory", im.peDebug)
	im.a.part("runtime header", im.peManaged)
	im.peType()
	im.hard = im.peChecks
	return true
}

func (im *image) peOptional(off, size uint64) {
	base := uint64(96) // offset of the directories
	if im.Bits == 64 {
		base = 112
	}
	b := im.at(off, min(size, base+16*8))
	if uint64(len(b)) < base {
		im.a.warn("optional header")
		return
	}
	im.pe.header = true
	im.pe.linker = fmt.Sprintf("%d.%d", b[2], b[3])
	im.entry = uint64(im.order.Uint32(b[16:]))
	if im.Bits == 64 {
		im.pe.imageBase = im.order.Uint64(b[24:])
	} else {
		im.pe.imageBase = uint64(im.order.Uint32(b[28:]))
	}
	// Drivers with a smaller alignment are mapped as they are.
	if im.order.Uint32(b[36:]) >= 512 {
		im.pe.sector = 512
	}
	headers := uint64(im.order.Uint32(b[60:]))
	im.loads = append(im.loads, region{size: min(headers, uint64(im.size))})
	im.ABI.Subsystem = peSubsystem[im.order.Uint16(b[68:])]
	im.pe.dllFlags = im.order.Uint16(b[70:])
	im.ABI.MinOS = fmt.Sprintf("%d.%d", im.order.Uint16(b[48:]), im.order.Uint16(b[50:]))
	count := uint64(im.order.Uint32(b[base-4:]))
	for i := range min(count, (uint64(len(b))-base)/8) {
		d := b[base+8*i:]
		im.pe.dirs[i] = region{addr: uint64(im.order.Uint32(d)), size: uint64(im.order.Uint32(d[4:]))}
	}
}

func (im *image) peSections(off, num uint64) {
	if num == 0 {
		return
	}
	table := im.at(off, num*40)
	if num > maxHeaders || table == nil {
		im.a.warn("section headers")
		return
	}
	for ; len(table) > 0; table = table[40:] {
		flags := im.order.Uint32(table[36:])
		g := region{name: cstr(table[:8], 0), mem: uint64(im.order.Uint32(table[8:])), addr: uint64(im.order.Uint32(table[12:])),
			size: uint64(im.order.Uint32(table[16:])), off: uint64(im.order.Uint32(table[20:])) &^ (max(im.pe.sector, 1) - 1),
			read: flags&pe.IMAGE_SCN_MEM_READ != 0, write: flags&pe.IMAGE_SCN_MEM_WRITE != 0, exec: flags&pe.IMAGE_SCN_MEM_EXECUTE != 0}
		if at, err := strconv.ParseUint(strings.TrimPrefix(g.name, "/"), 10, 32); err == nil && g.name[0] == '/' && at < im.pe.symbols.size {
			g.name = im.name(im.pe.symbols.off + at)
		}
		im.regions = append(im.regions, g)
	}
	im.loads = append(im.loads, im.regions...)
	im.SectionTotal = len(im.regions)
}

// peRich finds the note of the Microsoft linker between the DOS stub and the PE
// header. It only shows that this toolchain was used, and how many tools of it.
func (im *image) peRich(start uint64) {
	b := im.at(0, min(start, 4096))
	end := strings.LastIndex(string(b), "Rich")
	if end < 0 || end+8 > len(b) {
		return
	}
	key := im.order.Uint32(b[end+4:])
	const dans = 0x536e6144
	var build uint32
	for i, tools := end-8, 0; i >= 0; i, tools = i-8, tools+1 {
		id, uses := im.order.Uint32(b[i:])^key, im.order.Uint32(b[i+4:])^key
		if id == dans && uses == 0 {
			im.pe.rich = true
			// One entry is padding.
			im.hint("compiler", "Microsoft C/C++", "", fmt.Sprintf("Rich header with %d tools, highest build %d", max(tools-1, 0), build))
			return
		}
		build = max(build, id&0xffff)
	}
}

// atRVA reads n bytes at an address of the loaded image.
func (im *image) atRVA(rva, n uint64) []byte {
	off, ok := im.offset(rva)
	if !ok {
		return nil
	}
	return im.at(off, n)
}

func (im *image) nameRVA(rva uint64) string {
	off, ok := im.offset(rva)
	if !ok {
		return ""
	}
	return im.name(off)
}

// peImports reads an import directory. The descriptors of delayed imports have
// other places for the same fields: the name, the lookup table and the address
// table, and v1 descriptors (Attributes bit 0 clear) carry VAs instead of RVAs.
func (im *image) peImports(dir region, size, nameAt, lookupAt, addressAt uint64, delay bool) {
	if dir.addr == 0 {
		return
	}
	im.Linking = "dynamic"
	step := uint64(im.Bits / 8)
	for i := range uint64(maxHeaders) {
		d := im.atRVA(dir.addr+i*size, size)
		if d == nil {
			im.a.warn("import directory")
			return
		}
		rawName := uint64(im.order.Uint32(d[nameAt:]))
		if rawName == 0 {
			return
		}
		va := delay && im.order.Uint32(d)&1 == 0
		toRVA := func(addr uint64) (uint64, bool) {
			if !va {
				return addr, true
			}
			if addr < im.pe.imageBase {
				return 0, false
			}
			return addr - im.pe.imageBase, true
		}
		nameRVA, ok := toRVA(rawName)
		if !ok || nameRVA == 0 {
			im.a.warn("import directory")
			continue
		}
		library := strings.ToLower(im.nameRVA(nameRVA))
		im.addLibrary(library)
		rawTable := uint64(im.order.Uint32(d[lookupAt:]))
		if rawTable == 0 {
			rawTable = uint64(im.order.Uint32(d[addressAt:]))
		}
		table, ok := toRVA(rawTable)
		if rawTable == 0 || !ok || table == 0 {
			im.a.warn("imported functions")
			continue
		}
		for ; ; table += step {
			b := im.atRVA(table, step)
			if b == nil {
				im.a.warn("imported functions")
				break
			}
			v := im.word(b)
			if v == 0 {
				break
			}
			if im.ImportTotal == maxSymbols {
				im.a.cut("imports")
				return
			}
			if v>>(im.Bits-1) == 1 {
				im.addOrdinal(library, uint16(v))
			} else {
				rva, ok := toRVA(v)
				if !ok || rva == 0 || rva > 0x7fffffff {
					im.a.warn("imported functions")
					break
				}
				off, ok := im.offset(rva + 2)
				if !ok || off >= uint64(im.size) {
					im.a.warn("imported functions")
					break
				}
				name := im.name(off)
				if name == "" {
					im.a.warn("imported functions")
					break
				}
				im.addImport(name)
			}
		}
	}
	im.a.cut("libraries")
}

func (im *image) peExports() {
	dir := im.pe.dirs[pe.IMAGE_DIRECTORY_ENTRY_EXPORT]
	if dir.addr == 0 {
		return
	}
	d := im.atRVA(dir.addr, 40)
	if d == nil {
		im.a.warn("export directory")
		return
	}
	functions, names := uint64(im.order.Uint32(d[20:])), uint64(im.order.Uint32(d[24:]))
	if names > maxSymbols {
		names = maxSymbols
		im.a.cut("exports")
	}
	off, ok := im.offset(uint64(im.order.Uint32(d[32:])))
	if names > 0 && !(ok && im.records(off, names, 4, func(b []byte) { im.addExport(im.nameRVA(uint64(im.order.Uint32(b)))) })) {
		im.a.warn("export names")
	}
	// Functions without a name count too. An empty entry is a gap in the numbers.
	total := 0
	if off, ok := im.offset(uint64(im.order.Uint32(d[28:]))); ok {
		im.records(off, functions, 4, func(b []byte) {
			if im.order.Uint32(b) != 0 {
				total++
			}
		})
	}
	im.ExportTotal = max(im.ExportTotal, total)
}

func (im *image) peLoadConfig() {
	dir := im.pe.dirs[pe.IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG]
	if dir.addr == 0 {
		im.pe.configRead = true
		return
	}
	head := im.atRVA(dir.addr, 4)
	if head == nil {
		im.a.warn("load configuration")
		return
	}
	size := uint64(im.order.Uint32(head))
	if size < 4 {
		im.a.warn("load configuration")
		return
	}
	b := im.atRVA(dir.addr, min(size, 512))
	if b == nil {
		im.a.warn("load configuration")
		return
	}
	im.pe.loadConfig, im.pe.configRead = true, true
	cookie, handlers, guard := 60, 68, 88
	if im.Bits == 64 {
		cookie, handlers, guard = 88, 104, 144
	}
	step := im.Bits / 8
	if len(b) >= cookie+step {
		im.pe.cookie = im.word(b[cookie:])
	}
	if table := cookie + step; len(b) >= table+step {
		im.pe.handlerTable = im.word(b[table:])
	}
	if len(b) >= handlers+step {
		im.pe.handlers = im.word(b[handlers:])
	}
	if len(b) >= guard+4 {
		im.pe.guardFlags = im.order.Uint32(b[guard:])
	}
}

func (im *image) peDebug() {
	const codeView, exCharacteristics = 2, 20
	dir := im.pe.dirs[pe.IMAGE_DIRECTORY_ENTRY_DEBUG]
	if dir.addr == 0 || dir.size == 0 {
		im.pe.debugRead = true
		return
	}
	if dir.size < 28 {
		im.a.warn("debug directory")
		return
	}
	table := im.atRVA(dir.addr, min(dir.size, 64*28))
	if table == nil {
		im.a.warn("debug directory")
		return
	}
	complete := dir.size <= 64*28 && dir.size%28 == 0
	if !complete {
		im.a.warn("debug directory")
	}
	for ; len(table) >= 28; table = table[28:] {
		size := uint64(im.order.Uint32(table[16:]))
		rva := uint64(im.order.Uint32(table[20:]))
		off := uint64(im.order.Uint32(table[24:]))
		switch im.order.Uint32(table[12:]) {
		case codeView:
			if off != 0 {
				if b := im.at(off, min(size, 24+maxName)); len(b) > 24 && string(b[:4]) == "RSDS" {
					path := cstr(b, 24)
					im.Build.PDB = clean(path[strings.LastIndexAny(path, `/\`)+1:])
				}
			}
		case exCharacteristics:
			var b []byte
			if size >= 4 {
				if off != 0 {
					b = im.at(off, 4)
				} else if rva != 0 {
					b = im.atRVA(rva, 4)
				}
			}
			if b == nil {
				complete = false
				im.a.warn("debug directory")
			} else {
				im.pe.exFlags |= im.order.Uint32(b)
			}
		}
	}
	im.pe.debugRead = complete
}

func (im *image) peManaged() {
	dir := im.pe.dirs[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR]
	if dir.addr == 0 {
		return
	}
	im.pe.managed = true
	version := ""
	if h := im.atRVA(dir.addr, 20); h == nil {
		im.a.warn("runtime header")
	} else {
		im.pe.ilOnly = im.order.Uint32(h[16:])&1 != 0
		meta := uint64(im.order.Uint32(h[8:]))
		if m := im.atRVA(meta, 16); m != nil && string(m[:4]) == "BSJB" {
			version = im.nameRVA(meta + 16)
		}
	}
	im.hint("runtime", ".NET", version, "CLR runtime header")
}

func (im *image) peType() {
	kernel := false
	for _, lib := range im.Libraries {
		switch lib {
		case "ntoskrnl.exe", "hal.dll", "fltmgr.sys", "ndis.sys", "win32k.sys", "wdfldr.sys", "storport.sys":
			kernel = true
		}
	}
	switch {
	case im.ABI.Subsystem == "native" && kernel, strings.HasSuffix(im.ABI.Subsystem, "_driver"):
		im.Type = "driver"
	case im.pe.flags&pe.IMAGE_FILE_DLL != 0:
		im.Type = "shared_library"
	default:
		im.Type = "executable"
	}
}

func (im *image) peChecks() {
	if !im.pe.header {
		for _, name := range []string{"aslr", "high_entropy_va", "dep", "signature", "cfg", "cet", "safe_seh", "gs_cookie"} {
			im.check(name, Unknown, "the optional header could not be read")
		}
		return
	}
	has := func(flag uint16) bool { return im.pe.dllFlags&flag != 0 }
	aslr := has(pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) && im.pe.flags&pe.IMAGE_FILE_RELOCS_STRIPPED == 0
	switch {
	case aslr:
		im.check("aslr", Present, "DYNAMIC_BASE")
	case has(pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE):
		im.check("aslr", Absent, "DYNAMIC_BASE, but the relocations were removed")
	default:
		im.check("aslr", Absent, "DYNAMIC_BASE is not set")
	}
	switch {
	case im.Bits == 32:
		im.check("high_entropy_va", NotApplicable, "32-bit image")
	case !has(pe.IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA):
		im.check("high_entropy_va", Absent, "HIGH_ENTROPY_VA is not set")
	case !aslr:
		im.check("high_entropy_va", Absent, "HIGH_ENTROPY_VA has no effect without ASLR")
	default:
		im.check("high_entropy_va", Present, "HIGH_ENTROPY_VA")
	}
	switch {
	case has(pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT):
		im.check("dep", Present, "NX_COMPAT")
	case im.Bits == 64:
		im.check("dep", Partial, "NX_COMPAT is not set; Windows enforces DEP for 64-bit processes anyway")
	default:
		im.check("dep", Absent, "NX_COMPAT is not set")
	}

	signature := im.pe.dirs[pe.IMAGE_DIRECTORY_ENTRY_SECURITY] // its address is a place in the file
	switch {
	case signature.addr == 0 || signature.size == 0:
		im.check("signature", Absent, "no certificate table; a Windows component can be signed in a catalogue file instead")
	case !im.holds(signature.addr, signature.size):
		im.check("signature", Unknown, "the certificate table lies outside of the file")
	default:
		im.sigOff, im.sigEnd = signature.addr, signature.addr+signature.size
		im.check("signature", Present, "a certificate table is there; the signature was not verified")
	}

	if im.pe.ilOnly {
		for _, name := range []string{"cfg", "cet", "safe_seh", "gs_cookie"} {
			im.check(name, NotApplicable, "managed code only")
		}
		return
	}
	const instrumented = 0x100
	switch {
	case !has(pe.IMAGE_DLLCHARACTERISTICS_GUARD_CF):
		im.check("cfg", Absent, "GUARD_CF is not set")
	case !im.pe.configRead:
		im.check("cfg", Unknown, "GUARD_CF; the load configuration could not be read")
	case im.pe.guardFlags&instrumented == 0:
		im.check("cfg", Partial, "GUARD_CF, but the load configuration does not say that calls are checked")
	default:
		im.check("cfg", Present, "GUARD_CF, and calls are checked by the load configuration")
	}
	switch {
	case im.Arch != "x86" && im.Arch != "x86_64":
		im.check("cet", NotApplicable, "shadow stacks need an x86 processor")
	case im.pe.exFlags&1 != 0:
		im.check("cet", Present, "CET_COMPAT in the debug directory")
	case !im.pe.debugRead:
		im.check("cet", Unknown, "the debug directory could not be read")
	default:
		im.check("cet", Absent, "no CET_COMPAT entry in the debug directory")
	}
	switch {
	case im.Arch != "x86":
		im.check("safe_seh", NotApplicable, "only 32-bit x86 keeps handlers on the stack")
	case has(pe.IMAGE_DLLCHARACTERISTICS_NO_SEH):
		im.check("safe_seh", Present, "NO_SEH: the image has no exception handlers")
	case !im.pe.configRead:
		im.check("safe_seh", Unknown, "the load configuration could not be read")
	case im.pe.handlerTable != 0 && im.pe.handlers != 0:
		im.check("safe_seh", Present, fmt.Sprintf("%d handlers registered in the load configuration", im.pe.handlers))
	default:
		im.check("safe_seh", Absent, "no handler table in the load configuration")
	}
	switch {
	case im.pe.cookie != 0:
		im.check("gs_cookie", Present, "a security cookie in the load configuration")
	case im.names["canary"]:
		im.check("gs_cookie", Present, "the program refers to the stack check function")
	case im.hinted("Go"):
		im.check("gs_cookie", NotApplicable, "standard Go builds have none")
	case !im.pe.configRead:
		im.check("gs_cookie", Unknown, "the load configuration could not be read")
	case !im.pe.loadConfig && !im.pe.rich:
		im.check("gs_cookie", Unknown, "no load configuration: not a Microsoft build, or a changed one")
	default:
		im.check("gs_cookie", Absent, "no security cookie in the load configuration")
	}
}
