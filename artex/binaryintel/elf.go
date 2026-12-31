package binaryintel

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

const maxNoteParts = 64 // note segments, and note sections, that are read

// elfFacts is what the checks of an ELF image need beyond the common part.
type elfFacts struct {
	is              bool
	typ             elf.Type
	machine         elf.Machine
	stackFlags      elf.ProgFlag
	hasStack        bool
	relro           bool
	headers         bool // the program headers were read
	dynamic         bool // there is a dynamic table
	loader          bool // it was read
	symbols         bool // the dynamic symbols were read
	runPaths        []string
	unreadPath      bool   // a part of the run path was not read
	flags           uint64 // DF_*
	flags1          uint64 // DF_1_*
	textRel         bool
	soname          bool
	features        uint32 // of .note.gnu.property
	featureNoteOff  uint64
	hasFeatureNote  bool
	featureConflict bool
	notesUnread     bool // a note segment/section or property could not be read
	strtab          region
	strtabUnread    bool
}

var elfArch = map[elf.Machine]string{
	elf.EM_386: "x86", elf.EM_X86_64: "x86_64", elf.EM_ARM: "arm", elf.EM_AARCH64: "arm64",
	elf.EM_RISCV: "riscv", elf.EM_MIPS: "mips", elf.EM_PPC: "ppc", elf.EM_PPC64: "ppc64",
	elf.EM_S390: "s390x", elf.EM_LOONGARCH: "loongarch", elf.EM_SPARCV9: "sparc64", elf.EM_BPF: "bpf",
}

// openELF reads the file header, then every table it can.
func (im *image) openELF() bool {
	ident := im.at(0, elf.EI_NIDENT)
	if ident == nil {
		return false
	}
	switch elf.Class(ident[elf.EI_CLASS]) {
	case elf.ELFCLASS32:
		im.Bits = 32
	case elf.ELFCLASS64:
		im.Bits = 64
	default:
		return false
	}
	im.ByteOrder = "little"
	switch elf.Data(ident[elf.EI_DATA]) {
	case elf.ELFDATA2LSB:
	case elf.ELFDATA2MSB:
		im.order, im.ByteOrder = binary.BigEndian, "big"
	default:
		return false
	}
	ptr := uint64(im.Bits / 8)
	h := im.at(0, 40+3*ptr)
	if h == nil {
		return false
	}
	im.elf.is = true
	im.elf.typ, im.elf.machine = elf.Type(im.order.Uint16(h[16:])), elf.Machine(im.order.Uint16(h[18:]))
	im.Arch = elfArch[im.elf.machine]
	if im.Arch == "" {
		im.Arch = fmt.Sprintf("machine %d", im.elf.machine)
	}
	if os := elf.OSABI(ident[elf.EI_OSABI]); os != elf.ELFOSABI_NONE {
		im.ABI.OS = strings.ToLower(strings.TrimPrefix(os.String(), "ELFOSABI_"))
	}
	im.entry = im.word(h[24:])
	phoff, shoff := im.word(h[24+ptr:]), im.word(h[24+2*ptr:])
	half := func(i uint64) uint64 { return uint64(im.order.Uint16(h[24+3*ptr+4+2*i:])) } // from e_ehsize
	phentsize, phnum, shentsize, shnum, shstrndx := half(1), half(2), half(3), half(4), half(5)

	var dynamic region
	var notes []elfNoteRegion
	im.Symbols = Unknown
	im.a.part("program headers", func() { dynamic, notes = im.elfSegments(phoff, phentsize, phnum) })
	im.a.part("section headers", func() { notes = append(notes, im.elfSections(shoff, shentsize, shnum, shstrndx)...) })
	im.Linking = "static"
	if im.elf.dynamic = dynamic.size > 0; im.elf.dynamic {
		im.a.part("dynamic table", func() { im.elfDynamic(dynamic) })
		// A static PIE has a dynamic table too, but nothing that loads libraries.
		if im.ABI.Interpreter != "" || len(im.Libraries) > 0 || im.elf.flags1&uint64(elf.DF_1_PIE) == 0 {
			im.Linking = "dynamic"
		}
	}
	im.a.part("notes", func() {
		for _, n := range notes {
			im.elfNotes(n)
		}
	})
	im.elfType()
	if im.elf.typ == elf.ET_REL {
		im.a.warn("imports of an object file")
	}
	im.elfLibc()
	im.hard = im.elfChecks
	return true
}

type elfNoteRegion struct {
	region
	align uint64
}

func (im *image) elfSegments(off, entsize, num uint64) (dynamic region, notes []elfNoteRegion) {
	if num == 0 {
		return
	}
	size := uint64(32)
	if im.Bits == 64 {
		size = 56
	}
	table := im.at(off, num*size)
	if num > maxHeaders || entsize != size || table == nil {
		im.a.warn("program headers")
		return
	}
	im.elf.headers = true
	for i := range num {
		b := table[i*size:]
		typ := elf.ProgType(im.order.Uint32(b))
		var flags elf.ProgFlag
		var g region
		var align uint64
		if im.Bits == 64 {
			flags = elf.ProgFlag(im.order.Uint32(b[4:]))
			g = region{off: im.order.Uint64(b[8:]), addr: im.order.Uint64(b[16:]),
				size: im.order.Uint64(b[32:]), mem: im.order.Uint64(b[40:])}
			align = im.order.Uint64(b[48:])
		} else {
			flags = elf.ProgFlag(im.order.Uint32(b[24:]))
			g = region{off: im.word(b[4:]), addr: im.word(b[8:]), size: im.word(b[16:]), mem: im.word(b[20:])}
			align = im.word(b[28:])
		}
		g.read, g.write, g.exec = flags&elf.PF_R != 0, flags&elf.PF_W != 0, flags&elf.PF_X != 0
		switch typ {
		case elf.PT_LOAD:
			g.name = fmt.Sprintf("segment %d", i)
			im.loads = append(im.loads, g)
		case elf.PT_DYNAMIC:
			dynamic = g
		case elf.PT_INTERP:
			im.ABI.Interpreter = clean(im.name(g.off))
		case elf.PT_NOTE:
			if g.size == 0 {
				continue
			}
			if len(notes) < maxNoteParts {
				notes = append(notes, elfNoteRegion{region: g, align: align})
			} else {
				im.elf.notesUnread = true
				im.a.warn("notes")
			}
		case elf.PT_GNU_STACK:
			im.elf.hasStack, im.elf.stackFlags = true, flags
		case elf.PT_GNU_RELRO:
			im.elf.relro = true
		}
	}
	// Without section headers, as in a packed file, the segments are judged.
	im.regions = im.loads
	return
}

func (im *image) elfSections(off, entsize, num, names uint64) (notes []elfNoteRegion) {
	if off == 0 {
		return
	}
	size := uint64(40)
	if im.Bits == 64 {
		size = 64
	}
	table := im.at(off, num*size)
	if num == 0 || num > maxHeaders || entsize != size || table == nil {
		im.a.warn("section headers")
		return
	}
	var strs []byte
	var list []region
	var nameOff []uint64
	im.Symbols = "stripped"
	for i := range num {
		b := table[i*size:]
		typ := elf.SectionType(im.order.Uint32(b[4:]))
		var flags elf.SectionFlag
		var g region
		var align uint64
		if im.Bits == 64 {
			flags = elf.SectionFlag(im.order.Uint64(b[8:]))
			g = region{addr: im.order.Uint64(b[16:]), off: im.order.Uint64(b[24:]), size: im.order.Uint64(b[32:])}
			align = im.order.Uint64(b[48:])
		} else {
			flags = elf.SectionFlag(im.order.Uint32(b[8:]))
			g = region{addr: im.word(b[12:]), off: im.word(b[16:]), size: im.word(b[20:])}
			align = im.word(b[32:])
		}
		g.packed = flags&elf.SHF_COMPRESSED != 0
		if flags&elf.SHF_ALLOC != 0 {
			g.mem = g.size
		}
		if typ == elf.SHT_NOBITS {
			g.size = 0
		}
		g.read, g.write, g.exec = g.mem > 0, flags&elf.SHF_WRITE != 0, flags&elf.SHF_EXECINSTR != 0
		if i == names {
			strs = im.at(g.off, g.size)
		}
		switch {
		case typ == elf.SHT_NOTE && g.size > 0:
			if len(notes) < maxNoteParts {
				notes = append(notes, elfNoteRegion{region: g, align: align})
			} else {
				im.elf.notesUnread = true
				im.a.warn("notes")
			}
		case typ == elf.SHT_SYMTAB && g.size > 0:
			im.Symbols = Present
		}
		if typ != elf.SHT_NULL {
			list, nameOff = append(list, g), append(nameOff, uint64(im.order.Uint32(b)))
		}
	}
	if strs == nil {
		im.a.warn("section names")
	}
	for i := range list {
		list[i].name = cstr(strs, nameOff[i])
		switch g := list[i]; g.name {
		case ".strtab":
			im.elf.strtab = g
			if g.size > 0 && !im.holds(g.off, g.size) {
				im.elf.strtabUnread = true
				im.a.warn("symbol strings")
			}
		case ".comment":
			for text := range bytes.SplitSeq(im.at(g.off, min(g.size, 64<<10)), []byte{0}) {
				if len(text) > 0 && len(im.comments) < 32 {
					im.comments = append(im.comments, string(text[:min(len(text), maxName)]))
				}
			}
		}
	}
	im.regions, im.SectionTotal = list, len(list)
	return
}

// elfDynamic reads what the dynamic loader reads, so it also works for a file
// without section headers.
func (im *image) elfDynamic(g region) {
	entry := uint64(im.Bits / 4)
	table := im.at(g.off, min(g.size, maxHeaders*entry))
	if table == nil {
		im.a.warn("dynamic table")
		return
	}
	tags := map[elf.DynTag]uint64{}
	type nameRef struct {
		tag elf.DynTag
		off uint64
	}
	var refs []nameRef
	sawNull := false
	for ; uint64(len(table)) >= entry; table = table[entry:] {
		tag, val := elf.DynTag(im.word(table)), im.word(table[entry/2:])
		if im.Bits == 32 {
			tag = elf.DynTag(int32(tag))
		}
		if tag == elf.DT_NULL {
			sawNull = true
			break
		}
		if tag == elf.DT_NEEDED || tag == elf.DT_RPATH || tag == elf.DT_RUNPATH {
			refs = append(refs, nameRef{tag, val})
		}
		tags[tag] = val
	}
	truncated := !sawNull && g.size > maxHeaders*entry
	if truncated {
		im.a.warn("dynamic table")
	}
	im.elf.flags, im.elf.flags1 = tags[elf.DT_FLAGS], tags[elf.DT_FLAGS_1]
	if _, ok := tags[elf.DT_BIND_NOW]; ok {
		im.elf.flags |= uint64(elf.DF_BIND_NOW)
	}
	_, im.elf.textRel = tags[elf.DT_TEXTREL]
	im.elf.textRel = im.elf.textRel || im.elf.flags&uint64(elf.DF_TEXTREL) != 0
	_, im.elf.soname = tags[elf.DT_SONAME]

	var strs []byte
	if off, ok := im.tagged(tags, elf.DT_STRTAB); ok {
		strs = im.at(off, tags[elf.DT_STRSZ])
	}
	if strs == nil {
		im.a.warn("dynamic strings")
		return
	}
	im.elf.loader = !truncated
	_, hasRunPath := tags[elf.DT_RUNPATH]
	for _, ref := range refs {
		switch ref.tag {
		case elf.DT_NEEDED:
			im.addLibrary(cstr(strs, ref.off))
		case elf.DT_RPATH:
			if !hasRunPath {
				im.addRunPaths(strs, ref.off)
			}
		case elf.DT_RUNPATH:
			im.addRunPaths(strs, ref.off)
		}
	}
	im.elfNeededVersions(strs, tags)
	im.elfSymbols(strs, tags)
}

// addRunPaths reads the list of folders at off. The order is the search order,
// and an empty entry means the current folder, so both stay.
func (im *image) addRunPaths(strs []byte, off uint64) {
	const maxPath = 4096 // the system takes no longer one
	for off < uint64(len(strs)) && len(im.RunPaths) < maxListed {
		list := strs[off:min(off+maxPath, uint64(len(strs)))]
		end := bytes.IndexAny(list, ":\x00")
		if end < 0 {
			break
		}
		dir := string(list[:end])
		im.elf.runPaths, im.RunPaths = append(im.elf.runPaths, dir), append(im.RunPaths, clean(dir))
		if list[end] == 0 {
			return
		}
		off += uint64(end) + 1
	}
	im.a.cut("run_paths")
	im.elf.unreadPath = true
}

// tagged is the place in the file of an address in the dynamic table.
func (im *image) tagged(tags map[elf.DynTag]uint64, tag elf.DynTag) (uint64, bool) {
	addr, ok := tags[tag]
	if !ok {
		return 0, false
	}
	return im.offset(addr)
}

// elfNeededVersions finds the highest version of glibc a symbol asks for.
func (im *image) elfNeededVersions(strs []byte, tags map[elf.DynTag]uint64) {
	off, ok := im.tagged(tags, elf.DT_VERNEED)
	if !ok {
		return
	}
	for steps := 0; steps < maxHeaders; {
		need := im.at(off, 16)
		if need == nil {
			return
		}
		aux := off + uint64(im.order.Uint32(need[8:]))
		for range im.order.Uint16(need[2:]) {
			b := im.at(aux, 16)
			if steps++; b == nil || steps > maxHeaders {
				break
			}
			if v, ok := strings.CutPrefix(cstr(strs, uint64(im.order.Uint32(b[8:]))), "GLIBC_"); ok && newer(v, im.ABI.LibcVersion) {
				im.ABI.LibcVersion = v
			}
			aux += uint64(im.order.Uint32(b[12:]))
		}
		next := uint64(im.order.Uint32(need[12:]))
		if steps++; next == 0 {
			return
		}
		off += next
	}
}

// newer compares two dotted versions. A version that is not numeric is never newer.
func newer(v, than string) bool {
	if strings.Trim(v, "0123456789.") != "" {
		return false
	}
	for v != "" {
		var a, b string
		a, v, _ = strings.Cut(v, ".")
		b, than, _ = strings.Cut(than, ".")
		x, err := strconv.ParseUint(a, 10, 16)
		if err != nil {
			return false
		}
		y, err := strconv.ParseUint(b, 10, 16)
		if err != nil || x > y {
			return true
		}
		if x < y {
			return false
		}
	}
	return false
}

func (im *image) elfSymbols(strs []byte, tags map[elf.DynTag]uint64) {
	off, ok := im.tagged(tags, elf.DT_SYMTAB)
	if !ok {
		im.a.warn("dynamic symbols")
		return
	}
	size := uint64(elf.Sym32Size)
	if im.Bits == 64 {
		size = elf.Sym64Size
	}
	im.elf.symbols = im.records(off, im.elfSymbolCount(tags), size, func(table []byte) {
		info, other, shndx := table[12], table[13], im.order.Uint16(table[14:])
		if im.Bits == 64 {
			info, other, shndx = table[4], table[5], im.order.Uint16(table[6:])
		}
		name := cstr(strs, uint64(im.order.Uint32(table)))
		typ := elf.ST_TYPE(info)
		if name == "" || elf.ST_BIND(info) == elf.STB_LOCAL || typ == elf.STT_SECTION || typ == elf.STT_FILE {
			return
		}
		if elf.SectionIndex(shndx) == elf.SHN_UNDEF {
			im.addImport(name)
		} else if vis := elf.ST_VISIBILITY(other); vis == elf.STV_DEFAULT || vis == elf.STV_PROTECTED {
			im.addExport(name)
		}
	})
	if !im.elf.symbols {
		im.a.warn("dynamic symbols")
	}
}

// elfSymbolCount takes the number of dynamic symbols from the hash tables: the
// dynamic table does not hold it.
func (im *image) elfSymbolCount(tags map[elf.DynTag]uint64) uint64 {
	if off, ok := im.tagged(tags, elf.DT_HASH); ok {
		if b := im.at(off, 8); b != nil {
			return uint64(im.order.Uint32(b[4:]))
		}
	}
	off, ok := im.tagged(tags, elf.DT_GNU_HASH)
	h := im.at(off, 16)
	if !ok || h == nil {
		return 0
	}
	buckets, first, bloom := uint64(im.order.Uint32(h)), uint64(im.order.Uint32(h[4:])), uint64(im.order.Uint32(h[8:]))
	off += 16 + bloom*uint64(im.Bits/8)
	last := uint64(0)
	if first == 0 || !im.records(off, buckets, 4, func(b []byte) { last = max(last, uint64(im.order.Uint32(b))) }) {
		return 0
	}
	if last < first {
		// GNU ld writes symoffset 1 for an empty table, whatever the symbol count.
		// The symbol count is unknown here, so the symbol checks must fail closed.
		if first == 1 {
			return 0
		}
		return first // only imports
	}
	// The chain of the last bucket ends at an odd hash.
	for off += buckets*4 + (last-first)*4; ; off += 4 {
		b := im.at(off, 4)
		if b == nil || last >= maxTable/elf.Sym32Size {
			return 0
		}
		last++
		if im.order.Uint32(b)&1 != 0 {
			return last
		}
	}
}

// elfNotes reads one note segment or section.
func (im *image) elfNotes(g elfNoteRegion) {
	if g.size == 0 {
		return
	}
	b := im.at(g.off, min(g.size, 64<<10))
	if b == nil {
		im.elf.notesUnread = true
		im.a.warn("notes")
		return
	}
	if g.size > 64<<10 {
		im.elf.notesUnread = true
		im.a.warn("notes")
	}
	align := uint64(4)
	if im.Bits == 64 && g.align == 8 {
		align = 8
	}
	pad := func(n uint64) uint64 { return (n + align - 1) &^ (align - 1) }
	off := g.off
	for len(b) >= 12 {
		namesz, descsz, typ := uint64(im.order.Uint32(b)), uint64(im.order.Uint32(b[4:])), im.order.Uint32(b[8:])
		descOff := pad(12 + namesz)
		next := pad(descOff + descsz)
		if descOff+descsz > uint64(len(b)) {
			im.elf.notesUnread = true
			im.a.warn("notes")
			return
		}
		owner, desc := cstr(b[12:12+namesz], 0), b[descOff:descOff+descsz]
		switch {
		case owner == "GNU" && typ == 3 && len(desc) > 0 && len(desc) <= 64:
			im.Build.GNUBuildID = hex.EncodeToString(desc)
		case owner == "GNU" && typ == 5:
			im.elfProperties(off, desc)
		case owner == "Android" && typ == 1 && len(desc) >= 4:
			im.ABI.Libc, im.ABI.OS = "bionic", "android"
			im.ABI.MinOS = "API " + strconv.FormatUint(uint64(im.order.Uint32(desc)), 10)
		}
		step := min(next, uint64(len(b)))
		b, off = b[step:], off+step
	}
	for _, c := range b {
		if c != 0 {
			im.elf.notesUnread = true
			im.a.warn("notes")
			break
		}
	}
}

// elfProperties reads which branch protections every linked object supports.
func (im *image) elfProperties(noteOff uint64, b []byte) {
	const x86Feature1, arm64Feature1 = 0xc0000002, 0xc0000000
	align := uint64(im.Bits / 8)
	var mask uint32
	found := false
	for len(b) >= 8 {
		typ, size := im.order.Uint32(b), uint64(im.order.Uint32(b[4:]))
		if size > uint64(len(b)-8) {
			im.elf.notesUnread = true
			im.a.warn("notes")
			return
		}
		x86 := im.elf.machine == elf.EM_X86_64 || im.elf.machine == elf.EM_386
		if size == 4 && (typ == x86Feature1 && x86 || typ == arm64Feature1 && im.elf.machine == elf.EM_AARCH64) {
			mask, found = im.order.Uint32(b[8:]), true
		}
		b = b[min(8+(size+align-1)&^(align-1), uint64(len(b))):]
	}
	for _, c := range b {
		if c != 0 {
			im.elf.notesUnread = true
			im.a.warn("notes")
			break
		}
	}
	if !found || im.elf.featureConflict {
		return
	}
	if im.elf.hasFeatureNote && im.elf.featureNoteOff != noteOff {
		if mask != im.elf.features {
			im.elf.featureConflict = true
			im.elf.features = 0
			im.elf.notesUnread = true
			im.a.warn("notes")
		}
		return
	}
	im.elf.hasFeatureNote, im.elf.featureNoteOff, im.elf.features = true, noteOff, mask
}

func (im *image) elfType() {
	switch im.elf.typ {
	case elf.ET_EXEC:
		im.Type = "executable"
	case elf.ET_REL:
		im.Type = "object"
		for _, g := range im.regions {
			if g.name == ".modinfo" {
				im.Type = "driver"
			}
		}
	case elf.ET_CORE:
		im.Type = "core"
	case elf.ET_DYN:
		// A library that can also be started, as libc.so.6, has an interpreter.
		im.Type = "shared_library"
		if im.elf.flags1&uint64(elf.DF_1_PIE) != 0 || im.ABI.Interpreter != "" && !im.elf.soname {
			im.Type = "executable"
		}
	default:
		im.Type = fmt.Sprintf("type %d", im.elf.typ)
	}
}

func (im *image) elfLibc() {
	if im.ABI.Libc != "" {
		return
	}
	interp := im.ABI.Interpreter
	libs := strings.Join(im.Libraries, " ")
	switch {
	case strings.Contains(interp, "ld-musl"), strings.Contains(libs, "libc.musl-"):
		im.ABI.Libc = "musl"
	case strings.HasPrefix(interp, "/system/bin/linker"):
		im.ABI.Libc = "bionic"
	case im.ABI.LibcVersion != "", strings.Contains(libs, "libc.so.6"), strings.Contains(interp, "/ld-linux"):
		im.ABI.Libc = "glibc"
	}
}

func (im *image) elfChecks() {
	if im.Type != "executable" && im.Type != "shared_library" {
		return // protections belong to a linked program
	}
	if !im.elf.headers {
		for _, name := range []string{"pie", "nx", "relro", "stack_canary", "fortify", "cet", "safe_run_path", "no_text_relocations"} {
			im.check(name, Unknown, "the program headers could not be read")
		}
		return
	}
	switch {
	case im.elf.typ == elf.ET_EXEC:
		im.check("pie", Absent, "fixed load address (ET_EXEC)")
	case im.Type == "shared_library":
		im.check("pie", NotApplicable, "a shared library is always relocatable")
	case im.elf.flags1&uint64(elf.DF_1_PIE) != 0:
		im.check("pie", Present, "ET_DYN with the PIE flag")
	default:
		im.check("pie", Present, "ET_DYN with an interpreter")
	}

	writableCode := ""
	for _, g := range im.loads {
		if g.write && g.exec {
			writableCode = g.name
		}
	}
	switch {
	case im.elf.hasStack && im.elf.stackFlags&elf.PF_X != 0:
		im.check("nx", Absent, "GNU_STACK asks for an executable stack")
	case writableCode != "":
		im.check("nx", Partial, writableCode+" is writable and executable")
	case !im.elf.hasStack:
		im.check("nx", Unknown, "no GNU_STACK header: the system decides whether the stack is executable")
	default:
		im.check("nx", Present, "GNU_STACK without execute permission, no segment both writable and executable")
	}

	now := im.elf.flags&uint64(elf.DF_BIND_NOW) != 0 || im.elf.flags1&uint64(elf.DF_1_NOW) != 0
	switch {
	case !im.elf.relro:
		im.check("relro", Absent, "no GNU_RELRO segment")
	case now:
		im.check("relro", Present, "full: GNU_RELRO and BIND_NOW")
	case im.elf.dynamic && !im.elf.loader:
		im.check("relro", Unknown, "GNU_RELRO; the dynamic table could not be read")
	case !im.elf.dynamic:
		im.check("relro", Partial, "GNU_RELRO; without a dynamic table immediate binding cannot be read")
	default:
		im.check("relro", Partial, "GNU_RELRO without BIND_NOW")
	}

	im.canaryCheck(func() bool {
		if im.elf.strtab.size == 0 {
			return false
		}
		for _, sym := range canaryNames {
			found, complete := im.contains(im.elf.strtab, "\x00"+sym+"\x00")
			if found {
				return true
			}
			if !complete {
				if im.a.late() {
					im.a.warnings["time limit reached before: the end of symbol strings"] = true
				} else {
					im.a.warn("symbol strings")
				}
				im.elf.strtabUnread = true
				return false
			}
		}
		return false
	}, (im.elf.dynamic && !im.elf.symbols) || im.elf.strtabUnread)
	im.fortifyCheck()
	im.branchCheck()
	if im.elf.dynamic && !im.elf.loader {
		im.check("safe_run_path", Unknown, "the dynamic table could not be read")
	} else {
		im.runPathCheck()
	}
	switch {
	case !im.elf.dynamic:
		im.check("no_text_relocations", NotApplicable, "no dynamic table")
	case im.elf.textRel:
		im.check("no_text_relocations", Absent, "TEXTREL: the loader makes code writable while it relocates it")
	case !im.elf.loader:
		im.check("no_text_relocations", Unknown, "the dynamic table could not be read")
	default:
		im.check("no_text_relocations", Present, "no TEXTREL entry")
	}
}

// contains searches a part of the file that may be too large to hold.
// complete is false when the search stopped early (outside the file, read
// error, or analysis deadline exceeded).
func (im *image) contains(g region, text string) (found, complete bool) {
	const step = 1 << 20
	if g.size == 0 {
		return false, true
	}
	if !im.holds(g.off, g.size) {
		return false, false
	}
	for off := uint64(0); off < g.size; off += step {
		if im.a.late() {
			return false, false
		}
		b := im.at(g.off+off, min(step+uint64(len(text)), g.size-off))
		if b == nil {
			return false, false
		}
		if bytes.Contains(b, []byte(text)) {
			return true, true
		}
	}
	return false, true
}

// canaryCheck judges the stack protection from the symbol it needs. deeper looks
// in a symbol table that is not part of the imports.
func (im *image) canaryCheck(deeper func() bool, unread bool) {
	const name = "stack_canary"
	switch {
	case im.names["canary"]:
		im.check(name, Present, "the program refers to the stack check function")
	case deeper():
		if im.Linking == "static" {
			im.check(name, Unknown, "the stack check function is there, but a static C library brings it along: read function prologues")
		} else {
			im.check(name, Present, "the symbol table holds the stack check function")
		}
	case im.hinted("Go"):
		im.check(name, NotApplicable, "standard Go builds have none")
	case unread || im.elf.strtabUnread:
		im.check(name, Unknown, "the symbols could not be read")
	case im.hinted("Rust"):
		im.check(name, Unknown, "no stack check symbol; Rust code has none by default, linked C code may lack it")
	case im.Linking == "static":
		im.check(name, Unknown, "no stack check symbol, which proves nothing in a static file: read function prologues")
	case im.Symbols != Present:
		im.check(name, Unknown, "no stack check symbol, which proves nothing in a stripped file: read function prologues")
	case !im.scanned:
		im.check(name, Unknown, "no stack check symbol; the language is not known, the file was not read to its end")
	default:
		im.check(name, Absent, "no stack check symbol, though the symbol table is there")
	}
}

func (im *image) fortifyCheck() {
	var fortified, plain int
	certain := false
	for name := range im.names {
		if strings.HasPrefix(name, "fortified:") {
			fortified++
		} else if rest, ok := strings.CutPrefix(name, "plain:"); ok {
			plain++
			certain = certain || slices.Contains(alwaysChecked, rest)
		}
	}
	const name = "fortify"
	switch {
	case fortified > 0:
		im.check(name, Present, fmt.Sprintf("%d length-checked libc functions imported, %d in their plain form", fortified, plain))
	case im.hinted("Go"):
		im.check(name, NotApplicable, "Go code does not use the libc copy functions")
	case !im.elf.symbols:
		im.check(name, Unknown, "no dynamic symbols to read")
	case plain == 0:
		im.check(name, NotApplicable, "no libc copy or format function is imported")
	case im.ABI.Libc == "musl":
		im.check(name, Unknown, "musl has no length-checked functions to import")
	case certain && im.ABI.Libc == "glibc":
		im.check(name, Absent, fmt.Sprintf("%d libc copy or format functions imported, none length-checked, not even those that always are", plain))
	case im.hinted("Rust"):
		im.check(name, NotApplicable, "Rust code does not use the length-checked functions")
	default:
		im.check(name, Unknown, fmt.Sprintf("%d libc copy or format functions imported in their plain form, which also happens where the size of a buffer is not known", plain))
	}
}

func (im *image) branchCheck() {
	first, second := "IBT", "SHSTK"
	switch im.elf.machine {
	case elf.EM_X86_64, elf.EM_386:
	case elf.EM_AARCH64:
		first, second = "BTI", "PAC"
	default:
		im.check("cet", NotApplicable, "no such property for this architecture")
		return
	}
	switch {
	case im.elf.features&3 == 3:
		im.check("cet", Present, first+" and "+second+" in the GNU property note")
	case im.elf.notesUnread:
		im.check("cet", Unknown, "the GNU property notes could not be read")
	case im.elf.features&3 == 1:
		im.check("cet", Partial, first+" without "+second+" in the GNU property note")
	case im.elf.features&3 == 2:
		im.check("cet", Partial, second+" without "+first+" in the GNU property note")
	default:
		im.check("cet", Absent, "neither "+first+" nor "+second+" in a GNU property note")
	}
}

func isOriginPath(dir string) bool {
	if strings.HasPrefix(dir, "${ORIGIN}") {
		return true
	}
	rest, ok := strings.CutPrefix(dir, "$ORIGIN")
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	c := rest[0]
	return !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')
}

// runPathCheck reports the worst entry of the library search path.
func (im *image) runPathCheck() {
	state, detail := Present, "no run path, or only system folders"
	if im.elf.unreadPath {
		state, detail = Unknown, "a part of the run path could not be read"
	}
	if !im.elf.unreadPath && len(im.elf.runPaths) == 1 && im.elf.runPaths[0] == "" {
		// An empty RPATH value: the loader ignores it.
		im.check("safe_run_path", Present, "the run path is empty")
		return
	}
	for _, dir := range im.elf.runPaths {
		if strings.HasPrefix(dir, "/") {
			dir = path.Clean(dir)
		}
		switch {
		case dir == "" || !strings.HasPrefix(dir, "/") && !isOriginPath(dir):
			im.check("safe_run_path", Absent, "an empty or relative entry depends on the current folder")
			return
		case underAny(dir, "/tmp", "/var/tmp", "/dev/shm"):
			im.check("safe_run_path", Absent, "an entry is in a folder every user can write to")
			return
		case dir[0] == '$':
			state, detail = Partial, "$ORIGIN: whoever can write next to the program can replace its libraries"
		case state == Present && !underAny(dir, "/usr", "/lib", "/lib64", "/system", "/vendor"):
			state, detail = Unknown, "an absolute path outside of the system folders: check who can write there"
		}
	}
	im.check("safe_run_path", state, detail)
}

func underAny(dir string, parents ...string) bool {
	for _, p := range parents {
		if dir == p || strings.HasPrefix(dir, p+"/") {
			return true
		}
	}
	return false
}
