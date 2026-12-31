package binaryintel

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// buf writes the fields of a test file in one byte order.
type buf struct {
	b     []byte
	order binary.AppendByteOrder
	bits  int
}

func (w *buf) u16(vs ...uint16) {
	for _, v := range vs {
		w.b = w.order.AppendUint16(w.b, v)
	}
}

func (w *buf) u32(vs ...uint32) {
	for _, v := range vs {
		w.b = w.order.AppendUint32(w.b, v)
	}
}

// ptr writes address-sized values.
func (w *buf) ptr(vs ...uint64) {
	for _, v := range vs {
		if w.bits == 64 {
			w.b = w.order.AppendUint64(w.b, v)
		} else {
			w.b = w.order.AppendUint32(w.b, uint32(v))
		}
	}
}

// add appends data at a multiple of 16 and returns its place.
func (w *buf) add(data []byte) uint64 {
	for len(w.b)%16 != 0 {
		w.b = append(w.b, 0)
	}
	at := uint64(len(w.b))
	w.b = append(w.b, data...)
	return at
}

func (w *buf) sub() *buf { return &buf{order: w.order, bits: w.bits} }

// strtab collects NUL-terminated strings.
type strtab struct{ b []byte }

func (s *strtab) add(name string) uint32 {
	if len(s.b) == 0 {
		s.b = []byte{0}
	}
	at := len(s.b)
	s.b = append(append(s.b, name...), 0)
	return uint32(at)
}

type extraSection struct {
	name  string
	data  []byte
	mem   uint64 // of a section without data in the file
	flags uint64
}

type elfSpec struct {
	bits    int // 64 when zero
	big     bool
	typ     elf.Type    // ET_DYN when zero
	machine elf.Machine // EM_X86_64 when zero

	interp   string
	needed   []string
	rpath    *string
	runpath  *string
	soname   string
	imports  []string
	exports  []string
	versions []string // needed from libc.so.6
	flags    uint64
	flags1   uint64
	bindNow  bool
	textrel  bool
	gnuHash  bool
	static   bool // no dynamic table

	stack    elf.ProgFlag
	noStack  bool
	relro    bool
	wx       bool
	features uint32
	buildID  []byte
	android  uint32

	symtab     []string // names of a full symbol table
	comment    string
	extra      []extraSection
	noSections bool
	atZero     bool   // loaded at address 0, as position independent programs are
	entry      uint64 // place in the file
	data       []byte
}

const elfBase = 0x10000 // of the only loaded segment, which holds the whole file

func (s elfSpec) build() []byte {
	if s.bits == 0 {
		s.bits = 64
	}
	if s.typ == 0 {
		s.typ = elf.ET_DYN
	}
	if s.machine == 0 {
		s.machine = elf.EM_X86_64
	}
	base := uint64(elfBase)
	if s.atZero {
		base = 0
	}
	w := &buf{bits: s.bits, order: binary.LittleEndian}
	if s.big {
		w.order = binary.BigEndian
	}
	const phnum = 8
	ehsize, phsize, shsize := 52, 32, 40
	if s.bits == 64 {
		ehsize, phsize, shsize = 64, 56, 64
	}
	w.b = make([]byte, ehsize+phnum*phsize)

	type section struct {
		name                 string
		typ                  elf.SectionType
		flags, off, size, sz uint64
	}
	var sections []section
	put := func(name string, typ elf.SectionType, flags elf.SectionFlag, data []byte) (uint64, uint64) {
		at := w.add(data)
		sections = append(sections, section{name: name, typ: typ, flags: uint64(flags), off: at, size: uint64(len(data))})
		return at, uint64(len(data))
	}
	type segment struct {
		typ       elf.ProgType
		flags     elf.ProgFlag
		off, size uint64
	}
	var segments []segment
	put(".text", elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, bytes.Repeat([]byte{0x90, 0xc3}, 64))
	if s.data != nil {
		put(".rodata", elf.SHT_PROGBITS, elf.SHF_ALLOC, s.data)
	}
	if s.interp != "" {
		at, n := put(".interp", elf.SHT_PROGBITS, elf.SHF_ALLOC, []byte(s.interp+"\x00"))
		segments = append(segments, segment{elf.PT_INTERP, elf.PF_R, at, n})
	}

	notes := w.sub()
	note := func(owner string, typ uint32, desc []byte) {
		notes.u32(uint32(len(owner)+1), uint32(len(desc)), typ)
		notes.b = append(notes.b, owner+"\x00"...)
		for len(notes.b)%4 != 0 {
			notes.b = append(notes.b, 0)
		}
		notes.b = append(notes.b, desc...)
		for len(notes.b)%4 != 0 {
			notes.b = append(notes.b, 0)
		}
	}
	if s.buildID != nil {
		note("GNU", 3, s.buildID)
	}
	if s.features != 0 {
		d := w.sub()
		kind := uint32(0xc0000002)
		if s.machine == elf.EM_AARCH64 {
			kind = 0xc0000000
		}
		d.u32(0xc0008002, 4, 1) // another property comes first
		d.b = append(d.b, make([]byte, s.bits/8-4)...)
		d.u32(kind, 4, s.features)
		d.b = append(d.b, make([]byte, s.bits/8-4)...)
		note("GNU", 5, d.b)
	}
	if s.android != 0 {
		note("Android", 1, w.order.AppendUint32(nil, s.android))
	}
	if len(notes.b) > 0 {
		at, n := put(".note", elf.SHT_NOTE, elf.SHF_ALLOC, notes.b)
		segments = append(segments, segment{elf.PT_NOTE, elf.PF_R, at, n})
	}

	if !s.static && s.typ != elf.ET_REL {
		var strs strtab
		d := w.sub()
		tag := func(t elf.DynTag, v uint64) { d.ptr(uint64(t), v) }
		for _, lib := range s.needed {
			tag(elf.DT_NEEDED, uint64(strs.add(lib)))
		}
		if s.rpath != nil {
			tag(elf.DT_RPATH, uint64(strs.add(*s.rpath)))
		}
		if s.runpath != nil {
			tag(elf.DT_RUNPATH, uint64(strs.add(*s.runpath)))
		}
		if s.soname != "" {
			tag(elf.DT_SONAME, uint64(strs.add(s.soname)))
		}
		syms := w.sub()
		symbol := func(name uint32, info byte, shndx uint16) {
			if s.bits == 64 {
				syms.u32(name)
				syms.b = append(syms.b, info, 0)
				syms.u16(shndx)
				syms.ptr(0, 0)
			} else {
				syms.u32(name, 0, 0)
				syms.b = append(syms.b, info, 0)
				syms.u16(shndx)
			}
		}
		symbol(0, 0, 0)
		symbol(strs.add("a_local_name"), byte(elf.STB_LOCAL)<<4, 1)
		for _, name := range s.imports {
			symbol(strs.add(name), byte(elf.STB_GLOBAL)<<4|byte(elf.STT_FUNC), 0)
		}
		for _, name := range s.exports {
			symbol(strs.add(name), byte(elf.STB_GLOBAL)<<4|byte(elf.STT_FUNC), 1)
		}
		count := uint32(2 + len(s.imports) + len(s.exports))
		at, _ := put(".dynsym", elf.SHT_DYNSYM, elf.SHF_ALLOC, syms.b)
		tag(elf.DT_SYMTAB, base+at)
		h := w.sub()
		if s.gnuHash {
			first := uint32(2 + len(s.imports))
			h.u32(1, first, 1, 0) // one bucket, one bloom word
			h.ptr(0)
			if first == count {
				h.u32(0)
			} else {
				h.u32(first)
				for i := first; i < count; i++ {
					end := uint32(0)
					if i == count-1 {
						end = 1
					}
					h.u32(0x1000 | end)
				}
			}
			at, _ = put(".gnu.hash", elf.SHT_GNU_HASH, elf.SHF_ALLOC, h.b)
			tag(elf.DT_GNU_HASH, base+at)
		} else {
			h.u32(1, count)
			at, _ = put(".hash", elf.SHT_HASH, elf.SHF_ALLOC, h.b)
			tag(elf.DT_HASH, base+at)
		}
		if len(s.versions) > 0 {
			v := w.sub()
			v.u16(1, uint16(len(s.versions)))
			v.u32(strs.add("libc.so.6"), 16, 0)
			for i, name := range s.versions {
				next := uint32(16)
				if i == len(s.versions)-1 {
					next = 0
				}
				v.u32(0, 0, strs.add(name), next)
			}
			at, _ = put(".gnu.version_r", elf.SHT_GNU_VERNEED, elf.SHF_ALLOC, v.b)
			tag(elf.DT_VERNEED, base+at)
			tag(elf.DT_VERNEEDNUM, 1)
		}
		strs.add("")
		at, n := put(".dynstr", elf.SHT_STRTAB, elf.SHF_ALLOC, strs.b)
		tag(elf.DT_STRTAB, base+at)
		tag(elf.DT_STRSZ, n)
		if s.flags != 0 {
			tag(elf.DT_FLAGS, s.flags)
		}
		if s.flags1 != 0 {
			tag(elf.DT_FLAGS_1, s.flags1)
		}
		if s.bindNow {
			tag(elf.DT_BIND_NOW, 0)
		}
		if s.textrel {
			tag(elf.DT_TEXTREL, 0)
		}
		tag(elf.DT_NULL, 0)
		at, n = put(".dynamic", elf.SHT_DYNAMIC, elf.SHF_ALLOC|elf.SHF_WRITE, d.b)
		segments = append(segments, segment{elf.PT_DYNAMIC, elf.PF_R | elf.PF_W, at, n})
	}
	if !s.noStack {
		segments = append(segments, segment{elf.PT_GNU_STACK, elf.PF_R | elf.PF_W | s.stack, 0, 0})
	}
	if s.relro {
		segments = append(segments, segment{elf.PT_GNU_RELRO, elf.PF_R, 0, 0})
	}
	if s.comment != "" {
		put(".comment", elf.SHT_PROGBITS, 0, []byte(s.comment))
	}
	if s.symtab != nil {
		var strs strtab
		for _, name := range s.symtab {
			strs.add(name)
		}
		put(".symtab", elf.SHT_SYMTAB, 0, make([]byte, 24*(1+len(s.symtab))))
		put(".strtab", elf.SHT_STRTAB, 0, strs.b)
	}
	for _, x := range s.extra {
		if x.data == nil {
			sections = append(sections, section{name: x.name, typ: elf.SHT_NOBITS, flags: x.flags | uint64(elf.SHF_ALLOC), size: x.mem})
			continue
		}
		put(x.name, elf.SHT_PROGBITS, elf.SectionFlag(x.flags), x.data)
	}
	load := elf.PF_R | elf.PF_X
	if s.wx {
		load |= elf.PF_W
	}

	shoff, shnum := uint64(0), 0
	if !s.noSections {
		var names strtab
		h := w.sub()
		header := func(name uint32, typ elf.SectionType, flags, addr, off, size uint64) {
			h.u32(name, uint32(typ))
			h.ptr(flags, addr, off, size)
			h.u32(0, 0)
			h.ptr(16, 0)
		}
		header(0, 0, 0, 0, 0, 0)
		for _, sec := range sections {
			header(names.add(sec.name), sec.typ, sec.flags, base+sec.off, sec.off, sec.size)
		}
		own := names.add(".shstrtab")
		at := w.add(names.b)
		header(own, elf.SHT_STRTAB, 0, 0, at, uint64(len(names.b)))
		shoff, shnum = w.add(h.b), len(h.b)/shsize
	}
	segments = append([]segment{{elf.PT_LOAD, load, 0, uint64(len(w.b))}}, segments...)

	head := w.sub()
	class, data := byte(elf.ELFCLASS32), byte(elf.ELFDATA2LSB)
	if s.bits == 64 {
		class = byte(elf.ELFCLASS64)
	}
	if s.big {
		data = byte(elf.ELFDATA2MSB)
	}
	head.b = append(head.b, 0x7f, 'E', 'L', 'F', class, data, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	head.u16(uint16(s.typ), uint16(s.machine))
	head.u32(1)
	head.ptr(base+s.entry, uint64(ehsize), shoff)
	head.u32(0)
	head.u16(uint16(ehsize), uint16(phsize), phnum, uint16(shsize), uint16(shnum), uint16(max(shnum-1, 0)))
	for _, g := range segments {
		if s.bits == 64 {
			head.u32(uint32(g.typ), uint32(g.flags))
			head.ptr(g.off, base+g.off, base+g.off, g.size, g.size, 16)
		} else {
			head.u32(uint32(g.typ))
			head.ptr(g.off, base+g.off, base+g.off, g.size, g.size)
			head.u32(uint32(g.flags), 16)
		}
	}
	if len(head.b) > ehsize+phnum*phsize {
		panic("too many segments")
	}
	copy(w.b, head.b)
	return w.b
}

type peImport struct {
	dll     string
	names   []string // "#5" is an ordinal
	delay   bool
	delayVA bool // legacy v1 delay-load descriptor using VAs (Attributes & 1 == 0)
}

type peSpec struct {
	pe32           bool
	machine        uint16 // of the bits when zero
	flags          uint16
	dllFlags       uint16
	subsystem      uint16 // console when zero
	entry          uint32
	imports        []peImport
	exports        []string
	unnamed        int // exported functions without a name
	pdb            string
	exFlags        uint32
	config         bool
	cookie         uint64
	handlers       uint64
	noHandlerTable bool // keep SEHandlerTable zero even when handlers != 0
	guard          uint32
	cert           []byte
	clr            uint32 // flags of the runtime header
	rich           bool
	coff           []string // long section names, in a COFF string table
	extra          []extraSection
	data           []byte
	smallAlign     bool // sections at places that are no multiple of 512
}

const (
	peDataRVA  = 0x2000
	peExtraRVA = 0x100000
	peBase     = 0x400000
)

func (s peSpec) build() []byte {
	w := &buf{bits: 64, order: binary.LittleEndian}
	magic, base := uint16(0x20b), 112
	if s.pe32 {
		w.bits, magic, base = 32, 0x10b, 96
	}
	if s.machine == 0 {
		s.machine = 0x8664
		if s.pe32 {
			s.machine = 0x14c
		}
	}
	if s.subsystem == 0 {
		s.subsystem = 3
	}
	var dirs [16][2]uint32

	// Everything the directories point to is in one section.
	d := w.sub()
	rva := func(at uint64) uint32 { return peDataRVA + uint32(at) }
	d.add(make([]byte, 16)) // no address is zero
	if s.data != nil {
		d.add(s.data)
	}
	for _, delay := range []bool{false, true} {
		table := w.sub()
		for _, im := range s.imports {
			if im.delay != delay {
				continue
			}
			thunks := w.sub()
			for _, name := range im.names {
				if n, ok := strings.CutPrefix(name, "#"); ok {
					ord := uint64(0)
					for _, c := range n {
						ord = ord*10 + uint64(c-'0')
					}
					thunks.ptr(ord | 1<<(w.bits-1))
				} else {
					addr := uint64(rva(d.add([]byte("\x00\x00" + name + "\x00"))))
					if im.delayVA {
						addr += peBase
					}
					thunks.ptr(addr)
				}
			}
			thunks.ptr(0)
			lookup, name := rva(d.add(thunks.b)), rva(d.add([]byte(im.dll+"\x00")))
			if delay {
				if im.delayVA {
					table.u32(0, peBase+name, 0, 0, peBase+lookup, 0, 0, 0)
				} else {
					table.u32(1, name, 0, 0, lookup, 0, 0, 0)
				}
			} else {
				table.u32(lookup, 0, 0, name, 0)
			}
		}
		if len(table.b) > 0 {
			table.b = append(table.b, make([]byte, 32)...)
			i := 1
			if delay {
				i = 13
			}
			dirs[i] = [2]uint32{rva(d.add(table.b)), uint32(len(table.b))}
		}
	}
	if len(s.exports)+s.unnamed > 0 {
		names, functions := w.sub(), w.sub()
		for _, name := range s.exports {
			names.u32(rva(d.add([]byte(name + "\x00"))))
			functions.u32(0x1000)
		}
		functions.u32(0) // a gap in the ordinals
		for range s.unnamed {
			functions.u32(0x1000)
		}
		dir := w.sub()
		f, n := rva(d.add(functions.b)), uint32(0)
		if len(names.b) > 0 {
			n = rva(d.add(names.b))
		}
		dir.u32(0, 0, 0, 0, 1, uint32(len(functions.b)/4), uint32(len(s.exports)), f, n, 0)
		dirs[0] = [2]uint32{rva(d.add(dir.b)), 40}
	}
	if s.config {
		c := w.sub()
		at := func(n int) { c.b = append(c.b, make([]byte, n-len(c.b))...) }
		handlerTable := uint64(0)
		if s.handlers != 0 && !s.noHandlerTable {
			handlerTable = peBase + 0x3100
		}
		c.u32(0)
		if s.pe32 {
			at(60)
			c.ptr(s.cookie, handlerTable, s.handlers)
			at(88)
		} else {
			at(88)
			c.ptr(s.cookie, handlerTable, s.handlers)
			at(144)
		}
		c.u32(s.guard)
		binary.LittleEndian.PutUint32(c.b, uint32(len(c.b)))
		dirs[10] = [2]uint32{rva(d.add(c.b)), uint32(len(c.b))}
	}
	if s.clr != 0 {
		meta := rva(d.add([]byte("BSJB\x01\x00\x01\x00\x00\x00\x00\x00\x0c\x00\x00\x00v4.0.30319\x00\x00")))
		h := w.sub()
		h.u32(72, 0x50002, meta, 100, s.clr)
		h.b = append(h.b, make([]byte, 52)...)
		dirs[14] = [2]uint32{rva(d.add(h.b)), 72}
	}
	debug := w.sub()
	pointers := []int{}
	entry := func(typ uint32, data []byte) {
		at := d.add(data)
		debug.u32(0, 0, 0, typ, uint32(len(data)), rva(at))
		pointers = append(pointers, len(debug.b))
		debug.u32(uint32(at)) // the start of the section is added below
	}
	if s.pdb != "" {
		entry(2, append([]byte("RSDS0123456789abcdef\x01\x00\x00\x00"+s.pdb), 0))
	}
	if s.exFlags != 0 {
		entry(20, binary.LittleEndian.AppendUint32(nil, s.exFlags))
	}
	debugAt := uint64(0)
	if len(debug.b) > 0 {
		debugAt = d.add(debug.b)
		dirs[6] = [2]uint32{rva(debugAt), uint32(len(debug.b))}
	}

	// Headers.
	w.b = make([]byte, 64)
	copy(w.b, "MZ")
	if s.rich {
		const key = 0x1234abcd
		w.u32(0x536e6144^key, key, key, key)
		w.u32((0x0104<<16|33133)^key, 7^key, (0x0105<<16|30000)^key, 1^key)
		w.b = append(w.b, "Rich"...)
		w.u32(key, 0, 0)
	}
	start := len(w.b)
	binary.LittleEndian.PutUint32(w.b[0x3c:], uint32(start))
	type section struct {
		name      string
		off, size uint32
		rva, mem  uint32
		flags     uint32
	}
	sections := []section{{name: ".text", rva: 0x1000, mem: 512, size: 512, flags: 0x60000020},
		{name: ".rdata", rva: peDataRVA, mem: uint32(len(d.b)), size: uint32(len(d.b)), flags: 0x40000040}}
	for i, x := range s.extra {
		sections = append(sections, section{name: x.name, rva: peExtraRVA * uint32(i+1), mem: max(uint32(x.mem), uint32(len(x.data))),
			size: uint32(len(x.data)), flags: uint32(x.flags)})
	}
	align := 512
	if s.smallAlign {
		align = 32
	}
	pad := func(b []byte) []byte { return append(b, make([]byte, (align-len(b)%align)%align)...) }
	headers := start + 24 + base + 128 + 40*len(sections)
	headers += (align - headers%align) % align
	off := headers
	if s.smallAlign {
		off += 32 // so that no place is a multiple of 512 by chance
	}
	for i := range sections {
		sections[i].off = uint32(off)
		off += int(sections[i].size)
		off += (align - off%align) % align
	}
	if len(s.cert) > 0 {
		dirs[4] = [2]uint32{uint32(off), uint32(len(s.cert))}
		off += len(s.cert)
	}
	for _, p := range pointers {
		binary.LittleEndian.PutUint32(d.b[debugAt+uint64(p):], binary.LittleEndian.Uint32(d.b[debugAt+uint64(p):])+sections[1].off)
	}
	w.b = append(w.b, "PE\x00\x00"...)
	w.u16(s.machine, uint16(len(sections)))
	symbols := uint32(0)
	if s.coff != nil {
		symbols = uint32(off)
	}
	w.u32(0, symbols, min(symbols, 1))
	w.u16(uint16(base+128), s.flags|2)
	opt := len(w.b)
	w.u16(magic)
	w.b = append(w.b, 14, 36)
	w.u32(512, 0, 0, s.entry, 0x1000)
	if s.pe32 {
		w.u32(0)
	}
	w.ptr(peBase)
	w.u32(0x1000, uint32(align))
	w.u16(6, 0, 0, 0, 6, 1)
	w.u32(0, 0x10000, uint32(headers), 0)
	w.u16(s.subsystem, s.dllFlags)
	w.ptr(0, 0, 0, 0)
	w.u32(0, 16)
	if len(w.b)-opt != base {
		panic("optional header")
	}
	for _, dir := range dirs {
		w.u32(dir[0], dir[1])
	}
	for _, sec := range sections {
		name := make([]byte, 8)
		copy(name, sec.name)
		w.b = append(w.b, name...)
		w.u32(sec.mem, sec.rva, sec.size, sec.off, 0, 0, 0, sec.flags)
	}
	grow := func(n uint32) { w.b = append(w.b, make([]byte, int(n)-len(w.b))...) }
	contents := [][]byte{bytes.Repeat([]byte{0x90, 0xc3}, 256), d.b}
	for _, x := range s.extra {
		contents = append(contents, x.data)
	}
	for i, data := range contents {
		grow(sections[i].off)
		w.b = append(w.b, data...)
	}
	w.b = pad(w.b)
	w.b = append(w.b, s.cert...)
	if s.coff != nil {
		grow(uint32(off))
		w.b = append(w.b, make([]byte, 18)...)
		names := []byte{0, 0, 0, 0}
		for _, name := range s.coff {
			names = append(append(names, name...), 0)
		}
		w.b = append(w.b, names...)
	}
	return w.b
}

type machoSpec struct {
	bits     int // 64 when zero
	big      bool
	cpu      uint32 // x86_64 or arm64 when zero
	sub      uint32
	typ      uint32 // executable when zero
	flags    uint32
	libs     []string
	rpaths   []string
	imports  []string // without the leading underscore
	exports  []string
	locals   []string
	noSymtab bool
	sections []string // "__SEG,__name"
	platform uint32
	tools    []uint32 // pairs of tool and version
	minMac   uint32
	uuid     []byte
	encrypt  int // 1: a command that is off, 2: on
	csFlags  uint32
	team     string
	signed   bool
	second   bool // another code directory, without flags
	plist    string
	der      []byte // CSSLOT_DER_ENTITLEMENTS (0xfade7172)
	data     []byte
}

func machoBlob(magic uint32, body []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, magic)
	return append(binary.BigEndian.AppendUint32(b, uint32(len(body)+8)), body...)
}

func (s machoSpec) signature() []byte {
	be := binary.BigEndian
	dir := make([]byte, 44) // from the version on: 36 bytes of fields, then the scatter and team offsets
	be.PutUint32(dir, 0x20400)
	be.PutUint32(dir[4:], s.csFlags)
	if s.team != "" {
		be.PutUint32(dir[40:], uint32(8+len(dir)))
		dir = append(append(dir, s.team...), 0)
	}
	blobs := [][]byte{machoBlob(0xfade0c02, dir)}
	if s.second {
		blobs = append(blobs, machoBlob(0xfade0c02, make([]byte, 44)))
	}
	if s.plist != "" {
		blobs = append(blobs, machoBlob(0xfade7171, []byte(s.plist)))
	}
	if s.der != nil {
		blobs = append(blobs, machoBlob(0xfade7172, s.der))
	}
	index := be.AppendUint32(nil, uint32(len(blobs)))
	var body []byte
	for i, b := range blobs {
		index = be.AppendUint32(index, uint32(i*5))
		index = be.AppendUint32(index, uint32(12+8*len(blobs)+len(body)))
		body = append(body, b...)
	}
	return machoBlob(0xfade0cc0, append(index, body...))
}

func plist(entries string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>` + entries + `</dict></plist>`
}

func (s machoSpec) build() []byte {
	if s.bits == 0 {
		s.bits = 64
	}
	if s.cpu == 0 {
		s.cpu = 7
		if s.bits == 64 {
			s.cpu = 0x01000007
		}
	}
	if s.typ == 0 {
		s.typ = 2
	}
	w := &buf{bits: s.bits, order: binary.LittleEndian}
	magic, segCmd := uint32(0xfeedface), uint32(1)
	if s.big {
		w.order = binary.BigEndian
	}
	if s.bits == 64 {
		magic, segCmd = 0xfeedfacf, 0x19
	}
	w.b = make([]byte, 0x1000) // the load commands have to fit
	code := w.add(bytes.Repeat([]byte{0x90, 0xc3}, 64))
	if s.data != nil {
		w.add(s.data)
	}
	cmds, count := w.sub(), uint32(0)
	cmd := func(typ uint32, body func(b *buf)) {
		b := w.sub()
		body(b)
		for len(b.b)%8 != 0 {
			b.b = append(b.b, 0)
		}
		cmds.u32(typ, uint32(len(b.b)+8))
		cmds.b = append(cmds.b, b.b...)
		count++
	}
	str := func(typ uint32, name string, fixed ...uint32) {
		cmd(typ, func(b *buf) {
			b.u32(uint32(12 + 4*len(fixed)))
			b.u32(fixed...)
			b.b = append(b.b, name+"\x00"...)
		})
	}
	name16 := func(b *buf, name string) {
		n := make([]byte, 16)
		copy(n, name)
		b.b = append(b.b, n...)
	}
	const vm = 0x100000000 >> 4
	segments := map[string][]string{"__TEXT": {"__text"}}
	order := []string{"__TEXT"}
	for _, full := range s.sections {
		seg, sec, _ := strings.Cut(full, ",")
		if segments[seg] == nil {
			order = append(order, seg)
		}
		segments[seg] = append(segments[seg], sec)
	}
	for _, seg := range order {
		cmd(segCmd, func(b *buf) {
			name16(b, seg)
			prot, size := uint32(5), uint64(0x1080)
			if seg != "__TEXT" {
				prot, size = 3, 0
			}
			b.ptr(vm, 0x4000, 0, size)
			b.u32(7, prot, uint32(len(segments[seg])), 0)
			for _, sec := range segments[seg] {
				name16(b, sec)
				name16(b, seg)
				flags, place, n := uint32(0), uint64(code), uint64(0)
				if sec == "__text" {
					flags, n = 0x80000400, 128
				}
				b.ptr(vm+place, n)
				b.u32(uint32(place), 0, 0, 0, flags, 0, 0)
				if s.bits == 64 {
					b.u32(0)
				}
			}
		})
	}
	if !s.noSymtab {
		var strs strtab
		syms, n := w.sub(), uint32(0)
		symbol := func(name string, typ byte) {
			syms.u32(strs.add("_" + name))
			syms.b = append(syms.b, typ, 0)
			syms.u16(0)
			syms.ptr(0)
			n++
		}
		for _, name := range s.locals {
			symbol(name, 0x0e)
		}
		for _, name := range s.exports {
			symbol(name, 0x0f)
		}
		for _, name := range s.imports {
			symbol(name, 0x01)
		}
		strs.add("")
		symAt, strAt := w.add(syms.b), w.add(strs.b)
		cmd(2, func(b *buf) { b.u32(uint32(symAt), n, uint32(strAt), uint32(len(strs.b))) })
	}
	if len(s.libs) > 0 {
		str(0xe, "/usr/lib/dyld")
	}
	for _, lib := range s.libs {
		str(0xc, lib, 0, 0, 0)
	}
	for _, dir := range s.rpaths {
		str(0x8000001c, dir)
	}
	if s.uuid != nil {
		cmd(0x1b, func(b *buf) { b.b = append(b.b, s.uuid...) })
	}
	if s.platform != 0 {
		cmd(0x32, func(b *buf) {
			b.u32(s.platform, 0x000b0000, 0x000e0201, uint32(len(s.tools)/2))
			b.u32(s.tools...)
		})
	}
	if s.minMac != 0 {
		cmd(0x24, func(b *buf) { b.u32(s.minMac, 0) })
	}
	if s.encrypt != 0 {
		typ := uint32(0x21)
		if s.bits == 64 {
			typ = 0x2c
		}
		cmd(typ, func(b *buf) { b.u32(0x1000, 0x1000, uint32(s.encrypt-1), 0) })
	}
	cmd(0x80000028, func(b *buf) { b.b = binary.LittleEndian.AppendUint64(b.b, code); b.b = append(b.b, make([]byte, 8)...) })
	if s.signed {
		sig := s.signature()
		at := w.add(sig)
		cmd(0x1d, func(b *buf) { b.u32(uint32(at), uint32(len(sig))) })
	}
	head := w.sub()
	head.u32(magic, s.cpu, s.sub, s.typ, count, uint32(len(cmds.b)), s.flags)
	if s.bits == 64 {
		head.u32(0)
	}
	head.b = append(head.b, cmds.b...)
	if len(head.b) > 0x1000 {
		panic("too many load commands")
	}
	copy(w.b, head.b)
	return w.b
}

// universal puts images into one file. wide uses 64-bit places.
func universal(wide bool, images ...[]byte) []byte {
	be := binary.BigEndian
	magic := uint32(0xcafebabe)
	if wide {
		magic++
	}
	head := be.AppendUint32(be.AppendUint32(nil, magic), uint32(len(images)))
	body := []byte{}
	for _, im := range images {
		off := uint64(0x1000 + len(body))
		head = append(head, make([]byte, 8)...)
		if wide {
			head = be.AppendUint64(be.AppendUint64(head, off), uint64(len(im)))
			head = append(head, make([]byte, 8)...)
		} else {
			head = be.AppendUint32(be.AppendUint32(head, uint32(off)), uint32(len(im)))
			head = append(head, make([]byte, 4)...)
		}
		body = append(body, im...)
		body = append(body, make([]byte, (0x1000-len(body)%0x1000)%0x1000)...)
	}
	return append(append(head, make([]byte, 0x1000-len(head))...), body...)
}

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// read analyzes a file that must be readable, and returns its only image.
func read(t *testing.T, file []byte) (*Surface, Image) {
	t.Helper()
	s, err := Analyze(bytes.NewReader(file), int64(len(file)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Images) != 1 {
		t.Fatalf("%d images", len(s.Images))
	}
	return s, s.Images[0]
}

func noWarnings(t *testing.T, s *Surface) {
	t.Helper()
	if len(s.Warnings)+len(s.Truncated) > 0 {
		t.Errorf("warnings %q, truncated %q", s.Warnings, s.Truncated)
	}
}

func state(t *testing.T, im Image, name string) Check {
	t.Helper()
	i := slices.IndexFunc(im.Hardening, func(c Check) bool { return c.Name == name })
	if i < 0 {
		t.Fatalf("no check %q in %v", name, im.Hardening)
	}
	return im.Hardening[i]
}

func hintOf(im Image, name string) (Hint, bool) {
	i := slices.IndexFunc(im.Toolchain, func(h Hint) bool { return h.Name == name })
	if i < 0 {
		return Hint{}, false
	}
	return im.Toolchain[i], true
}

// slow is the time a hostile file may take, on a loaded machine with -race.
const slow = 60 * time.Second
