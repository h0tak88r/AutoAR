package binaryintel

import (
	"cmp"
	"math"
	"slices"
	"strings"
)

const (
	entropySample = 4 << 20  // bytes read of one section
	entropyBudget = 64 << 20 // bytes read of all sections: they can overlap
	entropyMin    = 1024     // a shorter part says little
	highEntropy   = 7.2      // bits per byte; machine code has about 6
	largeMemory   = 64 << 10
)

var usualSections = func() map[string]bool {
	m := map[string]bool{}
	for name := range strings.FieldsSeq(`.text .data .rodata .bss .rdata .idata .edata .pdata .xdata .rsrc .reloc .tls
		.init .fini .plt .plt.got .plt.sec .got .got.plt .dynamic .dynsym .dynstr .interp .hash .gnu.hash .gnu.version
		.gnu.version_r .gnu.version_d .rela.dyn .rela.plt .rel.dyn .rel.plt .eh_frame .eh_frame_hdr .gcc_except_table
		.init_array .fini_array .preinit_array .ctors .dtors .data.rel.ro .comment .symtab .strtab .shstrtab .tbss
		.tdata .didat .00cfg .gfids .giats .gehcont .retplne .CRT .buildid .textbss .msvcjmc .noptrdata .noptrbss
		.gopclntab .go.buildinfo .itab .typelink .gosymtab .ARM.exidx .ARM.extab .opd .sdata .sbss .code .itext
		CODE DATA BSS INIT PAGE .orpc .symtab_shndx .gnu_debuglink .gnu_debugdata .cormeta .sxdata .srdata`) {
		m[name] = true
	}
	return m
}()

func usualSection(name string) bool {
	return usualSections[name] || strings.HasPrefix(name, "__") || strings.HasPrefix(name, "segment ") ||
		strings.HasPrefix(name, ".note") || strings.HasPrefix(name, ".debug") || strings.HasPrefix(name, ".text.") ||
		strings.HasPrefix(name, "PAGE")
}

// usualCode is true for the sections a program normally starts in.
func usualCode(name string) bool {
	switch name {
	case ".text", ".init", ".itext", ".code", "CODE", "INIT", "__TEXT,__text", ".textbss", ".orpc":
		return true
	}
	return strings.HasPrefix(name, ".text.") || strings.HasPrefix(name, "PAGE") || strings.HasPrefix(name, "segment ")
}

// entropy measures the first bytes of a part of the file, in bits per byte.
func (im *image) entropy(g region, limit uint64) float64 {
	var count [256]uint64
	total, size := uint64(0), min(g.size, limit)
	if !im.holds(g.off, size) {
		return 0
	}
	for total < size && !im.a.late() {
		b := im.at(g.off+total, min(256<<10, size-total))
		if b == nil {
			break
		}
		for _, c := range b {
			count[c]++
		}
		total += uint64(len(b))
	}
	sum := 0.0
	for _, n := range count {
		if n > 0 {
			p := float64(n) / float64(total)
			sum -= p * math.Log2(p)
		}
	}
	return math.Round(sum*100) / 100
}

// noteSections lists the sections that are worth a look, with the reasons.
func (im *image) noteSections() {
	if im.Type == "object" || im.Type == "core" || im.Type == "debug_symbols" {
		return
	}
	budget := uint64(entropyBudget)
	packed := ""
	for _, g := range im.regions {
		note := SectionNote{Size: g.size, MemorySize: g.mem}
		access := []byte("---")
		for i, on := range []bool{g.read, g.write, g.exec} {
			if on {
				access[i] = "rwx"[i]
			}
		}
		note.Access = string(access)
		if g.write && g.exec {
			note.Reasons = append(note.Reasons, "writable_and_executable")
		}
		if g.size >= entropyMin {
			if budget == 0 {
				im.a.cut("section_entropy")
			}
			note.Entropy = im.entropy(g, min(entropySample, budget))
			budget -= min(g.size, entropySample, budget)
		}
		dense := g.packed || strings.Contains(g.name, "zdebug_") || g.name == ".gnu_debugdata" || g.name == ".gnu.hash"
		if note.Entropy >= highEntropy && (!dense || g.exec) {
			note.Reasons = append(note.Reasons, "high_entropy")
			if g.exec && packed == "" {
				packed = g.name
			}
		}
		if g.exec && g.size == 0 && g.mem >= largeMemory {
			note.Reasons = append(note.Reasons, "code_only_in_memory")
		}
		if im.entry != 0 && g.mem > 0 && g.holds(im.entry) && !usualCode(g.name) && im.Type != "shared_library" {
			note.Reasons = append(note.Reasons, "holds_entry_point")
		}
		if len(note.Reasons) == 0 {
			continue
		}
		if !usualSection(g.name) {
			note.Reasons = append(note.Reasons, "unusual_name")
		}
		note.Name = clean(g.name)
		im.Sections = append(im.Sections, note)
	}
	slices.SortStableFunc(im.Sections, func(x, y SectionNote) int { return cmp.Compare(x.Name, y.Name) })
	if len(im.Sections) > maxSections {
		im.Sections = im.Sections[:maxSections]
		im.a.cut("sections")
	}
	im.packers(packed)
}

var packerSections = []struct{ prefix, name string }{
	{"UPX0", "UPX"}, {"UPX1", "UPX"}, {"UPX!", "UPX"}, {".aspack", "ASPack"}, {".adata", "ASPack"},
	{".themida", "Themida"}, {".winlice", "Themida"}, {".vmp", "VMProtect"}, {".MPRESS", "MPRESS"},
	{".petite", "Petite"}, {"petite", "Petite"},
}

// packers names a packer by its section names or its mark, or else says that
// the shape is that of a packed file. All of it can be faked or removed.
func (im *image) packers(packed string) {
	found := false
	for _, g := range im.regions {
		for _, p := range packerSections {
			if strings.HasPrefix(g.name, p.prefix) {
				im.hint("packer", p.name, "", "section "+g.name)
				found = true
			}
		}
	}
	// Programs that only mention the packer have imports of their own.
	if m, ok := im.marked("upx"); ok && im.ImportTotal == 0 {
		im.hint("packer", "UPX", "", m.text)
		found = true
	}
	if !found && packed != "" && im.ImportTotal < 20 {
		im.hint("packer", "unknown", "", "section "+packed+" is executable, looks compressed or encrypted, and there are few imports")
	}
}
