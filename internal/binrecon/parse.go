package binrecon

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"fmt"
)

// The per-format parsers all take the whole image as a []byte and read it
// through a bytes.Reader (io.ReaderAt). Nothing here opens a file descriptor
// or executes anything — the standard-library debug parsers only decode
// structure.

func parseELF(rep *Report, data []byte, o Options) error {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("elf: %w", err)
	}
	defer f.Close()

	rep.Arch = fmt.Sprintf("%s %s", trimEnum(f.Class.String(), "ELFCLASS"), trimEnum(f.Machine.String(), "EM_"))

	secs := make([]Section, 0, len(f.Sections))
	for _, s := range f.Sections {
		if s == nil {
			continue
		}
		secs = append(secs, Section{Name: s.Name, Size: s.Size, Addr: s.Addr})
	}
	rep.Sections = sortedSections(secs)

	libs, err := f.ImportedLibraries()
	if err == nil {
		rep.Libraries, rep.LibrariesTotal = capList(dedupeStrings(libs), o.MaxSymbols)
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		names := make([]string, 0, len(syms))
		for _, s := range syms {
			names = append(names, s.Name)
		}
		rep.Symbols, rep.SymbolsTotal = capList(dedupeStrings(names), o.MaxSymbols)
	}
	return nil
}

func parseMachO(rep *Report, data []byte, o Options) error {
	// Thin Mach-O first; a fat/universal archive falls back below.
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return parseMachOFat(rep, data, o, err)
	}
	defer f.Close()
	fillMachO(rep, f, o)
	return nil
}

// parseMachOFat handles a fat/universal binary by summarising each contained
// architecture. thinErr is the error from trying to parse it as thin, reported
// only if the fat parse also fails.
func parseMachOFat(rep *Report, data []byte, o Options, thinErr error) error {
	ff, err := macho.NewFatFile(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("macho: %w", thinErr)
	}
	defer ff.Close()
	if len(ff.Arches) == 0 {
		return fmt.Errorf("macho: fat binary with no architectures")
	}
	archNames := make([]string, 0, len(ff.Arches))
	for _, a := range ff.Arches {
		archNames = append(archNames, trimEnum(a.Cpu.String(), "Cpu"))
	}
	rep.Arch = "fat: " + joinComma(archNames)
	// Use the first architecture's sections/imports as the representative view;
	// note the others in a warning so the operator knows to look deeper.
	fillMachO(rep, ff.Arches[0].File, o)
	if len(ff.Arches) > 1 {
		rep.ParseWarnings = append(rep.ParseWarnings,
			fmt.Sprintf("fat binary: %d architectures (%s); sections/imports shown are for %s only",
				len(ff.Arches), joinComma(archNames), archNames[0]))
	}
	return nil
}

func fillMachO(rep *Report, f *macho.File, o Options) {
	if rep.Arch == "" {
		rep.Arch = trimEnum(f.Cpu.String(), "Cpu")
	}
	secs := make([]Section, 0, len(f.Sections))
	for _, s := range f.Sections {
		if s == nil {
			continue
		}
		name := s.Name
		if s.Seg != "" {
			name = s.Seg + "," + s.Name
		}
		secs = append(secs, Section{Name: name, Size: s.Size, Addr: s.Addr})
	}
	rep.Sections = sortedSections(secs)

	if libs, err := f.ImportedLibraries(); err == nil {
		rep.Libraries, rep.LibrariesTotal = capList(dedupeStrings(libs), o.MaxSymbols)
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		rep.Symbols, rep.SymbolsTotal = capList(dedupeStrings(syms), o.MaxSymbols)
	}
}

func parsePE(rep *Report, data []byte, o Options) error {
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("pe: %w", err)
	}
	defer f.Close()

	rep.Arch = peMachineName(f.Machine)

	secs := make([]Section, 0, len(f.Sections))
	for _, s := range f.Sections {
		if s == nil {
			continue
		}
		size := uint64(s.VirtualSize)
		if size == 0 {
			size = uint64(s.Size)
		}
		secs = append(secs, Section{Name: s.Name, Size: size, Addr: uint64(s.VirtualAddress)})
	}
	rep.Sections = sortedSections(secs)

	if libs, err := f.ImportedLibraries(); err == nil {
		rep.Libraries, rep.LibrariesTotal = capList(dedupeStrings(libs), o.MaxSymbols)
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		rep.Symbols, rep.SymbolsTotal = capList(dedupeStrings(syms), o.MaxSymbols)
	}
	return nil
}

// peMachineName maps the PE COFF machine id to a readable name; debug/pe
// exposes the field as a raw uint16 with no Stringer.
func peMachineName(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x86-64 (AMD64)"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86 (i386)"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "ARM64"
	case pe.IMAGE_FILE_MACHINE_ARM, pe.IMAGE_FILE_MACHINE_ARMNT:
		return "ARM"
	case pe.IMAGE_FILE_MACHINE_IA64:
		return "IA64"
	case pe.IMAGE_FILE_MACHINE_UNKNOWN:
		return "unknown"
	default:
		return fmt.Sprintf("0x%04x", m)
	}
}

// trimEnum strips a Go debug-package enum prefix ("EM_X86_64" -> "X86_64",
// "CpuAmd64" -> "Amd64") for a cleaner arch label, leaving the value untouched
// when the prefix is absent.
func trimEnum(s, prefix string) string {
	if len(s) > len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):]
	}
	return s
}

func joinComma(in []string) string {
	out := ""
	for i, s := range in {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}
