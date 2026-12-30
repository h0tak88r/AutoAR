package binaryintel

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
)

// goMagic starts the block in which the Go linker leaves the build information.
const goMagic = "\xff Go buildinf:"

const maxGoInfo = 4 << 20 // bytes of the module list

var (
	versionRe   = regexp.MustCompile(`\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.]+)?`)
	goVersionRe = regexp.MustCompile(`^(?:go\d|devel )`)
)

// toolchain collects the hints about language, compiler and runtime.
func (im *image) toolchain() {
	im.a.guard("go build information", im.goBuild)
	if !im.hinted("Go") {
		for _, g := range im.regions {
			if g.name == ".gopclntab" || g.name == ".go.buildinfo" || im.macho.goSection {
				im.hint("language", "Go", "", "sections of the Go linker")
				break
			}
		}
	}
	for _, text := range im.comments {
		im.commentHint(text)
	}
	if m, ok := im.marked("rust"); ok {
		im.hint("language", "Rust", "", m.text)
	}
	im.crates()
	for _, lang := range []string{"Rust", "C++", "C++ (MSVC names)", "Swift", "Objective-C"} {
		if name := im.mangled[lang]; name != "" {
			im.hint("language", strings.TrimSuffix(lang, " (MSVC names)"), "", "symbol "+name)
		}
	}
	if im.macho.objc {
		im.hint("language", "Objective-C", "", "Objective-C sections")
	}
	if im.macho.swift {
		im.hint("language", "Swift", "", "Swift sections")
	}
	for _, lib := range im.Libraries {
		base := strings.ToLower(lib[strings.LastIndex(lib, "/")+1:])
		switch {
		case strings.HasPrefix(base, "libstdc++"):
			im.hint("runtime", "libstdc++", "", "library "+lib)
		case strings.HasPrefix(base, "libc++"):
			im.hint("runtime", "libc++", "", "library "+lib)
		case strings.HasPrefix(base, "msvcp"):
			im.hint("runtime", "Microsoft C++ runtime", "", "library "+lib)
		case strings.HasPrefix(base, "vcruntime"):
			im.hint("runtime", "Microsoft C runtime", "", "library "+lib)
		case strings.HasPrefix(base, "libswiftcore"):
			im.hint("runtime", "Swift", "", "library "+lib)
		}
	}
	if im.pe.linker != "" {
		im.hint("linker", "PE linker", im.pe.linker, "optional header")
	}
	if m, ok := im.marked("pyinstaller"); ok {
		im.hint("framework", "PyInstaller", "", m.text)
	}
	if m, ok := im.marked("electron"); ok {
		im.hint("framework", "Electron", "", m.text)
	}
	if im.PackageTotal > len(im.Packages) {
		im.a.cut("packages")
	}
}

func (im *image) commentHint(text string) {
	kind, name := "compiler", ""
	switch {
	case strings.HasPrefix(text, "GCC:"):
		name = "gcc"
	case strings.HasPrefix(text, "rustc version"):
		name = "rustc"
		im.hint("language", "Rust", "", text)
	case strings.HasPrefix(text, "Linker: LLD"):
		kind, name = "linker", "lld"
	case strings.HasPrefix(text, "mold "):
		kind, name = "linker", "mold"
	case strings.Contains(text, "clang version"):
		name = "clang"
	default:
		return
	}
	version, evidence := "", ".comment: "+text
	if name == "gcc" {
		// "GCC: (Debian 13.2.0-5) 13.2.0": the version comes last.
		if all := versionRe.FindAllString(text, 8); len(all) > 0 {
			version = all[len(all)-1]
		}
	} else {
		if _, rest, ok := strings.Cut(text, "clang version"); ok {
			text = rest
		}
		version = versionRe.FindString(text)
	}
	im.hint(kind, name, version, evidence)
}

func (im *image) marked(kind string) (mark, bool) {
	for _, m := range im.marks {
		if m.kind == kind {
			return m, true
		}
	}
	return mark{}, false
}

// crates lists the Rust packages whose source paths stayed in panic messages.
func (im *image) crates() {
	var list []string
	for _, m := range im.marks {
		if m.kind == "crate" {
			list = append(list, m.text)
		}
	}
	if len(list) == 0 {
		return
	}
	im.hint("language", "Rust", "", "source paths of Rust packages")
	im.setPackages(list)
}

func (im *image) setPackages(list []string) {
	for i, s := range list {
		list[i] = clean(s)
	}
	slices.Sort(list)
	list = slices.Compact(list)
	im.PackageTotal += len(list)
	im.Packages = append(im.Packages, list[:min(len(list), maxPackages-len(im.Packages))]...)
}

// goBuild decodes the build information of the Go linker, at the places where
// the string scan saw its mark.
func (im *image) goBuild() {
	for _, m := range im.marks {
		if m.kind != "go" {
			continue
		}
		at := uint64(m.off - im.start - 1)
		h := im.at(at, 32)
		if h == nil || string(h[:len(goMagic)]) != goMagic {
			continue
		}
		inline, big, ptr := h[15]&2 != 0, h[15]&1 != 0, uint64(h[14])
		var version, modules string
		var next uint64
		if inline { // the strings follow, since Go 1.18
			version, next = im.goInline(at+32, maxName)
		} else {
			version = im.goPointer(big, ptr, h[16:], maxName)
		}
		if !goVersionRe.MatchString(version) {
			continue // the mark as a constant of a program that looks for it
		}
		if inline {
			modules, _ = im.goInline(next, maxGoInfo)
		} else {
			modules = im.goPointer(big, ptr, h[16+ptr:], maxGoInfo)
		}
		im.hint("language", "Go", version, "Go build information"+im.goModules(modules))
		return
	}
}

// goInline reads a string with its length in front.
func (im *image) goInline(off, limit uint64) (string, uint64) {
	if off >= uint64(im.size) {
		return "", off
	}
	n, used := binary.Uvarint(im.at(off, min(binary.MaxVarintLen64, uint64(im.size)-off)))
	if used <= 0 || n > limit {
		return "", uint64(im.size)
	}
	off += uint64(used)
	return string(im.at(off, n)), off + n
}

// goPointer follows an address to a string header.
func (im *image) goPointer(big bool, ptr uint64, b []byte, limit uint64) string {
	if ptr != 4 && ptr != 8 {
		return ""
	}
	word := func(b []byte) uint64 {
		var order binary.ByteOrder = binary.LittleEndian
		if big {
			order = binary.BigEndian
		}
		if ptr == 8 {
			return order.Uint64(b)
		}
		return uint64(order.Uint32(b))
	}
	off, ok := im.offset(word(b) - im.pe.imageBase)
	h := im.at(off, 2*ptr)
	if !ok || h == nil || word(h[ptr:]) > limit {
		return ""
	}
	off, ok = im.offset(word(h) - im.pe.imageBase)
	if !ok {
		return ""
	}
	return string(im.at(off, word(h[ptr:])))
}

// goModules reads the module list and returns a summary of the build settings.
func (im *image) goModules(text string) string {
	// The linker puts 16 marker bytes on each side.
	if len(text) < 33 || text[len(text)-17] != '\n' {
		return ""
	}
	info, err := debug.ParseBuildInfo(text[16 : len(text)-16])
	if err != nil {
		im.a.warn("go build information")
		return ""
	}
	if info.Main.Path != "" {
		im.Build.GoModule = clean(strings.TrimSuffix(info.Main.Path+"@"+info.Main.Version, "@"))
	}
	summary := fmt.Sprintf(", %d dependencies", len(info.Deps))
	for _, s := range info.Settings {
		// -ldflags, CGO_CFLAGS and the like hold paths and values of the build machine.
		switch s.Key {
		case "-buildmode", "-compiler", "-race", "-trimpath", "CGO_ENABLED", "GOARCH", "GOOS", "GOEXPERIMENT", "GOFIPS140", "-tags",
			"vcs.revision", "vcs.time", "vcs.modified":
			summary += ", " + s.Key + "=" + s.Value
		}
	}
	var list []string
	for _, d := range info.Deps {
		if d.Replace != nil {
			d = d.Replace
		}
		list = append(list, d.Path+"@"+d.Version)
	}
	im.setPackages(list)
	return summary
}
