// Package binaryintel reads the metadata of a compiled program (ELF, PE or
// Mach-O) that is evidence in an audit: format, build, protections, imports,
// and the addresses and secrets it carries. Nothing is run, unpacked,
// disassembled or changed.
//
// The file is hostile input, read inside the server process. debug/elf,
// debug/pe, debug/macho and debug/buildinfo are only used for their constants:
// they copy every name of a symbol or section table, so a small table whose
// entries all point at one long string makes them allocate without a limit. The
// readers here bound every table, name and list instead.
package binaryintel

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/sourceintel"
)

// SchemaVersion identifies the JSON document of this package.
const SchemaVersion = "artex.binary_surface.v1"

const (
	maxHeaders  = 4096     // sections, segments, load commands or libraries of one image
	maxTable    = 24 << 20 // bytes of one table; only one of names is held at a time
	maxName     = 512      // bytes read of one name
	maxText     = 200      // runes of one string in the result
	maxImages   = 4        // architectures of a universal file
	maxMachO    = 1 << 20  // bytes of the load commands, or of the entitlements
	maxListed   = 200      // libraries, run paths and entitlements
	maxExports  = 100
	maxGroup    = 60 // symbols of one import category
	maxPackages = 100
	maxSections = 50
	pageSize    = 4096
)

// ErrUnknownFormat is returned for a file that is no ELF, PE or Mach-O image.
var ErrUnknownFormat = errors.New("binaryintel: not an ELF, PE or Mach-O file")

// Options bounds one analysis.
type Options struct {
	// Deadline ends the reading early when set. What was not read is named in
	// Warnings and Truncated; the hash is always completed.
	Deadline time.Time
}

// Surface is the versioned artex.binary_surface.v1 document.
type Surface struct {
	Schema    string     `json:"schema"`
	Size      int64      `json:"size"`
	SHA256    string     `json:"sha256"`
	Format    string     `json:"format"` // elf, pe, macho
	Images    []Image    `json:"images"` // one, or one per architecture of a universal Mach-O file
	Endpoints []Endpoint `json:"endpoints,omitempty"`
	Secrets   []Secret   `json:"secrets,omitempty"`
	Strings   []Note     `json:"strings,omitempty"`
	// Truncated names the lists that were cut, so a missing value is never read
	// as an absent one.
	Truncated []string `json:"truncated,omitempty"`
	Warnings  []string `json:"warnings,omitempty"` // parts that could not be read
}

// Image is one program for one architecture.
type Image struct {
	Offset       int64         `json:"offset,omitempty"` // of this architecture in a universal file
	Arch         string        `json:"arch"`
	Bits         int           `json:"bits"`
	ByteOrder    string        `json:"byte_order"` // little, big
	Type         string        `json:"type"`       // executable, shared_library, object, driver, core, bundle, ...
	ABI          ABI           `json:"abi"`
	Linking      string        `json:"linking"` // dynamic, static
	Symbols      string        `json:"symbols"` // present, stripped, unknown
	Libraries    []string      `json:"libraries,omitempty"`
	RunPaths     []string      `json:"run_paths,omitempty"`
	Build        Build         `json:"build"`
	Toolchain    []Hint        `json:"toolchain,omitempty"`
	Packages     []string      `json:"packages,omitempty"` // Go modules and Rust crates as name@version
	PackageTotal int           `json:"package_total,omitempty"`
	Hardening    []Check       `json:"hardening,omitempty"`
	SectionTotal int           `json:"section_total"`
	Sections     []SectionNote `json:"sections,omitempty"` // only those worth a look
	ImportTotal  int           `json:"import_total"`
	Imports      []ImportGroup `json:"imports,omitempty"`
	ExportTotal  int           `json:"export_total"`
	Exports      []string      `json:"exports,omitempty"`
	Entitlements []string      `json:"entitlements,omitempty"` // Mach-O; "=true" marks a true value
}

// ABI is the platform an image was built for.
type ABI struct {
	OS          string `json:"os,omitempty"`          // ELF OS ABI or Mach-O platform
	Interpreter string `json:"interpreter,omitempty"` // dynamic loader
	Libc        string `json:"libc,omitempty"`        // glibc, musl, bionic
	LibcVersion string `json:"libc_version,omitempty"`
	Subsystem   string `json:"subsystem,omitempty"` // PE
	MinOS       string `json:"min_os,omitempty"`
	SDK         string `json:"sdk,omitempty"`
}

// Build identifies one build of a program.
type Build struct {
	GNUBuildID string `json:"gnu_build_id,omitempty"`
	PDB        string `json:"pdb,omitempty"` // file name without folders
	UUID       string `json:"uuid,omitempty"`
	GoModule   string `json:"go_module,omitempty"` // main module as path@version
}

// Hint is one conclusion about how an image was built, with its reason.
type Hint struct {
	Kind     string `json:"kind"` // language, compiler, linker, runtime, framework, packer
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Evidence string `json:"evidence"`
}

// States of a hardening check.
const (
	Present       = "present"
	Partial       = "partial"
	Absent        = "absent"
	Unknown       = "unknown"
	NotApplicable = "not_applicable"
)

// Check is one protection and what was read to judge it.
type Check struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// SectionNote is a section worth a look.
type SectionNote struct {
	Name       string   `json:"name"`
	Access     string   `json:"access"` // as "r-x"
	Size       uint64   `json:"size"`   // in the file
	MemorySize uint64   `json:"memory_size"`
	Entropy    float64  `json:"entropy"` // bits per byte
	Reasons    []string `json:"reasons"`
}

// ImportGroup lists the imported functions of one category. A category says what
// to read first, not that something is wrong.
type ImportGroup struct {
	Category string   `json:"category"`
	Symbols  []string `json:"symbols"`
	Total    int      `json:"total"`
}

// Endpoint is an address found in the strings of the file.
type Endpoint struct {
	Kind        string `json:"kind"` // url, host_port, ip
	Value       string `json:"value"`
	Host        string `json:"host"`
	ThirdParty  bool   `json:"third_party,omitempty"` // a well-known SDK or telemetry host
	Credentials bool   `json:"credentials,omitempty"` // the URL carried a password, left out here
	Offset      int64  `json:"offset"`
}

// Secret is a credential found in the file. The value itself is never kept.
type Secret struct {
	Kind    string `json:"kind"`
	Preview string `json:"preview"`
	SHA256  string `json:"sha256,omitempty"`
	Offset  int64  `json:"offset"`
}

// Note is another string worth reading.
type Note struct {
	Category string `json:"category"`
	Value    string `json:"value"`
	Offset   int64  `json:"offset"`
}

// analysis is the state of one Analyze call.
type analysis struct {
	deadline  time.Time
	warnings  map[string]bool
	truncated map[string]bool
}

func (a *analysis) warn(part string) { a.warnings["could not read: "+part] = true }
func (a *analysis) cut(list string)  { a.truncated[list] = true }

func (a *analysis) late() bool {
	return !a.deadline.IsZero() && time.Now().After(a.deadline)
}

// part runs one step. After the deadline it is skipped, and a panic in it costs
// this part only.
func (a *analysis) part(name string, f func()) {
	if a.late() {
		a.warnings["time limit reached before: "+name] = true
		return
	}
	a.guard(name, f)
}

func (a *analysis) guard(name string, f func()) {
	defer func() {
		if recover() != nil {
			a.warn(name)
		}
	}()
	f()
}

// Analyze reads the image or images in the first size bytes of r. Damaged parts
// become warnings; the only errors are ErrUnknownFormat and a failing read of r.
func Analyze(r io.ReaderAt, size int64, opts Options) (*Surface, error) {
	a := &analysis{deadline: opts.Deadline, warnings: map[string]bool{}, truncated: map[string]bool{}}
	format, images := a.open(r, size)
	if len(images) == 0 {
		return nil, ErrUnknownFormat
	}
	s := &Surface{Schema: SchemaVersion, Size: size, Format: format}
	scan := newScanner(a)
	sum := sha256.New()
	if err := scan.run(r, size, sum); err != nil {
		return nil, fmt.Errorf("binaryintel: read file: %w", err)
	}
	s.SHA256 = hex.EncodeToString(sum.Sum(nil))
	for _, im := range images {
		im.marks = scan.marksIn(im.start, im.start+im.size)
		im.scanned = scan.complete
		a.guard("summary", im.finish)
		s.Images = append(s.Images, im.Image)
		scan.drop(im.start+int64(im.sigOff), im.start+int64(im.sigEnd))
	}
	s.Endpoints, s.Secrets, s.Strings = scan.result(r, size)
	s.Truncated = slices.Sorted(maps.Keys(a.truncated))
	s.Warnings = slices.Sorted(maps.Keys(a.warnings))
	return s, nil
}

// open recognizes the format and reads the headers of each image.
func (a *analysis) open(r io.ReaderAt, size int64) (string, []*image) {
	im := a.newImage(r, 0, size)
	magic := im.at(0, 4)
	switch {
	case magic == nil:
	case string(magic) == "\x7fELF":
		if im.openELF() {
			return "elf", []*image{im}
		}
	case string(magic[:2]) == "MZ":
		if im.openPE() {
			return "pe", []*image{im}
		}
	case im.openMachO():
		return "macho", []*image{im}
	default:
		return "macho", a.openUniversal(r, size)
	}
	return "", nil
}

// view reads one image. A range outside of it, or over the table cap, gives nil.
type view struct {
	r       io.ReaderAt
	size    int64
	order   binary.ByteOrder
	page    []byte
	pageOff uint64
}

func (v *view) at(off, n uint64) []byte {
	if n == 0 || n > maxTable || !v.holds(off, n) {
		return nil
	}
	// Names and small records come from a kept page: a file can have many
	// thousand of them side by side.
	if n <= pageSize {
		if off < v.pageOff || off+n > v.pageOff+uint64(len(v.page)) {
			page := make([]byte, min(2*pageSize, uint64(v.size)-off))
			if _, err := v.r.ReadAt(page, int64(off)); err != nil && err != io.EOF {
				return nil
			}
			v.page, v.pageOff = page, off
		}
		return v.page[off-v.pageOff:][:n]
	}
	b := make([]byte, n)
	if _, err := v.r.ReadAt(b, int64(off)); err != nil && err != io.EOF {
		return nil
	}
	return b
}

func (v *view) holds(off, n uint64) bool {
	return off <= uint64(v.size) && n <= uint64(v.size)-off
}

// records hands every entry of a table to f. Symbol tables are large, so only a
// part is held at a time. The result is false for an empty table, for one that
// lies outside of the image or is over the cap, and when the time is up.
func (im *image) records(off, count, size uint64, f func(b []byte)) bool {
	if count == 0 || count*size > maxTable || !im.holds(off, count*size) {
		return false
	}
	for count > 0 {
		if im.a.late() {
			im.a.warnings["time limit reached before: the end of a table"] = true
			return false
		}
		n := min(count, 8192)
		b := im.at(off, n*size)
		if b == nil {
			return false
		}
		off, count = off+n*size, count-n
		for ; len(b) > 0; b = b[size:] {
			f(b[:size])
		}
	}
	return true
}

// name reads the NUL-terminated string at off.
func (v *view) name(off uint64) string {
	if off >= uint64(v.size) {
		return ""
	}
	return cstr(v.at(off, min(maxName, uint64(v.size)-off)), 0)
}

// cstr is the NUL-terminated string at off in b, cut at maxName bytes.
func cstr(b []byte, off uint64) string {
	if off >= uint64(len(b)) {
		return ""
	}
	b = b[off:]
	b = b[:min(len(b), maxName)]
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// clean makes a string of the file safe to show: secrets redacted, no control
// or text direction characters, clipped.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	return sourceintel.BoundSnippet(redactSecrets(s), maxText)
}

// region is a section or segment, whatever the format calls it.
type region struct {
	name              string
	off, size         uint64 // in the file
	addr, mem         uint64 // in memory
	read, write, exec bool
	packed            bool // compressed on purpose, as debug information is
}

func (g region) holds(addr uint64) bool {
	return addr >= g.addr && addr-g.addr < max(g.size, g.mem)
}

// image collects what the readers of one format find.
type image struct {
	Image
	view
	a       *analysis
	start   int64    // in the file
	regions []region // sections, or segments when there are none
	loads   []region // what is mapped into memory
	entry   uint64   // address, 0 when unknown

	sigOff, sigEnd uint64 // the signature: its certificate addresses are no endpoints

	groups   map[string]map[string]bool // category to imported names
	names    map[string]bool            // imports and exports the checks ask for
	mangled  map[string]string          // language to the first name that shows it
	comments []string                   // compiler notes of an ELF file

	marks   []mark // what the string scan saw in this image
	scanned bool   // the string scan reached the end

	elf   elfFacts
	pe    peFacts
	macho machoFacts
	hard  func() // adds the checks of the format, after the toolchain is known
}

func (a *analysis) newImage(r io.ReaderAt, off, size int64) *image {
	im := &image{a: a, start: off, view: view{r: r, size: size, order: binary.LittleEndian},
		groups: map[string]map[string]bool{}, names: map[string]bool{}, mangled: map[string]string{}}
	if off != 0 {
		im.r, im.Offset = io.NewSectionReader(r, off, size), off
	}
	return im
}

// word reads an address-sized value.
func (im *image) word(b []byte) uint64 {
	if im.Bits == 64 {
		return im.order.Uint64(b)
	}
	return uint64(im.order.Uint32(b))
}

// offset translates an address into a place in the file.
func (im *image) offset(addr uint64) (uint64, bool) {
	for _, g := range im.loads {
		if addr >= g.addr && addr-g.addr < g.size {
			return g.off + (addr - g.addr), true
		}
	}
	return 0, false
}

func (im *image) check(name, state, detail string) {
	im.Hardening = append(im.Hardening, Check{name, state, detail})
}

func (im *image) hint(kind, name, version, evidence string) {
	for _, h := range im.Toolchain {
		if h.Kind == kind && h.Name == name {
			return
		}
	}
	im.Toolchain = append(im.Toolchain, Hint{kind, name, clean(version), clean(evidence)})
}

func (im *image) hinted(name string) bool {
	return slices.ContainsFunc(im.Toolchain, func(h Hint) bool { return h.Name == name })
}

func (im *image) addLibrary(name string) {
	if name = clean(name); name != "" && !slices.Contains(im.Libraries, name) {
		im.Libraries = im.limit(im.Libraries, name, "libraries")
	}
}

func (im *image) limit(list []string, value, name string) []string {
	if len(list) == maxListed {
		im.a.cut(name)
		return list
	}
	return append(list, value)
}

func (im *image) addExport(name string) {
	im.ExportTotal++
	im.noteName(name)
	if len(im.Exports) == maxExports {
		im.a.cut("exports")
		return
	}
	im.Exports = append(im.Exports, name)
}

// finish turns what the readers collected into the sorted result.
func (im *image) finish() {
	im.a.part("sections", im.noteSections)
	im.toolchain()
	if im.hard != nil {
		im.hard()
	}
	for i, name := range im.Exports {
		im.Exports[i] = clean(name)
	}
	slices.Sort(im.Exports)
	slices.Sort(im.Libraries)
	for category, set := range im.groups {
		g := ImportGroup{Category: category, Symbols: slices.Sorted(maps.Keys(set)), Total: len(set)}
		if len(g.Symbols) > maxGroup {
			g.Symbols = g.Symbols[:maxGroup]
			im.a.cut("imports")
		}
		im.Imports = append(im.Imports, g)
	}
	slices.SortFunc(im.Imports, func(x, y ImportGroup) int { return cmp.Compare(x.Category, y.Category) })
	slices.SortFunc(im.Toolchain, func(x, y Hint) int {
		return cmp.Or(cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.Name, y.Name))
	})
}
