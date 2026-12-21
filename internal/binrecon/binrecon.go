// Package binrecon performs static, read-only intake of an operator-supplied
// binary. It detects the container format (ELF / Mach-O / PE) with the Go
// standard library, lists sections, imported symbols and linked libraries
// where the format exposes them, extracts printable strings, and flags the
// interesting ones (http(s) URLs, secret-looking tokens, filesystem paths).
//
// Scope (MVP): STATIC PARSE ONLY. The binary is never executed, never mapped
// as code, and never has its entry point run. There is no Ghidra, no
// decompilation and no disassembly here — full reverse engineering is a
// deliberate follow-up. The input file is treated as untrusted data: it is
// only read, every standard-library parse is wrapped so a malformed file turns
// into an error instead of a panic, and the amount read is bounded.
package binrecon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sort"
)

// Format is the detected container format of a binary.
type Format string

const (
	FormatELF     Format = "elf"
	FormatMachO   Format = "macho"
	FormatPE      Format = "pe"
	FormatUnknown Format = "unknown"
)

// Default limits. They bound memory and output so a hostile or huge file can
// neither exhaust the host nor flood the caller. All are overridable per call.
const (
	defaultMinStringLen   = 4
	defaultMaxStrings     = 500
	defaultMaxInteresting = 200
	defaultMaxSymbols     = 1000
	defaultMaxFileSize    = 256 << 20 // 256 MiB
)

// Options tunes an analysis. The zero value is valid: Analyze fills every
// unset field with its default.
type Options struct {
	// MinStringLen is the shortest run of printable bytes reported as a string.
	MinStringLen int
	// MaxStrings caps how many extracted strings are returned (the full count
	// is still reported in Report.StringsTotal).
	MaxStrings int
	// MaxInteresting caps how many flagged strings are returned.
	MaxInteresting int
	// MaxSymbols caps how many imported symbols / libraries are returned per
	// list (the full counts are still reported).
	MaxSymbols int
	// MaxFileSize rejects a file larger than this many bytes before reading it.
	MaxFileSize int64
}

func (o Options) withDefaults() Options {
	if o.MinStringLen <= 0 {
		o.MinStringLen = defaultMinStringLen
	}
	if o.MaxStrings <= 0 {
		o.MaxStrings = defaultMaxStrings
	}
	if o.MaxInteresting <= 0 {
		o.MaxInteresting = defaultMaxInteresting
	}
	if o.MaxSymbols <= 0 {
		o.MaxSymbols = defaultMaxSymbols
	}
	if o.MaxFileSize <= 0 {
		o.MaxFileSize = defaultMaxFileSize
	}
	return o
}

// Section is one section/segment slice of the binary.
type Section struct {
	Name string `json:"name"`
	Size uint64 `json:"size"`
	Addr uint64 `json:"addr,omitempty"`
}

// InterestingString is an extracted string the heuristics flagged, with the
// reason it was flagged.
type InterestingString struct {
	Value    string `json:"value"`
	Category string `json:"category"` // "url" | "secret" | "path"
}

// Report is the structured result of a static analysis. It is JSON-friendly so
// callers (the MCP tool) can hand it back unchanged.
type Report struct {
	Path   string `json:"path,omitempty"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Format Format `json:"format"`
	Arch   string `json:"arch,omitempty"`

	Sections []Section `json:"sections,omitempty"`

	Libraries      []string `json:"libraries,omitempty"`
	LibrariesTotal int      `json:"libraries_total"`
	Symbols        []string `json:"imported_symbols,omitempty"`
	SymbolsTotal   int      `json:"imported_symbols_total"`

	Strings      []string            `json:"strings,omitempty"`
	StringsTotal int                 `json:"strings_total"`
	Interesting  []InterestingString `json:"interesting,omitempty"`

	// ParseWarnings records non-fatal problems: a recognised container whose
	// detailed parse failed, a truncated read, etc. The caller still gets the
	// strings and whatever else was recoverable.
	ParseWarnings []string `json:"parse_warnings,omitempty"`
}

// Analyze statically analyzes the file at path. It never executes the file.
func Analyze(path string, opts *Options) (*Report, error) {
	o := Options{}
	if opts != nil {
		o = *opts
	}
	o = o.withDefaults()

	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("binrecon: %s is a directory, not a file", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("binrecon: %s is not a regular file", path)
	}
	if info.Size() > o.MaxFileSize {
		return nil, fmt.Errorf("binrecon: %s is %d bytes, over the %d-byte limit", path, info.Size(), o.MaxFileSize)
	}

	data, err := os.ReadFile(path) // read-only; the file is never run
	if err != nil {
		return nil, err
	}
	rep := analyze(filepathBase(path), data, o)
	rep.Path = path
	return rep, nil
}

// AnalyzeBytes statically analyzes an in-memory binary image. name is a label
// for the report only; it is never used to open anything.
func AnalyzeBytes(name string, data []byte, opts *Options) (*Report, error) {
	o := Options{}
	if opts != nil {
		o = *opts
	}
	o = o.withDefaults()
	if int64(len(data)) > o.MaxFileSize {
		return nil, fmt.Errorf("binrecon: %d bytes, over the %d-byte limit", len(data), o.MaxFileSize)
	}
	return analyze(name, data, o), nil
}

// analyze is the pure core: it takes the whole image and never touches the
// filesystem again.
func analyze(name string, data []byte, o Options) *Report {
	rep := &Report{Name: name, Size: int64(len(data)), Format: DetectFormat(data)}

	// Strings and interesting-string flagging work on the raw bytes and do not
	// depend on the container parsing, so they are always available even for an
	// unknown or corrupt format.
	strs, total := extractStrings(data, o.MinStringLen, o.MaxStrings)
	rep.Strings = strs
	rep.StringsTotal = total
	rep.Interesting = flagInteresting(strs, o.MaxInteresting)

	switch rep.Format {
	case FormatELF:
		parseInto(rep, func() error { return parseELF(rep, data, o) })
	case FormatMachO:
		parseInto(rep, func() error { return parseMachO(rep, data, o) })
	case FormatPE:
		parseInto(rep, func() error { return parsePE(rep, data, o) })
	}
	return rep
}

// parseInto runs a container parser, turning any error OR panic (a malformed
// file must never crash the host) into a parse warning.
func parseInto(rep *Report, fn func() error) {
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("parser panicked on malformed input: %v", r)
			}
		}()
		return fn()
	}()
	if err != nil {
		rep.ParseWarnings = append(rep.ParseWarnings, err.Error())
	}
}

// DetectFormat classifies a binary by its leading magic bytes. It reads only
// the header, so a short header is fine (it returns FormatUnknown).
func DetectFormat(data []byte) Format {
	if len(data) >= 4 && bytes.Equal(data[:4], []byte("\x7fELF")) {
		return FormatELF
	}
	if isMachO(data) {
		return FormatMachO
	}
	if isPE(data) {
		return FormatPE
	}
	return FormatUnknown
}

func isMachO(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	switch {
	// Thin Mach-O, both byte orders, 32- and 64-bit.
	case bytes.Equal(data[:4], []byte{0xFE, 0xED, 0xFA, 0xCE}), // MH_MAGIC    (BE)
		bytes.Equal(data[:4], []byte{0xCE, 0xFA, 0xED, 0xFE}), // MH_CIGAM    (LE)
		bytes.Equal(data[:4], []byte{0xFE, 0xED, 0xFA, 0xCF}), // MH_MAGIC_64 (BE)
		bytes.Equal(data[:4], []byte{0xCF, 0xFA, 0xED, 0xFE}): // MH_CIGAM_64 (LE)
		return true
	// Fat / universal Mach-O.
	case bytes.Equal(data[:4], []byte{0xCA, 0xFE, 0xBA, 0xBE}), // FAT_MAGIC
		bytes.Equal(data[:4], []byte{0xBE, 0xBA, 0xFE, 0xCA}): // FAT_CIGAM
		return true
	}
	return false
}

// isPE checks the DOS "MZ" stub and that the e_lfanew pointer leads to the
// "PE\0\0" signature — the same gate debug/pe applies, so detection and parse
// agree.
func isPE(data []byte) bool {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return false
	}
	off := int(data[0x3C]) | int(data[0x3D])<<8 | int(data[0x3E])<<16 | int(data[0x3F])<<24
	if off < 0 || off+4 > len(data) {
		return false
	}
	return bytes.Equal(data[off:off+4], []byte("PE\x00\x00"))
}

// filepathBase is filepath.Base without importing path/filepath into the hot
// path; it keeps the report label free of directory components.
func filepathBase(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' || p[i] == '\\' {
			return p[i+1:]
		}
	}
	return p
}

// dedupeStrings keeps order and drops repeats; used by the per-format parsers
// for symbol/library lists.
func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := in[:0:0]
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// capList caps a list and returns the capped slice plus the original length.
func capList(in []string, max int) ([]string, int) {
	total := len(in)
	if max > 0 && total > max {
		in = in[:max]
	}
	return in, total
}

// sortedSections returns sections in a stable name order for deterministic
// output.
func sortedSections(s []Section) []Section {
	sort.SliceStable(s, func(i, j int) bool {
		if s[i].Addr != s[j].Addr {
			return s[i].Addr < s[j].Addr
		}
		return s[i].Name < s[j].Name
	})
	return s
}

// ErrUnsupported is returned by a per-format parser when the std library cannot
// make sense of the container even though the magic matched.
var ErrUnsupported = errors.New("binrecon: unsupported or corrupt container")
