package sourceintel

import (
	"bytes"
	"crypto/sha256"
	"path"
	"regexp"
	"slices"
	"strings"
)

// SourceFile is one file of the application's own source: what an audit has to
// read. Tests, generated files and third-party code are not part of it.
type SourceFile struct {
	File string
	// Key identifies the content, so copies of a tree count once.
	Key     [16]byte
	Lines   int
	Parsers []SourceParser
}

// SourceParser is a function whose name says that it decodes input.
type SourceParser struct {
	Name string
	Line int
}

const maxParsersPerFile = 10

var notFirstPartyDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "testdata": true, "spec": true, "specs": true, "e2e": true,
	"fixtures": true, "mocks": true, "__mocks__": true, "third_party": true, "thirdparty": true, "third-party": true,
	"bower_components": true, "site-packages": true,
	"~": true, // node_modules in the source maps of old webpack versions
}

var (
	reTestFile      = regexp.MustCompile(`(?:_test\.(?:go|py)|^test_[^/]*\.py|^conftest\.py|\.(?:test|spec)\.[cm]?[jt]sx?|(?:Test|Tests|TestCase)\.(?:java|php))$`)
	reGeneratedFile = regexp.MustCompile(`(?i)(?:\.pb(?:\.gw)?\.go|_pb2(?:_grpc)?\.py|\.d\.[cm]?ts|[.-](?:min|bundle|generated|gen)\.[a-z]+|_gen(?:erated)?\.go)$`)
	reGeneratedMark = regexp.MustCompile(`(?i)code generated .{0,120}do not edit|@generated\b|<auto-?generated`)
	reParserFunc    = regexp.MustCompile(`(?i)\b(?:func|def|function|public|private|protected|static)\s(?:[^=;"'\n]{0,120}[\s*)])?([a-z_]*(?:pars(?:e|er|ing)|decod(?:e|er)|unmarshal|deseriali[sz]e|unpickle)[a-z0-9_]*)\s*(?:<[^>\n]{0,40}>)?\(`)
)

// firstPartyPath reports whether a file is source of the application itself as far
// as its path tells.
func firstPartyPath(rel string) bool {
	name := path.Base(rel)
	lang := languageForExt(path.Ext(name))
	if lang == "" || hasSkippedDirComponent(rel, false) ||
		reTestFile.MatchString(name) || reGeneratedFile.MatchString(name) {
		return false
	}
	if l := moreLanguages[lang]; l.testFile != nil && l.testFile.MatchString(name) || l.generated != nil && l.generated.MatchString(name) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(path.Dir(rel), "/"), func(dir string) bool {
		return notFirstPartyDirs[strings.ToLower(dir)] || strings.HasPrefix(dir, ".") && dir != "."
	})
}

func cleanSourcePath(rel string) string {
	return path.Clean(strings.TrimPrefix(strings.ReplaceAll(rel, "\\", "/"), "./"))
}

// FirstPartySource describes the file at the slash-separated path rel, or reports
// false when it is not source of the application itself.
func FirstPartySource(rel string, data []byte) (SourceFile, bool) {
	rel = cleanSourcePath(rel)
	if len(data) == 0 || !firstPartyPath(rel) || reGeneratedMark.Match(data[:min(len(data), 1024)]) {
		return SourceFile{}, false
	}
	f := SourceFile{File: rel, Lines: bytes.Count(data, []byte("\n"))}
	if data[len(data)-1] != '\n' {
		f.Lines++
	}
	if len(data)/f.Lines > 500 {
		return SourceFile{}, false // minified, whatever its name
	}
	sum := sha256.Sum256(data)
	copy(f.Key[:], sum[:])
	for _, m := range reParserFunc.FindAllSubmatchIndex(data, maxParsersPerFile) {
		f.Parsers = append(f.Parsers, SourceParser{Name: string(data[m[2]:m[3]]), Line: 1 + bytes.Count(data[:m[2]], []byte("\n"))})
	}
	return f, true
}
