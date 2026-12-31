package cloudgraph

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// coreJSON writes one YAML document as JSON.
func coreJSON(t *testing.T, text string) (string, error) {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	w := yamlWriter{lim: Limits{}.withDefaults(), left: 1000}
	err := w.value(&doc, 0)
	return w.buf.String(), err
}

func TestYAMLValues(t *testing.T) {
	for text, want := range map[string]string{
		"a: 1\nb: -1.5e3\nc: x\nd:\n":              `{"a":1,"b":-1.5e3,"c":"x","d":null}`,
		"[~, null, true, False, '', \"null\"]":     `[null,null,true,false,"","null"]`,
		"[yes, On, no, OFF]":                       `[true,true,false,false]`,
		"['yes', \"on\", !!str no, !!str 1, '1']":  `["yes","on","no","1","1"]`,
		"[0x1F, 0o17, 1_000, +1, .5, .inf, 0123]":  `["0x1F","0o17","1_000","+1",".5",".inf","0123"]`,
		"Version: 2012-10-17":                      `{"Version":"2012-10-17"}`,
		"a: |\n  yes\n":                            `{"a":"yes\n"}`,
		"a: >-\n  x\n  y\n":                        `{"a":"x y"}`,
		"{1: a, true: b, ~: c, 'x\"y': d}":         `{"1":"a","true":"b","~":"c","x\"y":"d"}`,
		"a: 1\na: 2\n":                             `{"a":1}`,
		"? [x, y]\n: 1\nb: 2\n":                    `{"":1,"b":2}`,
		"a: &x [1]\nb: *x\n":                       `{"a":[1],"b":[1]}`,
		"a: &x k\n*x : 1\n":                        `{"a":"k","k":1}`,
		"a: &x {p: 1, q: 2}\nb: {q: 3, <<: *x}":    `{"a":{"p":1,"q":2},"b":{"q":3,"p":1}}`,
		"b: {<<: {q: 1}, q: 3}":                    `{"b":{"q":3}}`,
		"b: {<<: [{q: 1}, {q: 2, r: 2}, 5], s: 3}": `{"b":{"s":3,"q":1,"r":2}}`,
		"b: {<<: {<<: {q: 1, r: 1}, q: 2}}":        `{"b":{"q":2,"r":1}}`,
		"b: {<<: 5, '<<': 6}":                      "{\"b\":{\"<<\":6}}",
		"b: {<<: {}, c: 1}":                        `{"b":{"c":1}}`,
	} {
		if got, err := coreJSON(t, text); err != nil || got != want {
			t.Errorf("%q: %s, %v", text, got, err)
		}
	}
}

// Aliases repeat what they stand for, so a small file can stand for a huge one or for one
// without an end.
func TestYAMLAliases(t *testing.T) {
	const many, deep = "it is YAML with more than 1000000 values: export it as JSON", "it is nested deeper than 64 levels"
	laughs := "a0: &a0 [x, x]\n"
	merges := "a0: &a0 {}\n"
	for i := 1; i < 30; i++ {
		laughs += fmt.Sprintf("a%d: &a%d [*a%d, *a%d, *a%d]\n", i, i, i-1, i-1, i-1)
		merges += fmt.Sprintf("a%d: &a%d {<<: [*a%d, *a%d, *a%d]}\n", i, i, i-1, i-1, i-1)
	}
	wide := strings.Repeat("*b, ", 10_000)
	for name, tc := range map[string]struct{ data, want string }{
		"lists of lists":  {laughs, many},
		"merges":          {merges, many},
		"empty merges":    {"a: &b {}\nb: &c {<<: [" + wide + "]}\nc: {<<: [" + strings.ReplaceAll(wide, "b", "c") + "]}\n", many},
		"itself":          {"a: &a [*a]", deep},
		"itself in a map": {"a: &a {b: *a}", deep},
		"itself merged":   {"a: &a {<<: *a}", deep},
		"deep":            {"a: " + strings.Repeat("[", 70) + strings.Repeat("]", 70), deep},
		"long texts":      {"a: &a " + strings.Repeat("x", 1<<20) + "\nb: [" + strings.Repeat("*a, ", 200) + "]", many},
	} {
		at := time.Now()
		if _, err := coreRead(coreCollector(Limits{}), tc.data); err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v", name, err)
		}
		if took := time.Since(at); took > 20*time.Second {
			t.Errorf("%s: %v", name, took)
		}
	}
}

func TestYAMLLimits(t *testing.T) {
	lim := Limits{YAMLValues: 1000}
	const many = "it is YAML with more than 1000 values: export it as JSON"
	for name, tc := range map[string]struct{ data, want string }{
		"values":         {strings.Repeat("- a\n", 600), ""},
		"list":           {"x:\n" + strings.Repeat("- a\n", 1001), many},
		"flow":           {"x: [" + strings.Repeat("a,", 3000) + "]", many},
		"carriage":       {strings.Repeat("a: b\r", 3000), many},
		"wide breaks":    {strings.Repeat("a: b\xe2\x80\xa8", 3000), many},
		"windows breaks": {"Name: u\r\nUserId: 1\r\n" + strings.Repeat("#\r\n", 1900), ""},
		"all documents":  {strings.Repeat("---\na: b\n", 400), many},
		"no documents":   {strings.Repeat("---\n", 600), many},
		"directives":     {strings.Repeat("%A b\n", 40) + "---\na: b\n", many},
	} {
		_, err := coreRead(coreCollector(lim), tc.data)
		got := ""
		if err != nil && err != unknownExport {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The parser builds all of it before anything else can count, two values for each line here.
	if tooCostly([]byte(strings.Repeat("a:\n", 2000)), 1000) || !tooCostly([]byte(strings.Repeat("a:\n", 2001)), 1000) {
		t.Error("what the parser may take")
	}
	// What is a document of its own does not count for the depth or the fields of the next one.
	c := coreCollector(Limits{})
	if src, err := coreRead(c, strings.Repeat("---\nName: u\nUserId: 1\n", 500)+"...\n# end\n"); err != nil || src.Records != 500 {
		t.Errorf("%+v, %v", src, err)
	}
}

// BenchmarkYAMLWorst shows the time and the memory of a file at the limits.
func BenchmarkYAMLWorst(b *testing.B) {
	data := strings.Repeat("a:\n", 1_999_990)
	for b.Loop() {
		_, _ = coreRead(coreCollector(Limits{}), data)
	}
}
