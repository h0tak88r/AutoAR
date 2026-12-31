package server

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const multilineSkill = `---
name: demo
description: |
  Scans a target: finds things.

  Use when: the operator asks.
# pinned by legal
license: MIT   # SPDX: id
metadata:
  author: someone
  tags:
    - one
    - two: 2
allowed-tools:
- Bash
- Read
mcps:
  - rea
  # second: server
  - nmap
compatibility:  any
---
# Body

key:value stays   
---
  indented
`

// frontmatterMap parses the frontmatter of md with a real YAML parser.
func frontmatterMap(t *testing.T, md string) map[string]any {
	t.Helper()
	head, _, ok := strings.Cut(strings.TrimPrefix(md, "---"), "\n---")
	if !ok {
		t.Fatalf("no frontmatter in %q", md)
	}
	m := map[string]any{}
	if err := yaml.Unmarshal([]byte(head), &m); err != nil {
		t.Fatalf("invalid frontmatter: %v\n%s", err, head)
	}
	return m
}

// checkRewrite asserts that the fields in want hold their new value (nil means
// removed), every other field is unchanged and the body is byte for byte.
func checkRewrite(t *testing.T, in, out string, want map[string]any) {
	t.Helper()
	expect := frontmatterMap(t, in)
	for k, v := range want {
		if v == nil {
			delete(expect, k)
		} else {
			expect[k] = v
		}
	}
	if got := frontmatterMap(t, out); !reflect.DeepEqual(got, expect) {
		t.Errorf("frontmatter = %#v\nwant %#v\n%s", got, expect, out)
	}
	_, wantBody, _ := strings.Cut(in[3:], "\n---")
	if _, body, _ := strings.Cut(out[3:], "\n---"); body != wantBody {
		t.Errorf("body = %q, want %q", body, wantBody)
	}
}

func TestRewriteSkillFrontmatterMultiline(t *testing.T) {
	t.Parallel()
	str := func(s string) *string { return &s }
	list := func(s ...string) *[]string { return &s }
	cases := []struct {
		name                                string
		mcps                                *[]string
		description, license, compatibility *string
		want                                map[string]any
	}{
		{name: "license only", license: str("Apache-2.0"), want: map[string]any{"license": "Apache-2.0"}},
		{name: "block description", description: str("Short: one line"), want: map[string]any{"description": "Short: one line"}},
		{name: "list mcps", mcps: list("burp", "zap"), want: map[string]any{"mcps": "burp, zap"}},
		{name: "remove mcps", mcps: list(), want: map[string]any{"mcps": nil}},
		{name: "last entry", compatibility: str("linux"), want: map[string]any{"compatibility": "linux"}},
	}
	for _, crlf := range []bool{false, true} {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				in := multilineSkill
				if crlf {
					in = strings.ReplaceAll(in, "\n", "\r\n")
				}
				out, err := rewriteSkillFrontmatter([]byte(in), c.mcps, c.description, c.license, c.compatibility)
				if err != nil {
					t.Fatal(err)
				}
				checkRewrite(t, in, string(out), c.want)
				if !strings.Contains(string(out), "# pinned by legal") {
					t.Errorf("comment lost:\n%s", out)
				}
				if crlf && strings.Count(string(out), "\n") != strings.Count(string(out), "\r\n") {
					t.Errorf("mixed line endings: %q", out)
				}
			})
		}
	}
}

// Without any update the file must come back unchanged.
func TestRewriteSkillFrontmatterNoChange(t *testing.T) {
	t.Parallel()
	for _, in := range []string{multilineSkill, "---\nname:demo\n---", "---\r\nname: demo\r\n---\r\nbody"} {
		out, err := rewriteSkillFrontmatter([]byte(in), nil, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != in {
			t.Errorf("rewrite = %q, want %q", out, in)
		}
	}
}

// The closing delimiter is the one the skill loader uses: a line that starts
// with ---. An indented --- is content of a block scalar.
func TestRewriteSkillFrontmatterIndentedDelimiter(t *testing.T) {
	t.Parallel()
	in := "---\nname: demo\ndescription: |\n  Report layout:\n  ---\n  one section per host\nlicense: MIT\n---\nbody\n"
	license := "Apache-2.0"
	out, err := rewriteSkillFrontmatter([]byte(in), nil, nil, &license, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(in, "license: MIT", "license: Apache-2.0", 1); string(out) != want {
		t.Errorf("rewrite = %q, want %q", out, want)
	}
}

// A quoted or flow value may continue on unindented lines that look like keys,
// which is how a description with line breaks used to be written.
func TestRewriteSkillFrontmatterUnindentedContinuation(t *testing.T) {
	t.Parallel()
	description, license := "new text", "MIT"
	for _, in := range []string{
		"---\nname: demo\ndescription: 'Scans.\n\nUse when: asked.'\n---\nbody\n",
		"---\nname: demo\ndescription: {a: 1,\nb: 2}\nlicense: GPL\n---\nbody\n",
	} {
		out, err := rewriteSkillFrontmatter([]byte(in), nil, &description, &license, nil)
		if err != nil {
			t.Fatal(err)
		}
		checkRewrite(t, in, string(out), map[string]any{"description": description, "license": license})
	}

	// Invalid YAML still splits on every key line, so an update can repair it.
	in := "---\nname: demo\ndescription: \"unterminated\nlicense: GPL\n---\nbody\n"
	out, err := rewriteSkillFrontmatter([]byte(in), nil, &description, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := "---\nname: demo\ndescription: new text\nlicense: GPL\n---\nbody\n"; string(out) != want {
		t.Errorf("rewrite = %q, want %q", out, want)
	}
}

// The entries are the ones the YAML parser sees, whatever their layout.
func TestRewriteSkillFrontmatterEntryBoundaries(t *testing.T) {
	t.Parallel()
	description, license := "new text", "Apache-2.0"
	for name, header := range map[string]string{
		"alias in a flow value":  "name: demo\nx: &ref rea\nmcps: [*ref]\nlicense: GPL\ndescription: old\n",
		"tagged quoted value":    "name: demo\ndescription: !!str \"a\nb: c\"\nlicense: GPL\n",
		"anchored quoted value":  "name: demo\ndescription: &d \"a\nb: c\"\nlicense: GPL\n",
		"indented root mapping":  "  name: demo\n  description: old\n  license: GPL\n",
		"key with a hyphen":      "name: demo\ndescription: old\n-extra: keep\nlicense: GPL\n",
		"quoted key":             "name: demo\n\"description\": old\nlicense: GPL\n",
		"quote closed after #":   "name: demo\ndescription: \"a\n# b\"\nlicense: GPL\n",
		"unicode line separator": "name: demo\nnote: \"a\u2028b\"\ndescription: old\nlicense: GPL\n",
		"new keys, indented":     "  name: demo\n",
	} {
		t.Run(name, func(t *testing.T) {
			in := "---\n" + header + "---\nbody\n"
			out, err := rewriteSkillFrontmatter([]byte(in), nil, &description, &license, nil)
			if err != nil {
				t.Fatal(err)
			}
			checkRewrite(t, in, string(out), map[string]any{"description": description, "license": license})
		})
	}

	none := []string{}
	in := "---\n  name: demo\n  mcps: rea\n---\nbody\n"
	out, err := rewriteSkillFrontmatter([]byte(in), &none, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkRewrite(t, in, string(out), map[string]any{"mcps": nil})
}

// A comment at column zero stays when the fields around it are indented.
func TestRewriteSkillFrontmatterUnindentedComment(t *testing.T) {
	t.Parallel()
	in := "---\n  name: demo\n  description: old\n# pinned by legal\n  license: MIT\n---\nbody\n"
	description := "new"
	out, err := rewriteSkillFrontmatter([]byte(in), nil, &description, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(in, "old", "new", 1); string(out) != want {
		t.Errorf("rewrite = %q, want %q", out, want)
	}
}

// A valid header that a line edit would damage, or leave as it was, is refused.
func TestRewriteSkillFrontmatterRefusesUnsafeLayouts(t *testing.T) {
	t.Parallel()
	license, none := "Apache-2.0", []string{}
	for name, header := range map[string]string{
		"flow mapping":          "{\nname: demo,\nlicense: MIT,\nmcps: rea\n}\n",
		"standalone key mark":   "name: demo\nmcps: rea\nlicense: MIT\n?\n  description\n: old\n",
		"explicit first key":    "? name\n: demo\nmcps: rea\n",
		"document end":          "name: demo\nmcps: rea\nmetadata: {a: 1}\n...\n",
		"anchor used elsewhere": "name: demo\nmcps: rea\nlicense: &l MIT\nnotice: *l\n",
	} {
		t.Run(name, func(t *testing.T) {
			in := "---\n" + header + "---\nbody\n"
			if out, err := rewriteSkillFrontmatter([]byte(in), &none, nil, &license, nil); err == nil {
				t.Errorf("not refused:\n%s", out)
			}
		})
	}
}

// Values that are not plain text in YAML are quoted, so they read back as sent.
func TestRewriteSkillFrontmatterQuotesValues(t *testing.T) {
	t.Parallel()
	in := "---\nname: demo\nlicense: MIT\n---\nbody\n"
	for _, v := range []string{"- item", "-", "? x", "null", "~", "a: b", "---", "123", "true", "plain text", "Scans.\n\nUse when: \"asked\" <b>.", "a\r\nb", "a\u0085b: c\nd", "a\u2028b"} {
		out, err := rewriteSkillFrontmatter([]byte(in), &[]string{"a:b", "c"}, &v, nil, nil)
		if err != nil {
			t.Errorf("%q: %v", v, err)
			continue
		}
		head, _, _ := strings.Cut(strings.TrimPrefix(string(out), "---\n"), "\n---\n")
		var m map[string]any
		if err := yaml.Unmarshal([]byte(head), &m); err != nil || m["description"] != v || !reflect.DeepEqual(m["mcps"], []any{"a:b", "c"}) {
			t.Errorf("%q: got %q, err %v\n%s", v, m, err, out)
		}
	}
}

func TestRewriteSkillFrontmatterAcceptsEmptyHeaderAndNaN(t *testing.T) {
	t.Parallel()
	license, none := "Apache-2.0", []string{}
	out, err := rewriteSkillFrontmatter([]byte("---\nmcps: rea\n---\nbody\n"), &none, nil, nil, nil)
	if err != nil || string(out) != "---\n---\nbody\n" {
		t.Errorf("last entry removed: %q, %v", out, err)
	}
	in := "---\nname: demo\nextra: .nan\nlicense: MIT\n---\nbody\n"
	out, err = rewriteSkillFrontmatter([]byte(in), nil, nil, &license, nil)
	if err != nil || string(out) != strings.Replace(in, "MIT", license, 1) {
		t.Errorf("NaN field: %q, %v", out, err)
	}
}

// The skill loader must read back the names that were sent.
func TestRewriteSkillFrontmatterMCPNamesSurviveTheLoader(t *testing.T) {
	t.Parallel()
	for _, names := range [][]string{{"rea"}, {"rea", "nmap"}, {"[rea]", "nmap"}, {"null", "a, b"}, {"it's", "a:b"}, {"[x]"}} {
		out, err := rewriteSkillFrontmatter([]byte("---\nname: demo\ndescription: d\n---\nbody\n"), &names, nil, nil, nil)
		if err != nil {
			t.Errorf("%q: %v", names, err)
			continue
		}
		dir := filepath.Join(t.TempDir(), "demo")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), out, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := verifySkillFile(dir, "demo", names); err != nil {
			t.Errorf("%q: %v\n%s", names, err, out)
		}
	}
}
