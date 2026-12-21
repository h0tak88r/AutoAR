package wafbypass

import (
	"reflect"
	"strings"
	"testing"
)

const base = "UNION SELECT 1,2"

// firstByTechnique indexes the first variant produced per technique.
func firstByTechnique(vs []Variant) map[string]Variant {
	out := map[string]Variant{}
	for _, v := range vs {
		if _, ok := out[v.Technique]; !ok {
			out[v.Technique] = v
		}
	}
	return out
}

func TestGenerateKnownEncodings(t *testing.T) {
	by := firstByTechnique(Generate(base, ContextQuery))

	want := map[string]string{
		"mixed_case":        "UnIoN sElEcT 1,2",
		"inline_comment":    "UNION/**/SELECT/**/1,2",
		"versioned_comment": "/*!50000UNION*/ /*!50000SELECT*/ 1,2",
		"keyword_nest":      "UNUNIONION SELSELECTECT 1,2",
		"url_encode":        "UNION%20SELECT%201%2C2",
		"url_encode_double": "UNION%2520SELECT%25201%252C2",
	}
	for tech, exp := range want {
		got, ok := by[tech]
		if !ok {
			t.Errorf("technique %q not generated", tech)
			continue
		}
		if got.Value != exp {
			t.Errorf("%s = %q, want %q", tech, got.Value, exp)
		}
	}

	// whitespace: first byte is TAB (0x09).
	if ws, ok := by["whitespace"]; !ok || ws.Value != "UNION\tSELECT\t1,2" {
		t.Errorf("whitespace tab variant = %q (present=%v)", ws.Value, ok)
	}
}

func TestGenerateDeterministic(t *testing.T) {
	a := Generate(base, ContextQuery)
	b := Generate(base, ContextQuery)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("Generate is not deterministic for identical inputs")
	}
	if len(a) == 0 {
		t.Fatal("Generate returned no variants")
	}
}

func TestGenerateNoNoOpOrDuplicateValues(t *testing.T) {
	seen := map[string]bool{}
	for _, v := range Generate(base, ContextQuery) {
		if !v.HPP && v.Value == base {
			t.Errorf("no-op variant equal to base from technique %q", v.Technique)
		}
		key := v.Value
		if v.HPP {
			key = "hpp:" + key
		}
		if seen[key] {
			t.Errorf("duplicate value emitted: %q (%s)", v.Value, v.Technique)
		}
		seen[key] = true
	}
}

func TestGenerateHPPOnlyForParamContexts(t *testing.T) {
	// query and body carry an HPP variant whose value is the base payload.
	for _, ctx := range []Context{ContextQuery, ContextBody} {
		var hpp *Variant
		for i := range Generate(base, ctx) {
			if Generate(base, ctx)[i].HPP {
				v := Generate(base, ctx)[i]
				hpp = &v
				break
			}
		}
		if hpp == nil {
			t.Errorf("%s: no HPP variant", ctx)
			continue
		}
		if hpp.Value != base || hpp.Technique != "hpp" {
			t.Errorf("%s: HPP variant = %+v", ctx, *hpp)
		}
	}
	// header and path never pollute a parameter.
	for _, ctx := range []Context{ContextHeader, ContextPath, ContextJSON} {
		for _, v := range Generate(base, ctx) {
			if v.HPP {
				t.Errorf("%s: unexpected HPP variant %+v", ctx, v)
			}
		}
	}
}

func TestGenerateJSONLeadsWithUnicode(t *testing.T) {
	vs := Generate(base, ContextJSON)
	if len(vs) == 0 || vs[0].Technique != "json_unicode" {
		t.Fatalf("JSON context should lead with json_unicode, got %+v", vs)
	}
	if vs[0].Value != `UNION\u0020SELECT\u00201\u002c2` {
		t.Errorf("json_unicode = %q", vs[0].Value)
	}
	// url-encoding stays available but HPP is dropped for a JSON body value.
	if by := firstByTechnique(vs); by["url_encode"].Value == "" {
		t.Error("JSON context missing url_encode fallback")
	}
}

func TestGenerateHeaderDropsURLAndHPP(t *testing.T) {
	by := firstByTechnique(Generate(base, ContextHeader))
	for _, tech := range []string{"url_encode", "url_encode_double", "hpp"} {
		if _, ok := by[tech]; ok {
			t.Errorf("header context must not emit %q", tech)
		}
	}
	if _, ok := by["mixed_case"]; !ok {
		t.Error("header context should still mutate case")
	}
}

func TestFullWidthRoundTripsAndDiffers(t *testing.T) {
	fw := fullWidth(base)
	if fw == base {
		t.Fatal("full-width transform produced the input unchanged")
	}
	// Reverse the NFKC-style mapping to confirm it is a faithful ASCII encoding.
	var b strings.Builder
	for _, r := range fw {
		switch {
		case r == '\u3000':
			b.WriteRune(' ')
		case r >= 0xff01 && r <= 0xff5e:
			b.WriteRune(r - 0xfee0)
		default:
			b.WriteRune(r)
		}
	}
	if b.String() != base {
		t.Errorf("full-width round-trip = %q, want %q", b.String(), base)
	}
}

func TestMapKeywordsRespectsWordBoundaries(t *testing.T) {
	// "ORDER" must not fire the "OR" keyword, and "myunion" must not fire "UNION".
	got := mapKeywords("myunion ORDER or x", strings.ToUpper)
	if got != "myunion ORDER OR x" {
		t.Errorf("mapKeywords boundary handling = %q", got)
	}
}

func TestGenerateEmptyBase(t *testing.T) {
	if vs := Generate("", ContextQuery); vs != nil {
		t.Errorf("empty base should yield no variants, got %v", vs)
	}
}

func TestParseContext(t *testing.T) {
	cases := map[string]Context{
		"": ContextQuery, "QUERY": ContextQuery, "body": ContextBody,
		"form": ContextBody, "header": ContextHeader, "path": ContextPath,
		"json": ContextJSON, "weird": ContextQuery,
	}
	for in, want := range cases {
		if got := ParseContext(in); got != want {
			t.Errorf("ParseContext(%q) = %q, want %q", in, got, want)
		}
	}
}
