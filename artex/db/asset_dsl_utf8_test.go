package db

import (
	"strings"
	"testing"
)

// A UTF-8 continuation byte 0x85 or 0xA0 is not whitespace: "公" is E5 85 AC
// and "à" is C3 A0. Testing single bytes with unicode.IsSpace read them as NEL
// and NBSP and split the character.
func TestParseDSLKeepsMultibyteValuesIntact(t *testing.T) {
	t.Parallel()
	cases := []struct {
		query string
		field string
		value string
	}{
		{"page_title=公司", "page_title", "公司"},
		{"title=voilà", "title", "voilà"},
		{"Åland", "", "Åland"},
		{"page_title=Рим", "page_title", "Рим"},
	}
	for _, tc := range cases {
		node, err := ParseDSL(tc.query)
		if err != nil {
			t.Errorf("ParseDSL(%q) = %v, want no error", tc.query, err)
			continue
		}
		if node.kind != "leaf" || node.expr == nil {
			t.Errorf("ParseDSL(%q) produced %s node with %d children, want a single leaf", tc.query, node.kind, len(node.children))
			continue
		}
		if node.expr.Field != tc.field || node.expr.Value != tc.value {
			t.Errorf("ParseDSL(%q) = field %q value %q, want field %q value %q",
				tc.query, node.expr.Field, node.expr.Value, tc.field, tc.value)
			continue
		}
		_, args, err := buildDSLWhere(node)
		if err != nil {
			t.Errorf("buildDSLWhere(%q) = %v, want no error", tc.query, err)
			continue
		}
		if len(args) != 1 || !strings.Contains(args[0].(string), tc.value) {
			t.Errorf("buildDSLWhere(%q) args = %q, want one arg containing %q", tc.query, args, tc.value)
		}
	}
}

// ASCII values and quoted values (including spaces and multibyte text) are
// tokenised as before.
func TestParseDSLKeepsASCIIAndQuotedValues(t *testing.T) {
	t.Parallel()
	cases := []struct {
		query string
		field string
		value string
	}{
		{"domain=example.com", "domain", "example.com"},
		{`title="hello world"`, "title", "hello world"},
		{`title="公司"`, "title", "公司"},
		{`title="a` + "\u00a0" + `b"`, "title", "a\u00a0b"},
	}
	for _, tc := range cases {
		node, err := ParseDSL(tc.query)
		if err != nil {
			t.Errorf("ParseDSL(%q) = %v, want no error", tc.query, err)
			continue
		}
		if node.kind != "leaf" || node.expr == nil {
			t.Errorf("ParseDSL(%q) produced %s node with %d children, want a single leaf", tc.query, node.kind, len(node.children))
			continue
		}
		if node.expr.Field != tc.field || node.expr.Value != tc.value {
			t.Errorf("ParseDSL(%q) = field %q value %q, want field %q value %q",
				tc.query, node.expr.Field, node.expr.Value, tc.field, tc.value)
		}
	}
}

// ASCII whitespace, NBSP (U+00A0) and the ideographic space (U+3000) that CJK
// keyboards type all separate tokens, consistent with the strings.TrimSpace
// check at the start of ParseDSL.
func TestParseDSLTreatsWhitespaceAsSeparator(t *testing.T) {
	t.Parallel()
	for _, sep := range []string{" ", "\t", "\n", "\r", "\u00a0", "\u3000"} {
		query := sep + "domain=a" + sep + "AND" + sep + "domain=b" + sep
		node, err := ParseDSL(query)
		if err != nil {
			t.Errorf("ParseDSL(%q) = %v, want no error", query, err)
			continue
		}
		if node.kind != "and" || len(node.children) != 2 {
			t.Errorf("ParseDSL(%q) produced %s node with %d children, want AND with 2", query, node.kind, len(node.children))
			continue
		}
		for i, want := range []string{"a", "b"} {
			if node.children[i].expr == nil || node.children[i].expr.Value != want {
				t.Errorf("ParseDSL(%q) child %d = %+v, want value %q", query, i, node.children[i].expr, want)
			}
		}
	}
}

// Invalid UTF-8 is a client syntax error. If it reached Postgres, the query
// would fail there and the HTTP handler would answer 500 instead of 400.
func TestValidateDSLRejectsInvalidUTF8(t *testing.T) {
	t.Parallel()
	for _, query := range []string{"domain=a\xa0b", "domain=a\x85b", "\xff", "title=\"a\xc3\""} {
		if err := ValidateDSL(query); err == nil {
			t.Errorf("ValidateDSL(%q) = nil, want a syntax error", query)
		}
	}
}
