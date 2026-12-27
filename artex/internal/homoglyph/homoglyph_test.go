package homoglyph

import (
	"reflect"
	"testing"
)

func TestDetect(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantClean bool
		wantRune  rune // expected first finding rune, if any
		wantCount int
	}{
		{name: "plain ascii", input: "paypal", wantClean: true},
		{name: "plain sentence", input: "hello world", wantClean: true},
		{name: "cyrillic a inside latin word", input: "p\u0430ypal", wantRune: '\u0430', wantCount: 1},
		{name: "greek rho inside latin word", input: "p\u03c1ypal", wantRune: '\u03c1', wantCount: 1},
		{name: "greek omicron inside latin word", input: "ab\u03bfdef", wantRune: '\u03bf', wantCount: 1},
		{name: "latin accent is not homoglyph", input: "caf\u00e9", wantClean: true},
		{name: "pure cyrillic word", input: "\u041c\u043e\u0441\u043a\u0432\u0430", wantClean: true},
		{name: "mostly cyrillic with latin initial", input: "\u041c\u043e\u0441\u043a\u0432\u0430St", wantClean: true},
		{name: "pure greek word", input: "\u03a3\u039f\u03a6\u039f\u03a3", wantClean: true},
		{name: "mixed cyrillic and latin in one token", input: "\u0430bcdefgh", wantRune: '\u0430', wantCount: 1},
		{name: "cjk without latin skeleton is benign", input: "abc東", wantClean: true},
		{name: "cjk among latin is benign", input: "abc東def", wantClean: true},
		{name: "greek at half is benign", input: "aβ", wantClean: true},
		{name: "tied cyrillic and latin is benign", input: "аb", wantClean: true},
		{name: "latin homoglyph with strict majority", input: "abβ", wantRune: 'β', wantCount: 1},
		{name: "two cyrillic lookalikes", input: "p\u0430qr\u0430s", wantRune: '\u0430', wantCount: 2},
		{name: "fullwidth letters", input: "\uff4c\uff4f\uff47\uff49\uff4e", wantRune: '\uff4c', wantCount: 5},
		{name: "math bold letters", input: "\U0001D429\U0001D41A\U0001D432", wantRune: '\U0001D429', wantCount: 3},
		{name: "fullwidth digits are not letters", input: "\uff10\uff11", wantClean: true},
		{name: "empty", input: "", wantClean: true},
		{name: "whitespace only", input: " \t\n", wantClean: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Detect(tc.input)
			if tc.wantClean {
				if got.Suspicious() {
					t.Fatalf("Detect(%q) = %v, want clean", tc.input, got.Findings)
				}
				return
			}
			if !got.Suspicious() {
				t.Fatalf("Detect(%q) = clean, want findings", tc.input)
			}
			if len(got.Findings) != tc.wantCount {
				t.Fatalf("Detect(%q) returned %d findings, want %d: %v",
					tc.input, len(got.Findings), tc.wantCount, got.Findings)
			}
			if first := got.Findings[0]; first.Rune != tc.wantRune {
				t.Errorf("first finding rune = %U (%q), want %U (%q)",
					first.Rune, first.Rune, tc.wantRune, tc.wantRune)
			}
		})
	}
}

func TestDetectMixedScriptDetails(t *testing.T) {
	got := Detect("p\u0430ypal")
	if len(got.Findings) != 1 {
		t.Fatalf("got %d findings, want 1: %v", len(got.Findings), got.Findings)
	}
	f := got.Findings[0]
	if f.Offset != 1 {
		t.Errorf("offset = %d, want 1", f.Offset)
	}
	if f.Script != ScriptCyrillic {
		t.Errorf("script = %s, want cyrillic", f.Script)
	}
	if f.Skeleton != 'a' {
		t.Errorf("skeleton = %q, want a", f.Skeleton)
	}
	if f.Reason != "mixed-script" {
		t.Errorf("reason = %q, want mixed-script", f.Reason)
	}
	if f.Dominant != ScriptLatin {
		t.Errorf("dominant = %s, want latin", f.Dominant)
	}
	if f.Token != "p\u0430ypal" {
		t.Errorf("token = %q, want %q", f.Token, "p\u0430ypal")
	}
}

func TestDetectOffsetsAreBytes(t *testing.T) {
	got := Detect("\u0430p\u0430qr")
	if len(got.Findings) != 2 {
		t.Fatalf("got %d findings, want 2: %v", len(got.Findings), got.Findings)
	}
	want := []int{0, 3}
	for i, f := range got.Findings {
		if f.Offset != want[i] {
			t.Errorf("finding %d offset = %d, want %d", i, f.Offset, want[i])
		}
	}
}

func TestDetectFullwidthFindings(t *testing.T) {
	got := Detect("\uff4c\uff4f\uff47\uff49\uff4e")
	want := []rune{'l', 'o', 'g', 'i', 'n'}
	if len(got.Findings) != len(want) {
		t.Fatalf("got %d findings, want %d: %v", len(got.Findings), len(want), got.Findings)
	}
	for i, f := range got.Findings {
		if f.Skeleton != want[i] {
			t.Errorf("finding %d skeleton = %q, want %q", i, f.Skeleton, want[i])
		}
		if f.Reason != "confusable" {
			t.Errorf("finding %d reason = %q, want confusable", i, f.Reason)
		}
	}
}

func TestDetectPreservesRawTokenBytes(t *testing.T) {
	got := Detect("ab\xffа")
	if len(got.Findings) != 1 {
		t.Fatalf("got %d findings, want 1: %v", len(got.Findings), got.Findings)
	}
	f := got.Findings[0]
	if f.Token != "ab\xffа" {
		t.Errorf("token = %q, want raw bytes %q", f.Token, "ab\xffа")
	}
	if f.Offset != 3 {
		t.Errorf("offset = %d, want 3", f.Offset)
	}
	if f.Rune != 'а' {
		t.Errorf("rune = %U, want U+0430", f.Rune)
	}
}

func TestDetectCompatibilityIndependentOfCounts(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantRunes   []rune
		wantScripts []Script
		wantReasons []string
		wantOffsets []int
	}{
		{"fullwidth standalone", "ａ", []rune{'ａ'}, []Script{ScriptCommon}, []string{"confusable"}, []int{0}},
		{"fullwidth in tied token", "ａbа", []rune{'ａ'}, []Script{ScriptCommon}, []string{"confusable"}, []int{0}},
		{"fullwidth with latin majority", "ａbcа", []rune{'ａ', 'а'}, []Script{ScriptCommon, ScriptCyrillic}, []string{"confusable", "mixed-script"}, []int{0, 5}}, {"mixed before fullwidth", "bc\u0430\uff41", []rune{'\u0430', '\uff41'}, []Script{ScriptCyrillic, ScriptCommon}, []string{"mixed-script", "confusable"}, []int{2, 4}},
		{"math in latin token", "a𝐩𝐚", []rune{'𝐩', '𝐚'}, []Script{ScriptCommon, ScriptCommon}, []string{"confusable", "confusable"}, []int{1, 5}},
		{"math standalone", "𝐚", []rune{'𝐚'}, []Script{ScriptCommon}, []string{"confusable"}, []int{0}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Detect(tc.input)
			if len(got.Findings) != len(tc.wantRunes) {
				t.Fatalf("Detect(%q) returned %d findings, want %d: %v",
					tc.input, len(got.Findings), len(tc.wantRunes), got.Findings)
			}
			for i, want := range tc.wantRunes {
				f := got.Findings[i]
				if f.Rune != want {
					t.Errorf("finding %d rune = %U, want %U", i, f.Rune, want)
				}
				if f.Script != tc.wantScripts[i] {
					t.Errorf("finding %d script = %s, want %s", i, f.Script, tc.wantScripts[i])
				}
				if f.Offset != tc.wantOffsets[i] {
					t.Errorf("finding %d offset = %d, want %d", i, f.Offset, tc.wantOffsets[i])
				}
				if f.Reason != tc.wantReasons[i] {
					t.Errorf("finding %d reason = %q, want %q", i, f.Reason, tc.wantReasons[i])
				}
			}
		})
	}
}

func TestDetectCompatibilityRangeLimit(t *testing.T) {
	for _, input := range []string{"1\u00aa", "\u017F", "\u212A"} {
		if got := Detect(input); got.Suspicious() {
			t.Errorf("Detect(%q) = %v, want clean", input, got.Findings)
		}
	}
}

func TestDetectNonLatinDecomposition(t *testing.T) {
	if got := Detect("\uFF8A"); got.Suspicious() {
		t.Errorf("Detect(%q) = %v, want clean", "\uFF8A", got.Findings)
	}
}

func TestIsSuspicious(t *testing.T) {
	if IsSuspicious("p\u0430ypal") != true {
		t.Error("IsSuspicious(homoglyph) = false, want true")
	}
	if IsSuspicious("paypal") != false {
		t.Error("IsSuspicious(plain) = true, want false")
	}
}

func TestDetectDoesNotMutateInput(t *testing.T) {
	in := "p\u0430ypal"
	before := in
	Detect(in)
	if in != before {
		t.Errorf("input changed: got %q, want %q", in, before)
	}
}

func TestFindingOrder(t *testing.T) {
	got := Detect("a\u0430b\u03c1c")
	if len(got.Findings) != 2 {
		t.Fatalf("got %d findings, want 2: %v", len(got.Findings), got.Findings)
	}
	want := []rune{'\u0430', '\u03c1'}
	if !reflect.DeepEqual(
		[]rune{got.Findings[0].Rune, got.Findings[1].Rune},
		want,
	) {
		t.Errorf("findings = %U, %U; want %U, %U",
			got.Findings[0].Rune, got.Findings[1].Rune, want[0], want[1])
	}
}
