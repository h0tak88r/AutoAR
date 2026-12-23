package db

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// hiding is what a member is shown when texts are hidden.
func hiding(texts ...string) *Hidden {
	texts = slices.Clone(texts)
	slices.SortFunc(texts, func(a, b string) int { return len(b) - len(a) })
	var pairs []string
	for _, text := range texts {
		pairs = append(pairs, text, HiddenMark)
	}
	return &Hidden{Texts: texts, Shown: func(_, text string) string { return strings.NewReplacer(pairs...).Replace(text) }}
}

// Every match of a word that touches a hidden text is in a text that Touching names. The
// alphabet is small: so words and hidden texts overlap in all ways.
func TestTouchingNamesEveryOverlap(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	text := func(most int) string {
		b := make([]rune, 1+random.IntN(most))
		for i := range b {
			b[i] = []rune("abABäÄ")[random.IntN(6)]
		}
		return string(b)
	}
	touched := 0
	for range 200000 {
		word, hidden, around := text(4), text(6), text(6)
		if random.IntN(2) == 0 {
			hidden = text(3) + strings.Repeat("ab", 12) + text(3) // longer than a way is
		}
		full := strings.ToLower(around + hidden + text(6))
		ways := Touching(word, hidden)
		named := slices.ContainsFunc(ways, func(way string) bool { return strings.Contains(full, strings.ToLower(way)) })
		if !named && strings.Contains(full, strings.ToLower(word)) &&
			!strings.Contains(strings.ReplaceAll(full, strings.ToLower(hidden), HiddenMark), strings.ToLower(word)) {
			t.Fatalf("%q is only in the hidden %q of %q, but Touching names %q", word, hidden, full, ways)
		}
		if near := hiding(hidden, "zzz").Near("nothing", word); (len(near) == 1) != (len(ways) > 0) || slices.Contains(near, "zzz") {
			t.Fatalf("near %q: %q, but it touches %q in %q", word, near, hidden, ways)
		}
		if len(ways) > 0 {
			touched++
		}
	}
	if touched < 10000 {
		t.Errorf("only %d words touched a hidden text", touched)
	}
	if ways := Touching("e3!", "Passw0rd!Horse3"); !slices.Equal(ways, []string{"Passw0rd!Horse3!"}) {
		t.Errorf("a word that begins inside: %q", ways)
	}
	if ways := Touching(strings.Repeat("x", 2000), "Passw0rd!"); len(ways) != 1 {
		t.Errorf("a word that is too long to compare: %d ways", len(ways))
	}
}

func TestFoldKnowsNoCase(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if f := Fold(r); Fold(f) != f || Fold(unicode.SimpleFold(r)) != f {
			t.Fatalf("%U becomes %U, and %U", r, f, Fold(unicode.SimpleFold(r)))
		}
	}
}

func TestLikeWordReadsWhatIsLookedFor(t *testing.T) {
	for _, word := range []string{"", "pw=", "50%", "a_b", `C:\`, `\%_`, `%%`, "ö\\"} {
		if got, ok := likeWord(likeContains(word)); got != word || !ok {
			t.Errorf("%q reads as %q, %v", word, got, ok)
		}
	}
	for _, like := range []string{"%a_b%", "%a%b%", "a%b", `%a\`, "%a%%"} {
		if got, ok := likeWord(like); ok && like != "%a%%" {
			t.Errorf("the wildcards in %q were not seen: %q", like, got)
		}
	}
	if got, ok := likeWord("whole"); got != "whole" || !ok {
		t.Errorf("a whole text: %q, %v", got, ok)
	}
}

// The search of a member against one on the texts they are shown.
func TestMembersSearchTheTextsTheyAreShown(t *testing.T) {
	d := openTargetDB(t)
	const secret = "Passw0rd!Horse3"
	fields := [][2]any{
		{"log in with pw=" + secret, "now"},
		{"nothing", "PASS the horse, Passw0 and Horse3"},
		{"before " + secret + " is Passw0", nil},
		{nil, "it was " + strings.ToUpper(secret) + ", and " + secret + secret},
		{"100% _of_ it", `C:\` + secret + `\horse`},
		{nil, nil},
	}
	var values []string
	var args []any
	for i, f := range fields {
		values = append(values, fmt.Sprintf("(%d::bigint,$%d::text,$%d::text)", i+1, 2*i+1, 2*i+2))
		args = append(args, f[0], f[1])
	}
	from := "SELECT * FROM (VALUES " + strings.Join(values, ",") + ") v(id,one,two)"

	var words []string
	for i := range secret {
		words = append(words, secret[:i+1], secret[i:], "="+secret[:i+1], secret[i:]+" i", strings.ToUpper(secret[i:min(i+3, len(secret))]))
	}
	words = append(words, "a", "!P", "3P", `C:\P`, `3\h`, "% _", "in with", "nothing PASS", "horse", "is not in it")
	many := []string{secret, "another", "\xff\xfe", "a\x00b"}
	for i := range 2 * maxNear {
		many = append(many, fmt.Sprint(secret, "-", i))
	}
	for _, h := range []*Hidden{hiding(secret), hiding(many...)} {
		found, exacts := 0, 0
		for _, word := range words {
			for _, joined := range []bool{false, true} {
				texts := each(likeContains(word), "one", "two")
				if joined {
					texts = []searched{{likeContains(word), []string{"one", "two"}}}
				}
				ids, exact, err := d.ForMember(h).shownRows(t.Context(), from, args, texts...)
				if err != nil {
					t.Fatalf("%q: %v", word, err)
				}
				var want, stored []int64
				for i, f := range fields {
					in := func(show func(string) string) bool {
						var shown []string
						for _, v := range f {
							if s, ok := v.(string); ok {
								shown = append(shown, strings.ToLower(show(s)))
							}
						}
						if joined {
							shown = []string{strings.Join(shown, " ")}
						}
						return slices.ContainsFunc(shown, func(s string) bool { return strings.Contains(s, strings.ToLower(word)) })
					}
					if in(func(s string) string { return h.Shown("", s) }) {
						want = append(want, int64(i+1))
					}
					if in(func(s string) string { return s }) {
						stored = append(stored, int64(i+1))
					}
				}
				if slices.Sort(ids); exact && !slices.Equal(ids, want) || !exact && !slices.Equal(stored, want) {
					t.Errorf("%q (joined: %v) is found in %v (exact: %v), shown in %v, stored in %v", word, joined, ids, exact, want, stored)
				}
				if found += len(want); exact {
					exacts++
				}
			}
		}
		if found == 0 || exacts == 0 {
			t.Errorf("%d rows found, %d words compared", found, exacts)
		}
	}

	// A wildcard can stand for any part of a hidden text.
	for like, want := range map[string][]int64{"%pw=P_ss%": {}, "%Passw_ and%": {2}, "%w0%3P%": {}, "before%is Pass%": {3}, "%\\%__of%": {5}} {
		if ids, exact, err := d.ForMember(hiding(secret)).shownRows(t.Context(), from, args, each(like, "one", "two")...); err != nil || !exact || !slices.Equal(ids, want) {
			t.Errorf("%s is found in %v (exact: %v, %v), want %v", like, ids, exact, err, want)
		}
	}

	// More rows with the secret than are read at once.
	numbers := fmt.Sprintf("SELECT g,'row '||g||' has %s in it' FROM generate_series(1,%d) g", secret, 2*readRows+10)
	ids, exact, err := d.ForMember(hiding(secret)).shownRows(t.Context(), numbers, nil, each("%3%", "one")...)
	want := []int64{}
	for i := range int64(2*readRows + 10) {
		if strings.Contains(fmt.Sprint(i+1), "3") {
			want = append(want, i+1)
		}
	}
	if slices.Sort(ids); err != nil || !exact || !slices.Equal(ids, want) {
		t.Errorf("%d of %d rows with a 3 are found (exact: %v, %v)", len(ids), len(want), exact, err)
	}

	// Nobody hides anything, nothing is looked for, nothing can touch: the search stays as it is.
	for name, c := range map[string]struct {
		h    *Hidden
		like string
	}{"an admin": {nil, "%Passw0%"}, "no word": {hiding(secret), "%%"}, "another word": {hiding(secret), "%log in%"}} {
		if ids, exact, err := d.ForMember(c.h).shownRows(t.Context(), "no such query", nil, each(c.like, "one")...); err != nil || exact || ids != nil {
			t.Errorf("%s: %v %v %v", name, ids, exact, err)
		}
	}
	// What is hidden is not known: nothing is found.
	unknown := &Hidden{Shown: func(string, string) string { return HiddenMark }}
	if ids, exact, err := d.ForMember(unknown).shownRows(t.Context(), from, args, each("%log in%", "one")...); err != nil || !exact || ids == nil || len(ids) > 0 {
		t.Errorf("without the secrets: %v %v %v", ids, exact, err)
	}
}
