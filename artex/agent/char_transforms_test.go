package agent

import (
	"fmt"
	"math/rand"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func rowsText(rows []charTransform) string {
	var out []string
	for _, r := range rows {
		out = append(out, r.Char+"="+r.Result)
	}
	return strings.Join(out, " | ")
}

func TestReflectedChars(t *testing.T) {
	t.Parallel()
	const img = `probe77<img src=x onerror=alert(1)>`
	page := func(s string) string { return `<html><h1>Search</h1><p>You searched for ` + s + `</p></html>` }
	text := func(s string) *string { return &s }
	for _, tc := range []struct {
		name, sent, answer string
		normal             *string
		want               reflection
		rows               string
	}{
		{"unchanged", img, page(img), nil, reflectRaw, ""},
		{"unchanged but on the normal page too", img, page(img), text(page(img)), reflectUnknown, ""},
		{"absent", img, page("nothing"), nil, reflectNone, ""},
		{"nothing sent", "", page("nothing"), nil, reflectUnknown, ""},
		{"no word to look for", `'"><`, page("nothing"), nil, reflectUnknown, ""},
		{"short words only", `a<b>c`, page("a&lt;b&gt;c"), nil, reflectUnknown, ""},
		{"entities", img, page(`probe77&lt;img src=x onerror=alert(1)&gt;`), nil, reflectChanged,
			`<=entity (&lt;) | >=entity (&gt;) | space=kept | ==kept | (=kept | )=kept`},
		{"numeric entities", `probe77'quote"end`, page(`probe77&#39;quote&#x22;end`), nil, reflectChanged, `'=entity (&#39;) | "=entity (&#x22;)`},
		{"padded entity", `probe77'quote`, page(`probe77&#039;quote`), nil, reflectChanged, `'=entity (&#039;)`},
		{"upper case hex entity", `probe77/quote`, page(`probe77&#x2F;quote`), nil, reflectChanged, `/=entity (&#x2F;)`},
		{"encoded twice", `probe77<quote>last`, page(`probe77&amp;lt;quote&amp;gt;last`), nil, reflectChanged, `<=double-encoded | >=double-encoded`},
		{"percent", `probe77<quote>last`, page(`probe77%3Cquote%3elast`), nil, reflectChanged, `<=percent | >=percent`},
		{"percent twice", `probe77<quote`, page(`probe77%253Cquote`), nil, reflectChanged, `<=double-encoded`},
		{"backslash", `probe77'quote"last`, page(`probe77\'quote\"last`), nil, reflectChanged, `'=backslash | "=backslash`},
		{"script escape", `probe77<quote`, page(`probe77\x3cquote`), nil, reflectChanged, `<=backslash`},
		{"JSON escape", `probe77<quote`, page(`probe77\` + `u003cquote`), nil, reflectChanged, `<=backslash`},
		{"line break escape", "probe77\r\nquote", page(`probe77\r\nquote`), nil, reflectChanged, `CR=backslash | LF=backslash`},
		{"doubled quote", `probe77'quote`, page(`probe77''quote`), nil, reflectChanged, `'=doubled`},
		{"plus for a space", `probe77 quote<last`, page(`probe77+quote%3Clast`), nil, reflectChanged, `space=replaced by + | <=percent`},
		{"plus for a space at the start", ` probe77 quote`, page(`+probe77+quote`), nil, reflectChanged, `space=replaced by +`},
		{"removed", `probe77<quote>last`, page(`probe77quotelast`), nil, reflectChanged, `<=removed | >=removed`},
		{"one kind removed", `probe77<quote>last`, page(`probe77<quotelast`), nil, reflectChanged, `>=removed | <=kept`},
		{"replaced", `probe77<quote>last`, page(`probe77_quote_last`), nil, reflectChanged, `<=replaced by _ | >=replaced by _`},
		{"replaced by a word", `probe77<quote>last`, page(`probe77 filtered quote>last`), nil, reflectChanged, `<=replaced by space text space | >=kept`},
		{"replaced by much", `probe77<quote`, page(`probe77_-_-_quote`), nil, reflectChanged, `<=replaced by _ - _ ...`},
		{"only the first of two replaced", `probe77<"quote`, page(`probe77_"quote`), nil, reflectChanged, `<=replaced by _ | "=kept`},
		{"first of two removed", `probe77<"quote`, page(`probe77&quot;quote`), nil, reflectChanged, `<=removed | "=entity (&quot;)`},
		{"two results of one character", `probe77'mid'last`, page(`probe77\'mid'last`), nil, reflectChanged, `'=backslash, kept`},
		{"tag stripped", `probe77<script>alert(1)</script>tail`, page(`probe77alert(1)tail`), nil, reflectChanged, `<=removed | >=removed | /=removed | (=kept | )=kept`},
		{"upper case", `probe77<quote`, page(`PROBE77<QUOTE`), nil, reflectChanged, `letters=upper case | <=kept`},
		{"lower case", `PROBE77<QUOTE`, page(`probe77<quote`), nil, reflectChanged, `letters=lower case | <=kept`},
		{"mixed case", `proBE77<quote`, page(`Probe77<Quote`), nil, reflectChanged, `letters=other case | <=kept`},
		{"cut in a word", `probe77<quotation>last`, page(`probe77<quot`), nil, reflectChanged, `end of the value=cut at 12 | <=kept`},
		{"cut before a word", `probe77<quotation>last`, page(`probe77&lt;`), nil, reflectUnknown, ""},
		{"cut after an encoded character", `probe77 first<quotation`, page(`probe77 first&lt;`), nil, reflectChanged, `end of the value=cut at 14 | <=entity (&lt;) | space=kept`},
		{"in front of the first word", `"><probe77<quote`, page(`&quot;&gt;&lt;probe77&lt;quote`), nil, reflectChanged, `"=entity (&quot;) | >=entity (&gt;) | <=entity (&lt;)`},
		{"behind the last word", `probe77<quote">`, page(`probe77<quote&quot;&gt;`), nil, reflectChanged, `"=entity (&quot;) | >=entity (&gt;) | <=kept`},
		{"quotes of the page", `"probe77<quote"`, `<input value="probe77&lt;quote">`, nil, reflectChanged, `"=unclear | <=entity (&lt;)`},
		{"one quote inside those of the page", `"probe77<quote`, `<input value="probe77&lt;quote">`, nil, reflectChanged, `"=removed | <=entity (&lt;)`},
		{"one quote that breaks out of them", `"probe77<quote`, `<input value=""probe77&lt;quote">`, nil, reflectChanged, `<=entity (&lt;) | "=kept`},
		{"one quote at the end", `probe77<quote'`, `<input value='probe77&lt;quote'>`, nil, reflectChanged, `<=entity (&lt;) | '=removed`},
		{"a quote without another one", `"probe77<quote`, page(`"probe77&lt;quote`), nil, reflectChanged, `<=entity (&lt;) | "=kept`},
		{"own quotes in quotes of the page", `"probe77<quote"`, `<input value=""probe77&lt;quote"">`, nil, reflectChanged, `"=unclear | <=entity (&lt;)`},
		{"quotes of the value in quotes of the page", `"probe77"`, `<input value="&quot;probe77&quot;">`, nil, reflectChanged, `"=entity (&quot;)`},
		{"the normal page has the word", `probe77<quote`, page(`probe77 quote`), text(page(`probe77 quote`)), reflectUnknown, ""},
		{"a new place beside the normal one", `probe77<quote`, page(`probe77 quote`) + page(`probe77&lt;quote`), text(page(`probe77 quote`)), reflectChanged, `<=entity (&lt;)`},
		{"the best place counts", `probe77<quote>last`, page(`probe77 other`) + page(`probe77&lt;quote&gt;last`), nil, reflectChanged, `<=entity (&lt;) | >=entity (&gt;)`},
		{"short words around", `probe77<b>x`, page(`probe77&lt;b&gt;x`), nil, reflectChanged, `<=entity (&lt;) | >=entity (&gt;)`},
		{"one word of many by chance", `probe77 union select password from users`, page(`Please select a page`), nil, reflectUnknown, ""},
		{"one word of many in another place", `probe77 union select password from users`, page(`Change your password`), text(page("nothing")), reflectUnknown, ""},
		{"one long word of two", `probe77abcdef<b`, page(`probe77abcdef!`), nil, reflectUnknown, ""},
		{"one long word of two in a new place", `probe77abcdef<b`, page(`probe77abcdef&lt;`), text(page("nothing")), reflectChanged, `end of the value=cut at 14 | <=entity (&lt;)`},
		{"a short word alone", `<abcd>`, page(`&lt;abcd&gt;`), nil, reflectUnknown, ""},
		{"a short word alone in a new place", `<abcd>`, page(`&lt;abcd&gt;`), text(page("nothing")), reflectChanged, `<=entity (&lt;) | >=entity (&gt;)`},
		{"a better place behind a good one", `probe77<quote>last`, page(`probe77 quote`) + page(`probe77&lt;quote&gt;last`), nil, reflectChanged, `<=entity (&lt;) | >=entity (&gt;)`},
		{"a worse place behind a good one", `probe77<quote>last`, page(`probe77&lt;quote&gt;last`) + page(`probe77 quote`), nil, reflectChanged, `<=entity (&lt;) | >=entity (&gt;)`},
		{"text and link", `probe77"<img src=x>`, `<a href="/s?q=probe77%22%3Cimg%20src%3Dx%3E">probe77&quot;<img src=x></a>`, nil, reflectChanged,
			`"=percent, entity (&quot;) | <=percent, kept | space=percent, kept | ==percent, kept | >=percent, kept`},
		{"text and attribute", `probe77"onx<b`, `<p>probe77&quot;onx&lt;b</p><input value="probe77"onx&lt;b">`, nil, reflectChanged, `"=entity (&quot;), kept | <=entity (&lt;)`},
		{"entities that the page decodes", `probe77&lt;img src=x&gt;`, page(`probe77<img src=x>`), text(page("nothing")), reflectRaw, ""},
		{"escapes that the page decodes", `probe77\` + `u003cimg%u003e`, page(`probe77<img>`), nil, reflectRaw, ""},
		{"percent signs that the page decodes", `probe77%3Cimg%3E`, page(`probe77<img>`), nil, reflectRaw, ""},
		{"decoded on the normal page too", `probe77%3Cimg`, page(`probe77<img`), text(page(`probe77<img`)), reflectNone, ""},
		{"a percent sign that encodes nothing", `probe77%<quote`, page(`probe77%&lt;quote`), nil, reflectChanged, `<=entity (&lt;) | %=kept`},
		{"the first word is gone", `first11<second22>third33`, page(`second22&gt;third33`), nil, reflectChanged, `<=removed | >=entity (&gt;)`},
		{"the start of a long word", `probe77777777<quote`, page(`probe777`), nil, reflectUnknown, ""},
		{"a word that is not one of the first", `aaaa1<bbbb2<cccc3<dddd4<eeee5<ffff6<gggg7<hhhh8<iiii9<jjjj0`, page(`iiii9&lt;jjjj0`), nil, reflectUnknown, ""},
		{"a word far behind", `probe77<quote`, page(`probe77` + strings.Repeat(" ", 99) + `quote`), nil, reflectUnknown, ""},
		{"only a space in front of the character", `probe77<quote`, page(`probe77 <quote`), nil, reflectUnknown, ""},
		{"two quotes that both survive", `probe77''quote<last`, page(`probe77''quote&lt;last`), nil, reflectChanged, `<=entity (&lt;) | '=kept`},
		{"an ampersand in front of an entity", `probe77&<quote`, page(`probe77&lt;quote`), nil, reflectChanged, `&=removed | <=entity (&lt;)`},
		{"cut behind a word that the page closes", `probe77>first<quotation`, `<p>probe77&gt;first</p>`, nil, reflectChanged, `end of the value=cut at 13 | >=entity (&gt;)`},
		{"cut in a long page", `probe77<quotation>last`, page(`probe77<quot` + strings.Repeat(" .", 4000)), nil, reflectChanged, `end of the value=cut at 12 | <=kept`},
		{"control and other characters", "probe77\x00mid\xc3\xa9end\x7f\xfftail", page("probe77midendtail"), nil, reflectChanged, `NUL=removed | U+00E9=removed | U+007F=removed | byte FF=removed`},
	} {
		rows, got := reflectedChars(tc.sent, tc.answer, tc.normal)
		if got != tc.want || tc.rows != "" && rowsText(rows) != tc.rows || (got == reflectChanged) != (len(rows) > 0) {
			t.Errorf("%s: %v %s\nwant %v %s", tc.name, got, rowsText(rows), tc.want, tc.rows)
		}
	}
}

// A known change of the characters is applied to random values and has to come
// back as such.
func TestReflectedCharsFindsKnownChanges(t *testing.T) {
	t.Parallel()
	changes := map[string]struct {
		result func(c string) string
		apply  func(c string) string
	}{
		"entity":    {func(c string) string { return fmt.Sprintf("entity (&#%d;)", c[0]) }, func(c string) string { return fmt.Sprintf("&#%d;", c[0]) }},
		"percent":   {func(string) string { return "percent" }, func(c string) string { return fmt.Sprintf("%%%02X", c[0]) }},
		"backslash": {func(string) string { return "backslash" }, func(c string) string { return `\` + c }},
		"removed":   {func(string) string { return "removed" }, func(string) string { return "" }},
		"twice":     {func(string) string { return "double-encoded" }, func(c string) string { return url.QueryEscape(url.QueryEscape(c)) }},
	}
	// A backslash or a percent sign as a character would be part of an encoding.
	const special = "<>\"';(){}=`[]|,"
	rng := rand.New(rand.NewSource(7))
	words := []string{"alpha71", "bravo82", "delta93", "gamma64", "omega55"}
	for name, change := range changes {
		for range 300 {
			hit := string(special[rng.Intn(len(special))])
			var sent, answer strings.Builder
			for i, w := range words {
				if i > 0 {
					c := string(special[rng.Intn(len(special))])
					if i == 2 {
						c = hit
					}
					sent.WriteString(c)
					if c == hit {
						answer.WriteString(change.apply(c))
					} else {
						answer.WriteString(c)
					}
				}
				sent.WriteString(w)
				answer.WriteString(w)
			}
			rows, state := reflectedChars(sent.String(), "<p>"+answer.String()+"</p>", nil)
			ok := state == reflectChanged
			for _, r := range rows {
				want := charKept
				if r.Char == hit {
					want = change.result(hit)
				}
				ok = ok && r.Result == want
			}
			if !ok || !slices.ContainsFunc(rows, func(r charTransform) bool { return r.Char == hit }) {
				t.Fatalf("%s of %q in %q -> %q: %v %s", name, hit, sent.String(), answer.String(), state, rowsText(rows))
			}
		}
	}
}

func TestReflectedCharsTakesAnyBytes(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(11))
	pieces := []string{"word1", "word22", "<", ">", "\"", "'", "\\", "&lt;", "&amp;lt;", "%3C", "%", "\x00", "\xff", "\xc3\xa9", "\xe2\x82", " ", "\r\n", "+", "A", ""}
	random := func(n int) string {
		var b strings.Builder
		for range rng.Intn(n) {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		return b.String()
	}
	for range 20000 {
		sent, answer := random(12), random(40)
		rows, state := reflectedChars(sent, answer, nil)
		if len(rows) > charRowsMax || (state == reflectChanged) != (len(rows) > 0) {
			t.Fatalf("%q in %q: %v %s", sent, answer, state, rowsText(rows))
		}
		for _, r := range rows {
			for _, c := range r.Char + r.Result {
				if c > 0x7e || c < ' ' {
					t.Fatalf("a row that is not printable ASCII: %q", r)
				}
			}
		}
	}
}

func TestReflectedCharsIsBounded(t *testing.T) {
	var sent, answer strings.Builder
	sent.WriteString("start77")
	answer.WriteString("start77")
	for c := rune(0x100); c < 0x140; c++ {
		sent.WriteString(string(c) + "word")
		answer.WriteString("word")
	}
	if rows, state := reflectedChars(sent.String(), answer.String(), nil); state != reflectChanged || len(rows) != charRowsMax {
		t.Fatalf("%v, %d rows", state, len(rows))
	}
	// Beyond the compared part nothing is said, and no cut is claimed.
	long := "start77<quote" + strings.Repeat("a1<", 3000)
	rows, state := reflectedChars(long, strings.ReplaceAll(long, "<", "&lt;"), nil)
	if state != reflectChanged || rowsText(rows) != "<=entity (&lt;)" {
		t.Fatalf("%v %s", state, rowsText(rows))
	}
	// Neither is anything beyond the part of the answer that is read.
	quotes := strings.Repeat("'", 3000)
	if rows, state := reflectedChars("start77<"+quotes+"quote>last", "start77&lt;"+strings.Repeat("&#39;", 3000)+"quote&gt;last", nil); state != reflectUnknown {
		t.Fatalf("%v %s", state, rowsText(rows))
	}
	if rows, _ := reflectedChars("start77<quote"+quotes+quotes+">", "start77&lt;quote", nil); rowsText(rows) != "'=removed | <=entity (&lt;)" && rowsText(rows) != "<=entity (&lt;) | '=removed" {
		t.Fatalf("beyond the compared part: %s", rowsText(rows))
	}
	start := time.Now()
	hostile := strings.Repeat("start77<", 1<<17) // 1 MiB of near hits
	reflectedChars("start77"+strings.Repeat("<\"start77", 500)+"!", hostile, nil)
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("took %s", took)
	}
	if !utf8.ValidString(charName("\xff")) {
		t.Fatal("a name that is no text")
	}
}
