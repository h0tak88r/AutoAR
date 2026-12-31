package sourceintel

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

var maskedLanguages = []string{"go", "python", "javascript", "typescript", "java", "php", "c", "cpp", "rust", "csharp", "ruby"}

func TestMask(t *testing.T) {
	const same = "\x00" // as the source
	for _, tc := range []struct{ langs, src, text, comments string }{
		{"go", "a := `x\\` + \"b\\\"c\" // d", "a := `  ` + \"    \"     ", "a := `x\\` + \"b\\\"c\"     "},
		{"go", "r := '\"' /* e\r\n\tf */ + '\\''", "r := ' '     \r\n      + '  '", "r := '\"'     \r\n      + '\\''"},
		{"go", "a(\"b\nc(`d\ne`, 'f\ng()", "a(\" \nc(` \n `, ' \ng()", same},
		{"go java c cpp javascript csharp", "a(\"b \u00e9\t\")", "a(\"     \")", same},
		{"go java c cpp javascript csharp rust php", "/* a", "    ", "    "},

		{"python", `x = rb'a\'b' # c`, `x = rb'    '    `, `x = rb'a\'b'    `},
		{"python", `f"{a['k']:>{w}} {{no}} {b!r} {c != d} t"`, `f" a[' ']   w           b     c != d   "`, same},
		{"python", `Rf'\{d}' "{e}" b"{e}" if"{e}" fr"{e}"`, `Rf'  d ' "   " b"   " if"   " fr" e "`, same},
		{"python", "z = '''q\n# \"no\"\n''' + F\"\"\"{\n a[1:2]}\n\"\"\"", "z = ''' \n      \n''' + F\"\"\" \n a[1:2] \n\"\"\"", same},
		{"python", "'a\nb = 1\n'a\\\nb'\nf\"{c\nd = '}'", "' \nb = 1\n'  \n '\nf\" c\nd = ' '", same},

		{"javascript typescript", "r = /[/\"]\\/'/g.test(x) // y", "r = /       /g.test(x)     ", "r = /[/\"]\\/'/g.test(x)     "},
		{"javascript", "a = b / c / d; e(f) / g / h; i[0] / '/'; 2 / 3 / 4", "a = b / c / d; e(f) / g / h; i[0] / ' '; 2 / 3 / 4", same},
		{"javascript", "return /'/; case /'/: [/'/, !/'/]; {}/'/; x => /'/; $/2/'a'", "return / /; case / /: [/ /, !/ /]; {}/ /; x => / /; $/2/' '", same},
		{"javascript", "<b a={c}/>; <i>{d} / {e}</i>; i++ / 2 / 3", "<b a={c}/>; <i>{d} / {e}</i>; i++ / 2 / 3", same},
		{"javascript", "`a${ {b: `c${d}e`} } f{g}\n${h /* } */}`", "`    {b: `   d  `}       \n  h         `", "`a${ {b: `c${d}e`} } f{g}\n${h        }`"},
		{"javascript", "#!/usr/bin/env node '\na", "                     \na", "                     \na"},
		{"javascript", "a = /b\nc('d')", "a = / \nc(' ')", same},

		{"java", "s = \"\"\"\n a \"b\" \\\"\"\"\n c\"\"\"; d();", "s = \"\"\"\n           \n  \"\"\"; d();", same},
		{"java go", "s = \"${a} {b} #{c}\";", "s = \"             \";", same},

		{"php", "<p>it's</p><?php a(); // b ?> 'c\n<?= $d # e\n#[F]\n?><?xml $g ?>", "           <?php a();      ?>   \n<?= $d    \n#[F]\n?>           ", "           <?php a();      ?>   \n<?= $d    \n#[F]\n?>           "},
		{"php", `<?php "x $b->c {$d['e']} ${f} $g[0] $h[$i] \$j $ k $l-> $m[n";`, `<?php "  $b->c  $d[' ']    f  $g[0] $h[$i]         $l   $m  ";`, same},
		{"php", "<?php '$a\n{$b}' . `ls $c`;", "<?php '  \n    ' . `   $c`;", same},
		{"php", "<?php a(<<<EOT\n b $c {$d}\n  EOT . 'e', <<<'N'\n$no\nN);\nf();", "<?php a(<<<EOT\n   $c  $d \n  EOT . ' ', <<<'N'\n   \nN);\nf();", same},
		{"php", "no code 'at all", "               ", "               "},

		{"c cpp", "x = 1'000 + 0xF'F + '\\''; u8\"f\" + L'a'", "x = 1'000 + 0xF'F + '  '; u8\" \" + L' '", same},
		{"c cpp", "s = \"a\\\nb\"; // c \\\r\n d\n*p = 1;", "s = \"  \n \";       \r\n  \n*p = 1;", "s = \"a\\\nb\";       \r\n  \n*p = 1;"},
		{"c cpp python javascript", "a(\"b\\\r\nc\", d)", "a(\"  \r\n \", d)", same},
		{"c cpp", "u8R\"t(a \" )\" b)t\" + R\"(\n)\" + R\"a b(c\" + BAR\"(d\"", "u8R\"t(        )t\" + R\"(\n)\" + R\"     \" + BAR\"  \"", same},

		{"rust", "fn f<'a>(x: &'a str) { 'l: loop {} }", same, same},
		{"rust", "/* a /* b */ c */ 'a' '\\u{1F600}' b'\\'' '\u00e9' 'a", "                  ' ' '         ' b'  ' '  ' 'a", "                  'a' '\\u{1F600}' b'\\'' '\u00e9' 'a"},
		{"rust", "\"m\n{n} {o:?} {{p}} {{{q}}} {r.s} {0} {}\"", "\" \n n   o             q                \"", same},
		{"rust", `r#"a " {b}"# br##"c"# "## r"d\" r#type cr#"e"#`, `r#"     b "# br##"    "## r"  " r#type cr#" "#`, same},

		{"csharp", `a = @"c:\" + @"q""r" + "s\"t"`, `a = @"   " + @"    " + "    "`, same},
		{"csharp", `$"{x:N2} {{y}} {(z ? "1" : "2")} {!w}" + "{v}"`, `$" x            (z ? " " : " ")   !w " + "   "`, same},
		{"csharp", "$@\"\\{e}\"\"\n\" + @$\"{f}\"", "$@\"  e   \n\" + @$\" f \"", same},
		{"csharp", `"""a " ""b""" + $"""{c}""" + $$"""{d} {{e:X}} {{{f}}}""" + """"g"""h""""`, `"""       """ + $""" c """ + $$"""      e        f   """ + """"     """"`, same},
		{"csharp", "  #region don't\na(); #\n'\\u0041' '\"' <p>it's @x</p> @* no\n *@ b", "               \na(); #\n'      ' ' ' <p>it's @x</p>      \n    b", "               \na(); #\n'\\u0041' '\"' <p>it's @x</p>      \n    b"},

		{"ruby", "=begin\nx\n=end y\na\n =begin\n__END__ + 1\n__END__\nb'", "      \n \n      \na\n =begin\n__END__ + 1\n       \n  ", "      \n \n      \na\n =begin\n__END__ + 1\n       \n  "},
		{"ruby", "a = b / c / d; e /f#{g}'/i; h =~ /'/; (i) / j; k /2 / 3", "a = b / c / d; e /   g  /i; h =~ / /; (i) / j; k /  / 3", same},
		{"ruby", "a(b)\n%w[c' d]\nn/2; o/3'", "a(b)\n%w[    ]\nn/2; o/3'", same},
		{"ruby", "a = /\n b' # c\n/x; d", "a = /\n       \n/x; d", same},
		{"ruby", "%w[a [b] c] + %q(d (e)#{f}) + %Q<#{g}> + %(h) + %|i| + %i[j]; k % l; m %(n)", "%w[       ] + %q(         ) + %Q<  g > + %( ) + %| | + %i[ ]; k % l; m %( )", same},
		{"ruby", "[?', ?\\n, ?\u00e9, ?ab]; b ? 'c' : d; $' + $/; e.f? 'g'; :\"h#{i}\" + 'j\n#{k}'", "[? , ?  , ?  , ?ab]; b ? ' ' : d; $' + $/; e.f? ' '; :\"   i \" + ' \n    '", same},
		{"ruby", "a(<<~A, <<-'B', <<C) # d\n e #{f} '\\\n A\n #{no}\n B\n g\nC\nh << i; j <<K\nl()", "a(<<~A, <<-'B', <<C)    \n     f    \n A\n      \n B\n  \nC\nh << i; j <<K\nl()", "a(<<~A, <<-'B', <<C)    \n e #{f} '\\\n A\n #{no}\n B\n g\nC\nh << i; j <<K\nl()"},
		{"ruby", "class A << self\na<<B\nB\n'c'", "class A << self\na<<B\nB\n' '", same},
		{"ruby", "<p>it's <%= a \"b\" # c %> isn't</p><%# d %><%% e %> <% f do -%>", "        <%= a \" \"     %>                           <% f do -%>", "        <%= a \"b\"     %>                           <% f do -%>"},

		{"cobol", "a 'b' // c", same, same},
	} {
		if tc.text == same {
			tc.text = tc.src
		}
		if tc.comments == same {
			tc.comments = tc.src
		}
		for _, lang := range strings.Fields(tc.langs) {
			if got := Mask(lang, tc.src, true); got != tc.text {
				t.Errorf("%s without text:\n%q\nof\n%q, want\n%q", lang, got, tc.src, tc.text)
			}
			if got := Mask(lang, tc.src, false); got != tc.comments {
				t.Errorf("%s without comments:\n%q\nof\n%q, want\n%q", lang, got, tc.src, tc.comments)
			}
		}
	}
}

func TestMaskDepth(t *testing.T) {
	for depth, seen := range map[int]bool{maxMaskDepth: true, maxMaskDepth + 1: false} {
		src := strings.Repeat("`${", depth) + "a" + strings.Repeat("}`", depth) + ";b"
		if got := Mask("javascript", src, true); strings.Contains(got, "a") != seen || !strings.HasSuffix(got, ";b") {
			t.Errorf("%d deep: %q", depth, got)
		}
	}
}

var maskTokens = strings.Split("\" ' ` \"\"\" ''' \\ / // /* */ # { } {{ }} ( ) [ ] < > << : ! ? % $ @ = a 1 f R r A \u00e9 \xff f\" $\" @\" $$\"\"\" ${ #{ {$ $a R\"x( )x\" r#\" \"# "+
	"<<~A <<'A' <<<A <?php ?> <% %> %w[ %( return =begin =end __END__", " ")

func randomSource(rnd *rand.Rand, tokens []string) string {
	var b strings.Builder
	for range 1 + rnd.IntN(40) {
		b.WriteString(append(tokens, "\n", "\r\n", "\n", " ")[rnd.IntN(len(tokens)+4)])
	}
	return b.String()
}

// Whatever a file holds, nothing moves, and only spaces take the place of something.
func TestMaskOfRandomSource(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 1))
	for range 60_000 / slowdown {
		src := randomSource(rnd, maskTokens)
		for _, lang := range maskedLanguages {
			if lang == "php" {
				src = "<?php " + src
			}
			code, plain := Mask(lang, src, false), Mask(lang, src, true)
			if len(code) != len(src) || len(plain) != len(src) {
				t.Fatalf("%s: %q becomes %q and %q", lang, src, code, plain)
			}
			for i := range len(src) {
				kept := src[i] == '\n' || src[i] == '\r'
				if code[i] != src[i] && (code[i] != ' ' || kept) || plain[i] != code[i] && (plain[i] != ' ' || kept) {
					t.Fatalf("%s: byte %d of %q becomes %q and %q", lang, i, src, code, plain)
				}
			}
		}
	}
}

// Masked again nothing changes, where the text of a literal cannot be what tells that it
// is one. It can in the other languages, with code in a string (it stands there without
// its braces), a regular expression, a character of many bytes, and a heredoc whose end
// is in a comment, and in all of them with a line that a backslash continues.
func TestMaskTwice(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 2))
	for lang, not := range map[string]string{
		"go": "", "java": "", "c": "", "cpp": "", "python": "f", "php": "$ { <<", "csharp": "$ ' @*",
	} {
		var tokens []string
		for _, token := range maskTokens {
			if !strings.ContainsFunc(token, func(r rune) bool { return strings.ContainsRune(strings.ReplaceAll(not, " ", ""), r) }) {
				tokens = append(tokens, token)
			}
		}
		for range 200_000 / slowdown {
			src := randomSource(rnd, tokens)
			if lang == "php" {
				src = "<?php " + src
			}
			if strings.Contains(src, "\\\n") || strings.Contains(src, "\\\r\n") {
				continue
			}
			once := Mask(lang, src, true)
			if twice := Mask(lang, once, true); twice != once {
				t.Fatalf("%s: %q becomes %q and then %q", lang, src, once, twice)
			}
		}
	}
}

// hostileSources are files of this size, by what they are made of.
func hostileSources(size int) map[string]string {
	files := map[string]string{"one line": strings.Repeat("a = b(c) + 'd' ", size/15)}
	for _, unit := range []string{
		`"`, "'", "`", "{", "}", "/*", "/", "/[", "\\", "#", "$", "%(", "%w[", "\n", "a", "a\n", "a 'b\n", "<<~A\n", "<<A,", "<<<A\n", "A\n<<A\n", "`${", "\"#{", "f\"{", "$\"{", "$@\"{", "r#", "r#\"", "R\"a(", "1'",
		"\"\"\"\"\" ", "$$\"\"\"{", "<%", "<%#", "<?", "<?php /", "@*", "int a(", "def a\n", " def a(", "fn a() {\n", "int a() {\n", "a = \"", "@a = b[", "public int a<", "class A {\n", "template", "class a ", "namespace ",
	} {
		files[unit] = strings.Repeat(unit, size/len(unit))
	}
	files["long and short quotes"] = "\"\"\"" + strings.Repeat(`"`, size/2) + " " + strings.Repeat(`"`, size/2-1)
	return files
}

func TestMaskTakesLinearTime(t *testing.T) {
	for name, src := range hostileSources(hostileSize) {
		for _, lang := range maskedLanguages {
			if lang == "php" {
				src = "<?php " + src
			}
			start := time.Now()
			Mask(lang, src, true)
			if took := time.Since(start); took > time.Second {
				t.Errorf("%s of %q took %v", lang, name, took)
			}
		}
	}
}

func BenchmarkMask(b *testing.B) {
	for _, lang := range maskedLanguages {
		b.Run(lang, func(b *testing.B) {
			worst := time.Duration(0)
			slow := ""
			files := hostileSources(500 << 10)
			for b.Loop() {
				for name, src := range files {
					if lang == "php" {
						src = "<?php " + src
					}
					start := time.Now()
					Mask(lang, src, true)
					if took := time.Since(start); took > worst {
						worst, slow = took, name
					}
				}
			}
			b.Logf("%v for %q", worst, slow)
			b.ReportMetric(float64(worst.Microseconds())/1000, "worst-ms")
		})
	}
}
