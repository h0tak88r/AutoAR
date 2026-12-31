package codegraph

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/sourceintel"
)

// The lists of patterns of a SliceQuery.
const (
	taintSources = iota
	taintSinks
	taintSanitizers
	taintRoles
)

var taintRoleNames = [taintRoles]string{"sources", "sinks", "sanitizers"}

// taintPattern is a name, as its tokens, or a regular expression.
type taintPattern struct {
	text  string // as it was given
	words []taintWord
	need  string // the longest name in it: a file without it has no place
	re    *regexp.Regexp
	size  int // instructions of re: each byte of a text can cost as many
}

type taintWord struct {
	kind byte // of the token
	text string
}

// taintHit is a place of a pattern: the tokens from from to in front of to.
type taintHit struct {
	from, to int32
	pattern  int
	kind     string // of a sink, when sourceintel knows it
	line     bool   // sourceintel only tells the line: the statement is the sink
}

func newTaintPatterns(role string, texts []string) ([]taintPattern, error) {
	if len(texts) > maxTaintPatterns {
		return nil, fmt.Errorf("%s: %d patterns, at most %d are allowed", role, len(texts), maxTaintPatterns)
	}
	var out []taintPattern
	for _, text := range texts {
		if len(text) > maxTaintPatternBytes {
			return nil, fmt.Errorf("%s: a pattern has %d bytes, at most %d are allowed", role, len(text), maxTaintPatternBytes)
		}
		p := taintPattern{text: text}
		if expr, ok := strings.CutPrefix(strings.TrimSpace(text), "re:"); ok {
			if strings.TrimSpace(expr) == "" {
				return nil, fmt.Errorf("%s: %q is empty", role, text)
			}
			expr = "(?s:" + expr + ")" // a statement can go over several lines
			re, err := regexp.Compile(expr)
			if err != nil {
				return nil, fmt.Errorf("%s: %q is no regular expression of Go: %w", role, text, err)
			}
			if re.MatchString("") {
				return nil, fmt.Errorf("%s: %q fits everywhere: say what has to stand there", role, text)
			}
			p.re = re
			if tree, err := syntax.Parse(expr, syntax.Perl); err == nil {
				if prog, err := syntax.Compile(tree.Simplify()); err == nil {
					p.size = len(prog.Inst)
				}
			}
			out = append(out, p)
			continue
		}
		if strings.ContainsAny(text, "\"'`") {
			return nil, fmt.Errorf("%s: %q has a quote in it: give the name alone, or a regular expression with re: in front", role, text)
		}
		src := strings.ReplaceAll(text, "->", ".")
		x := lex("ruby", src, func() bool { return false }) // the one with the most kinds of names
		for _, t := range x.t {
			w := taintWord{t.kind, src[t.start:t.end]}
			if w.kind == tokWord && len(w.text) > len(p.need) {
				p.need = w.text
			}
			p.words = append(p.words, w)
		}
		if n := len(p.words); n > 2 && p.words[n-1].kind == ')' && p.words[n-2].kind == '(' {
			p.words = p.words[:n-2]
		} else if n > 1 && p.words[n-1].kind == '(' {
			p.words = p.words[:n-1]
		}
		if p.need == "" {
			return nil, fmt.Errorf("%s: %q holds no name", role, text)
		}
		out = append(out, p)
	}
	return out, nil
}

// at reports whether the pattern stands at a token.
func (p *taintPattern) at(tf *taintFile, i int) bool {
	if i+len(p.words) > len(tf.t) {
		return false
	}
	for n, w := range p.words {
		t := &tf.t[i+n]
		if t.kind != w.kind {
			return false
		}
		switch w.kind {
		case tokWord:
			got := tf.src[t.start:t.end]
			if got == w.text {
				continue
			}
			switch tf.f.Lang { // $x, @x and \a\b are x and b too
			case "php":
				got = strings.TrimPrefix(got[strings.LastIndexByte(got, '\\')+1:], "$")
			case "ruby":
				got = strings.TrimLeft(got, "$@")
			}
			if got != w.text {
				return false
			}
		case tokMember, tokScope:
		default:
			if tf.src[t.start:t.end] != w.text {
				return false
			}
		}
	}
	return true
}

// findPlaces looks for the patterns in all files. It returns how many places each has.
func (sl *taintSlicer) findPlaces(patterns [taintRoles][]taintPattern, under string) (places [taintRoles][]int, err error) {
	regular := false
	for role := range patterns {
		places[role] = make([]int, max(len(patterns[role]), 1))
		for _, p := range patterns[role] {
			regular = regular || p.re != nil
		}
	}
	found := make([]*taintSlicer, len(sl.ix.Files)) // each file is read on its own
	searched := make([]int, len(sl.ix.Files))
	// The files are begun in their order, and one that was begun is read to its end: below,
	// a limit is reached in the same file each time.
	var allPlaces, allSearched atomic.Int64
	parallel(len(sl.ix.Files), func(i int) {
		if sl.ctx.Err() != nil || allPlaces.Load() > maxTaintPlaces || allSearched.Load() > maxTaintSearch {
			return
		}
		f := sl.ix.Files[i]
		var use [taintRoles]bool
		for role := range patterns {
			use[role] = role != taintSources || strings.HasPrefix(f.Path, under) && (!f.Test || isTestPath(under))
		}
		knows := len(patterns[taintSinks]) == 0 && len(f.Scan.Sinks) > 0
		if !regular && !knows && !taintNeeds(f, patterns, use) {
			return
		}
		own := &taintSlicer{ix: sl.ix, ctx: sl.ctx, units: map[int]*taintUnit{}, notes: map[string]bool{}, files: map[string]*taintFile{}}
		hits := 0
		own.try(func() {
			tf := newTaintFile(sl.ix, f)
			own.files[f.Path] = tf
			tf.search(own, patterns, use)
			hits = len(tf.hits[0]) + len(tf.hits[1]) + len(tf.hits[2])
		})
		allPlaces.Add(int64(hits))
		allSearched.Add(int64(own.searched))
		if searched[i] = own.searched; hits > 0 || own.partial != "" || len(own.notes)+len(own.long) > 0 {
			found[i] = own
		}
	})
	if sl.ctx.Err() != nil {
		sl.partial = "time: stopped before all files were searched"
		return places, nil
	}
	total := 0
	for i, own := range found {
		if sl.searched += searched[i]; sl.searched > maxTaintSearch {
			sl.partial = "work limit: stopped before all files were searched"
			return places, nil
		}
		if own == nil {
			continue
		}
		if own.partial != "" {
			sl.partial = own.partial
			continue
		}
		maps.Copy(sl.files, own.files)
		maps.Copy(sl.units, own.units)
		maps.Copy(sl.notes, own.notes)
		sl.long = append(sl.long, own.long...)
		for role, hits := range own.files[sl.ix.Files[i].Path].hits {
			for _, h := range hits {
				places[role][h.pattern]++
			}
			total += len(hits)
		}
		if total > maxTaintPlaces {
			return places, taintTooMany(patterns, places)
		}
	}
	return places, nil
}

// taintTooMany names the pattern that has the most places.
func taintTooMany(patterns [taintRoles][]taintPattern, places [taintRoles][]int) error {
	role, most := 0, 0
	for r := range places {
		for n := range places[r] {
			if places[r][n] > places[role][most] {
				role, most = r, n
			}
		}
	}
	text := taintKnownSinks
	if len(patterns[role]) > 0 {
		text = clip(patterns[role][most].text, 80)
	}
	return fmt.Errorf("%s: the patterns have more than %d places, most of them %q: give a narrower one", taintRoleNames[role], maxTaintPlaces, text)
}

// taintNeeds reports whether a file can have a place of a plain pattern.
func taintNeeds(f *FileInfo, patterns [taintRoles][]taintPattern, use [taintRoles]bool) bool {
	for role := range patterns {
		for _, p := range patterns[role] {
			if use[role] && strings.Contains(f.Masked, p.need) {
				return true
			}
		}
	}
	return false
}

// search fills the hits of a file. A name counts where a statement has it: not in the
// head of a function, nor in an import.
func (tf *taintFile) search(sl *taintSlicer, patterns [taintRoles][]taintPattern, use [taintRoles]bool) {
	units := tf.outerUnits(sl)
	in := make([]bool, len(tf.t)) // a statement has the token
	for _, u := range units {
		for i := range u.stmts {
			for _, n := range u.stmts[i].toks {
				in[n] = true
			}
		}
	}
	total := 0
	for role := range patterns {
		if !use[role] {
			continue
		}
		var hits []taintHit
		for n, p := range patterns[role] {
			if total+len(hits) > maxTaintPlaces || sl.partial != "" {
				break
			}
			if p.re != nil {
				for _, u := range units {
					hits = append(hits, u.search(sl, &p, n, maxTaintPlaces+1-total-len(hits))...)
				}
				continue
			}
			if !strings.Contains(tf.src, p.need) {
				continue
			}
			for i := range tf.t {
				if in[i] && p.at(tf, i) && !taintDefines[tf.word(i-1)] {
					hits = append(hits, taintHit{from: int32(i), to: int32(i + len(p.words)), pattern: n})
				}
			}
		}
		if role == taintSinks {
			if len(patterns[role]) == 0 {
				hits = tf.knownSinks(units)
			}
			kinds := map[int]string{}
			for _, s := range tf.f.Scan.Sinks {
				if s.Kind != sourceintel.SinkHardcodedSecret && kinds[s.Line] == "" {
					kinds[s.Line] = s.Kind
				}
			}
			for i := range hits {
				if hits[i].kind == "" {
					hits[i].kind = kinds[tf.f.line(int(tf.t[hits[i].from].start))]
				}
			}
		}
		slices.SortStableFunc(hits, func(a, b taintHit) int {
			return cmp.Or(cmp.Compare(a.from, b.from), strings.Compare(a.kind, b.kind), cmp.Compare(a.pattern, b.pattern), cmp.Compare(a.to, b.to))
		})
		tf.hits[role] = hits
		total += len(hits)
	}
}

// taintDefines are words in front of the name of a function that is declared.
var taintDefines = words("func function def fn")

// knownSinks turns the sinks that sourceintel found into statements.
func (tf *taintFile) knownSinks(units []*taintUnit) []taintHit {
	var hits []taintHit
	sinks := slices.Clone(tf.f.Scan.Sinks) // they are sorted by their kind
	slices.SortStableFunc(sinks, func(a, b sourceintel.SourceSink) int { return a.Line - b.Line })
	for _, u := range units {
		for i := range u.stmts {
			s := &u.stmts[i]
			if len(s.toks) == 0 {
				continue
			}
			first, last := tf.f.line(int(tf.t[s.toks[0]].start)), tf.f.line(int(tf.t[s.toks[len(s.toks)-1]].start))
			n, _ := slices.BinarySearchFunc(sinks, first, func(s sourceintel.SourceSink, line int) int { return s.Line - line })
			for ; n < len(sinks) && sinks[n].Line <= last; n++ {
				known := sinks[n]
				if known.Kind == sourceintel.SinkHardcodedSecret {
					continue
				}
				// A statement can go around others: it has the line only with a token on it.
				at := slices.IndexFunc(s.toks, func(t int32) bool { return tf.f.line(int(tf.t[t].start)) == known.Line })
				if at >= 0 {
					hits = append(hits, taintHit{from: s.toks[at], to: s.toks[at] + 1, kind: known.Kind, line: true})
				}
			}
		}
	}
	return hits
}

// A text that a regular expression gets at once is a piece of a long statement when it
// has more than maxTaintText bytes, or needs more than maxTaintMatch steps.
const (
	maxTaintText  = 1 << 16
	maxTaintMatch = 10000000
)

// search returns up to left places of a regular expression in the statements of a unit.
// What only the text of a string holds is no place, though a match can go on into a string.
func (u *taintUnit) search(sl *taintSlicer, p *taintPattern, pattern, left int) []taintHit {
	tf := u.file
	if tf.strings == "" {
		tf.strings = sourceintel.Mask(tf.f.Lang, tf.f.Content, false)
	}
	longest := max(min(maxTaintText, maxTaintMatch/max(p.size, 1)), 2)
	var hits []taintHit
	for i := range u.stmts {
		toks := u.stmts[i].toks
		// behind returns the first token at an offset, or behind it.
		behind := func(first, offset int) int {
			n, _ := slices.BinarySearchFunc(toks[first:], int32(offset), func(t, at int32) int { return cmp.Compare(tf.t[t].start, at) })
			return first + n
		}
		end := 0
		for start := 0; start < len(toks); {
			if start >= end { // each piece between the blocks that are cut out
				for end = start + 1; end < len(toks) && toks[end] == toks[end-1]+1; {
					end++
				}
			}
			from, to := int(tf.t[toks[start]].start), int(tf.t[toks[end-1]].end)
			next := end
			if to-from > longest {
				sl.note("in a long statement only the short matches of a re: pattern are found")
				next = min(next, behind(start+1, from+longest/2)) // the pieces overlap
				to = from + longest
			}
			// Each match can cost as much as the whole text.
			cost := (to - from) * p.size
			most := max(4*maxTaintMatch/max(cost, 1), 8)
			found := p.re.FindAllStringIndex(tf.strings[from:to], most)
			sl.searched += cost>>10 + 1
			if sl.late() {
				return nil
			}
			if len(found) == most { // there can be more behind the last one
				next = min(next, behind(start+1, from+found[most-1][1]))
			}
			for _, m := range found {
				a, b := from+m[0], from+m[1]
				for a < b && tf.src[a] <= ' ' && tf.f.Content[a] <= ' ' {
					a++
				}
				if a == b || tf.src[a] != tf.f.Content[a] || next < end && a >= int(tf.t[toks[next]].start) {
					continue
				}
				first, _ := slices.BinarySearchFunc(tf.t, int32(a), func(t token, at int32) int { return cmp.Compare(t.end, at+1) })
				last, _ := slices.BinarySearchFunc(tf.t, int32(b), func(t token, at int32) int { return cmp.Compare(t.start, at) })
				h := taintHit{from: int32(first), to: int32(last), pattern: pattern}
				if first < last && (len(hits) == 0 || hits[len(hits)-1] != h) { // a name is one place, however often it matches
					if hits = append(hits, h); len(hits) >= left {
						return hits
					}
				}
			}
			start = next
		}
	}
	return hits
}
