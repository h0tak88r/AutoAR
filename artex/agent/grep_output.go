package agent

import (
	"container/heap"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Count every result, but retain only the requested page. Filename mode
// first needs the newest offset+limit paths, also bounded by a byte budget.
type grepCollector struct {
	offset, limit, total int
	lines                []string
	bytes, maxBytes      int
	truncated            bool
	files                grepFilePage
	fileCount, pathBytes int
	cutoff               grepFileMatch
}

func (c *grepCollector) wants() bool {
	return !c.truncated && c.total >= c.offset && (c.limit == 0 || len(c.lines) < c.limit)
}

func (c *grepCollector) add(line string) {
	keep := c.wants()
	c.total++
	if !keep {
		return
	}
	if c.bytes+len(line)+1 > c.maxBytes {
		c.truncated = true
		if len(c.lines) > 0 {
			return
		}
	}
	c.lines = append(c.lines, line)
	c.bytes += len(line) + 1
}

type grepProgress struct {
	visited, scanned                                    int
	bytesRead, regexWork                                int64
	skippedBinary, skippedDirs                          int
	skippedSymlinks, skippedHardLinks                   int
	skippedLarge, skippedMultiline, changed, incomplete int
	partialDir, budgetHit, matchCapHit, regexBudgetHit  bool
}

type grepFileMatch struct {
	path string
	mod  time.Time
}

func (a grepFileMatch) olderThan(b grepFileMatch) bool {
	if order := a.mod.Compare(b.mod); order != 0 {
		return order < 0
	}
	return a.path > b.path
}

// The oldest path is evicted first. Keep only the prefix needed to form
// this page, with a separate byte bound even for unlimited pages.
type grepFilePage []grepFileMatch

func (p grepFilePage) Len() int           { return len(p) }
func (p grepFilePage) Less(i, j int) bool { return p[i].olderThan(p[j]) }
func (p grepFilePage) Swap(i, j int)      { p[i], p[j] = p[j], p[i] }
func (p *grepFilePage) Push(x any)        { *p = append(*p, x.(grepFileMatch)) }
func (p *grepFilePage) Pop() any {
	i := len(*p) - 1
	x := (*p)[i]
	(*p)[i] = grepFileMatch{}
	*p = (*p)[:i]
	return x
}

func (c *grepCollector) addFile(name string, mtime time.Time, maxBytes int) {
	c.fileCount++
	m := grepFileMatch{path: name, mod: mtime}
	// Never fill the gap left by a newer evicted path with a shorter, older one.
	if c.cutoff.path != "" && !c.cutoff.olderThan(m) {
		return
	}
	m.path = strings.Clone(m.path)
	heap.Push(&c.files, m)
	c.pathBytes += len(name)
	if c.limit > 0 && len(c.files)-c.offset > c.limit {
		c.pathBytes -= len(heap.Pop(&c.files).(grepFileMatch).path)
	}
	for maxBytes > 0 && c.pathBytes > maxBytes {
		c.cutoff = heap.Pop(&c.files).(grepFileMatch)
		c.pathBytes -= len(c.cutoff.path)
	}
}

// Reasons that make continuation unreliable come before ordinary skip counts.
func (s *grepSearch) notices() (string, bool) {
	p := s.progress
	var notes []string
	add := func(when bool, format string, args ...any) {
		if when {
			notes = append(notes, fmt.Sprintf(format, args...))
		}
	}
	add(s.filter.remaining < 0, "glob work budget reached, simplify filters or narrow the path")
	add(s.page.cutoff.path != "", "file path budget reached, narrow the path or glob")
	add(p.partialDir, "partial directory in filesystem order, use a smaller directory or an exact path")
	add(p.budgetHit || p.partialDir, "search budget reached (visited %d entries, scanned %d files, %d MiB), narrow the path", p.visited, p.scanned, p.bytesRead>>20)
	add(p.matchCapHit, "multiline match cap reached, narrow the pattern or path")
	add(p.regexBudgetHit, "regex work budget reached, simplify the pattern or use a literal")
	add(p.changed > 0, "incomplete scan: %d file(s) changed size", p.changed)
	add(p.incomplete > 0, "incomplete scan (%d file or directory errors or depth limit)", p.incomplete)
	canPage := len(notes) == 0
	add(p.skippedHardLinks > 0, "skipped %d hard link(s)", p.skippedHardLinks)
	add(p.skippedSymlinks > 0, "skipped %d symlink(s)", p.skippedSymlinks)
	add(p.skippedDirs > 0, "skipped %d dir(s) by default (.git, node_modules, vendor). Specify a directory path to search it", p.skippedDirs)
	add(p.skippedBinary > 0, "skipped %d binary", p.skippedBinary)
	add(p.skippedLarge > 0, "skipped %d file(s) larger than %d MiB", p.skippedLarge, s.limits.MaxFileSize>>20)
	add(p.skippedMultiline > 0, "skipped %d file(s) larger than %d KiB for multiline search", p.skippedMultiline, s.limits.MaxMultilineFileSize>>10)
	add(s.filter.tooLong > 0, "skipped %d path(s) longer than %d bytes", s.filter.tooLong, globMaxPathLen)
	return strings.Join(notes, "; "), canPage
}

func (s *grepSearch) result() string {
	c := &s.page
	if s.in.OutputMode == "files_with_matches" {
		sort.Sort(sort.Reverse(c.files))
		for _, f := range c.files {
			c.add(f.path)
		}
		c.total = c.fileCount
	}
	notice, canPage := s.notices()
	limit := c.maxBytes
	// Removing a row changes both the offset and the number of remaining rows.
	// Recompute only the paging text, keeping scan notices stable.
	for {
		var parts []string
		more := c.total - c.offset - len(c.lines)
		if canPage && more > 0 && len(c.lines) > 0 {
			parts = append(parts, fmt.Sprintf("%d more result(s) — page with offset=%d", more, c.offset+len(c.lines)))
		}
		if notice != "" {
			parts = append(parts, notice)
		}
		if c.truncated || (!canPage && more > 0) {
			parts = append(parts, "output truncated, narrow the search")
		}
		footer := strings.Join(parts, "; ")
		if footer != "" && limit >= 2048 {
			footer = "... [" + footer + "] ...\n"
		}
		if len(c.lines) == 0 {
			summary := "No entries at this offset"
			if c.total == 0 {
				summary = "No matches found"
				if notice != "" {
					summary = "No matches in scanned files"
				}
			}
			if footer == "" {
				footer = summary
			} else if canPage && len(summary)+1+len(footer) <= limit {
				footer = summary + "\n" + footer
			}
			return strings.ToValidUTF8(footer[:min(limit, len(footer))], "")
		}
		if c.bytes+len(footer) <= limit {
			// An offset counts qualifying rows, which can change across versions.
			// Never displace a result to show this hint.
			files := s.in.OutputMode == "files_with_matches"
			if canPage && (more > 0 || (files && c.offset > 0)) {
				hint := "... [After a version change, restart at 0] ...\n"
				if files {
					hint = "... [Newest first, restart at 0 if files, timestamps or version change] ...\n"
				}
				if footer != "" && !strings.HasSuffix(footer, "\n") {
					hint = "\n" + hint
				}
				if c.bytes+len(footer)+len(hint) <= limit {
					footer += hint
				}
			}
			return strings.Join(c.lines, "\n") + "\n" + footer
		}
		if len(c.lines) == 1 {
			// Never advance past a partial row or display a shortened filename.
			footer = "output truncated, increase display limit"
			if notice != "" {
				footer += "; " + notice
			}
			if room := limit - len(footer) - 4; s.in.OutputMode == "content" && room > 0 {
				line := c.lines[0]
				if len(line) > room {
					line = strings.ToValidUTF8(line[:room], "") + "..."
				}
				return line + "\n" + footer
			}
			return strings.ToValidUTF8(footer[:min(limit, len(footer))], "")
		}
		c.truncated = true
		for len(c.lines) > 1 && c.bytes+len(footer) > limit {
			last := len(c.lines) - 1
			c.bytes -= len(c.lines[last]) + 1
			c.lines = c.lines[:last]
		}
	}
}

type grepLine struct {
	data []byte
	size int
	col  int // byte offset of the first match, -1 when not known
}

// A small ring supplies before-context. Emit overlapping windows only once.
type grepContentEmitter struct {
	shown                     string
	showLines                 bool
	after                     int
	page                      *grepCollector
	ring                      []grepLine
	lastEmitted, pendingAfter int
}

func (e *grepContentEmitter) emitOne(no int, line grepLine, hit bool) {
	if !e.page.wants() {
		e.page.total++
		return
	}
	sep, kind := "-", "context"
	if hit {
		sep, kind = ":", "matching"
	}
	var content string
	if line.size > confinedGrepMaxColumns {
		content = fmt.Sprintf("[Omitted long %s line: %d bytes", kind, line.size)
		if hit && line.col >= 0 {
			content += fmt.Sprintf(", first match at col_offset=%d", line.col)
		}
		content += "]"
	} else {
		content = string(line.data)
	}
	if e.showLines {
		e.page.add(fmt.Sprintf("%s%s%d%s%s", e.shown, sep, no, sep, content))
	} else {
		e.page.add(e.shown + sep + content)
	}
}

func (e *grepContentEmitter) feed(no int, line grepLine, hit bool) {
	before := len(e.ring)
	if hit {
		start := max(no-before, e.lastEmitted+1)
		if (before > 0 || e.after > 0) && e.lastEmitted > 0 && start > e.lastEmitted+1 {
			e.page.add("--")
		}
		for n := start; n < no; n++ {
			e.emitOne(n, e.ring[(n-1)%before], false)
		}
		e.emitOne(no, line, true)
		e.lastEmitted, e.pendingAfter = no, e.after
	} else if e.pendingAfter > 0 {
		e.emitOne(no, line, false)
		e.lastEmitted = no
		e.pendingAfter--
	}
	if before > 0 {
		// The next block overwrites the search buffer. Keep only renderable text.
		slot := &e.ring[(no-1)%before]
		slot.size = line.size
		if line.size <= confinedGrepMaxColumns {
			slot.data = append(slot.data[:0], line.data...)
		}
	}
}
