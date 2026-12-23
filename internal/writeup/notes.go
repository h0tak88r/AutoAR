package writeup

// What a hunt wrote down is already a good part of a report: its agents say what each
// captured request shows, and their Markdown has fixed chapters. FromNotes turns both into
// a Draft, so that there is a report also when no AI answers.

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	made    = regexp.MustCompile(`(?i)\b(?:creat|set[ -]?up|prepar|register|invit)\w*`)
	signIn  = regexp.MustCompile(`(?i)\b(?:logs?|logged|signs?|signed)[ -]?(?:in|up)\b|\blogin\b`)
	tidy    = regexp.MustCompile(`(?i)\b(?:clean(?:s|ed)?[ -]?up|delet|remov|restor|revert)\w*`)
	refused = regexp.MustCompile(`(?i)\b(?:refused|denied|rejected|forbidden|blocked|control)\b`)
	noted   = regexp.MustCompile(`(?m)^[ \t]*(?:\|[ \t]*|[-*][ \t]+)\**((?:#?\d+)(?:[ \t]*(?:,|-|–|to|and)[ \t]*#?\d+)*)\**[ \t]*[|:][ \t]*([^|\n]+)`)
	group   = regexp.MustCompile(`(?i)\b(?:(?:bound |traffic )*(?:evidence|bindings?)(?:[ \t]+(?:ids?|bindings?|nos?\.?|numbers?))?[ \t]*:?[ \t]*)(#?\d+(?:\s*(?:,|;|-|–|—|to|and|&|through)\s*#?\d+)*)`)
	excerpt = regexp.MustCompile(`(?i)\b(excerpt|quote|response|request|body) (from|of|to|in) (\d+)\b`)
	traffic = regexp.MustCompile("`?" + `\b1[5-9]\d{8}-\d{1,9}\b` + "`?")
	bare    = regexp.MustCompile(`[ \t]*\((` + evidenceNumbers + `)\)`)
	inCell  = regexp.MustCompile(`^[ \t]*(` + evidenceNumbers + `)[ \t]*$`)
	refHead = regexp.MustCompile(`(?i)\b(?:source|evidence|requests?|traffic|bindings?|proof|refs?|references?)\b`)
	number  = regexp.MustCompile(`\d+`)
	span    = regexp.MustCompile(`(\d+)\s*(?:-|–|—|to|through)\s*#?(\d+)`)
	chapter = regexp.MustCompile(`(?m)^#{1,3}[ \t]+(.+?)[ \t]*#*[ \t]*$`)
)

// KindOf is the kind of a request by what its hunt called it: baseline, proof,
// verification or supporting.
func KindOf(role, method, note string, status int) string {
	no := status == 401 || status == 403 || status == 404 || (status >= 400 && status < 500 && refused.MatchString(note))
	write := method == "POST" || method == "PUT" || method == "PATCH"
	switch role {
	case "proof":
		return KindExploit
	case "verification":
		if no {
			return KindControl
		}
		return KindReadback
	case "baseline", "supporting":
		if no || status >= 400 {
			return KindControl
		}
		switch {
		case method == "POST" && signIn.MatchString(note):
			return KindLogin
		case write && (role == "baseline" || made.MatchString(note)):
			return KindSetup
		case (write || method == "DELETE") && tidy.MatchString(note):
			return KindCleanup
		}
		if role == "baseline" {
			return KindBefore
		}
	}
	return KindOther
}

// How many requests of a kind a report shows when no AI chose them.
var showMost = map[string]int{KindSetup: 2, KindLogin: 1, KindBefore: 2, KindExploit: 4, KindReadback: 3, KindControl: 4, KindCleanup: 1, KindOther: 0}

// Choose leaves out the repeats when a hunt captured many requests. Nothing is lost: AutoAR
// keeps them all.
func Choose(list []Exchange) []Exchange {
	count := map[string]int{}
	for i := range list {
		count[list[i].Kind]++
		if count[list[i].Kind] > showMost[list[i].Kind] {
			list[i].Skip = true
		}
	}
	if count[KindExploit] == 0 { // nothing is called the proof: show what there is
		for i := range list {
			list[i].Skip = i >= 8
		}
	}
	return list
}

// Describe takes over what a hunt's report says about a request by its evidence id.
func Describe(report string, list []Exchange) {
	at := byRef(list)
	for _, m := range noted.FindAllStringSubmatch(report, -1) {
		for _, n := range numbersOf(m[1]) {
			if i, ok := at["evidence:"+strconv.Itoa(n)]; ok && list[i].Shows == "" {
				list[i].Shows = strings.TrimSpace(m[2])
			}
		}
	}
}

func byRef(list []Exchange) map[string]int {
	at := map[string]int{}
	for i, e := range list {
		for _, ref := range strings.Fields(e.Ref) {
			at[ref] = i
		}
	}
	return at
}

// numbersOf reads "132, 137 and 140-142".
func numbersOf(s string) []int {
	s = span.ReplaceAllStringFunc(s, func(all string) string {
		m := span.FindStringSubmatch(all)
		from, _ := strconv.Atoi(m[1])
		to, _ := strconv.Atoi(m[2])
		if to < from || to-from > 40 {
			return m[1] + "," + m[2]
		}
		var out []string
		for ; from <= to; from++ {
			out = append(out, strconv.Itoa(from))
		}
		return strings.Join(out, ",")
	})
	var out []int
	for _, d := range number.FindAllString(s, -1) {
		n, _ := strconv.Atoi(d)
		out = append(out, n)
	}
	return out
}

// NameRequests puts {{request-1}} where a text names a request by an evidence or traffic
// id. An id that is not among them is left for StripInternal.
func NameRequests(text string, list []Exchange) string {
	at := byRef(list)
	names := func(numbers string) (string, bool) { // false when one of them is no request of this list
		var out []string
		for _, n := range numbersOf(numbers) {
			i, ok := at["evidence:"+strconv.Itoa(n)]
			if !ok {
				return "", false
			}
			if !list[i].Skip {
				out = append(out, "{{request-"+strconv.Itoa(i+1)+"}}")
			}
		}
		return strings.Join(out, ", "), true
	}
	return eachProse(text, func(text string) string { return nameRequests(text, list, at, names) })
}

func nameRequests(text string, list []Exchange, at map[string]int, names func(string) (string, bool)) string {
	text = group.ReplaceAllStringFunc(text, func(all string) string {
		named, _ := names(group.FindStringSubmatch(all)[1])
		return firstOf(named, all)
	})
	// "(267, 268)" alone, and the same in a table's column of sources.
	text = bare.ReplaceAllStringFunc(text, func(all string) string {
		inside := bare.FindStringSubmatch(all)[1]
		if slices.ContainsFunc(list, func(e Exchange) bool { return strconv.Itoa(e.Status) == inside }) {
			return all // "refused (403)"
		}
		named, ok := names(inside)
		if ok && named != "" {
			return " (" + named + ")"
		} else if ok {
			return ""
		}
		return all
	})
	lines, head := strings.Split(text, "\n"), []string(nil)
	for i, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			head = nil
			continue
		}
		cells := strings.Split(line, "|")
		if head == nil {
			head = cells
			continue
		}
		for c := range cells {
			if m := inCell.FindStringSubmatch(cells[c]); m != nil && c < len(head) && refHead.MatchString(head[c]) {
				if named, ok := names(m[1]); ok {
					cells[c] = " " + firstOf(named, "-") + " "
				}
			}
		}
		lines[i] = strings.Join(cells, "|")
	}
	text = strings.Join(lines, "\n")
	text = excerpt.ReplaceAllStringFunc(text, func(all string) string {
		m := excerpt.FindStringSubmatch(all)
		if n, _ := names(m[3]); n != "" {
			return m[1] + " " + m[2] + " " + n
		}
		return all
	})
	return traffic.ReplaceAllStringFunc(text, func(all string) string {
		if i, ok := at["traffic:"+strings.Trim(all, "`")]; ok && !list[i].Skip {
			return "{{request-" + strconv.Itoa(i+1) + "}}"
		}
		return all
	})
}

// FromNotes makes a draft of a hunt's Markdown report. The exchanges must be in the order
// of Order. A chapter it does not know is left out: AutoAR keeps the text itself.
func FromNotes(title, class, severity, summary, report string, list []Exchange) Draft {
	d := Draft{Title: title, Class: class, CWE: CWEOf(class), Severity: severity, Description: summary}
	parts := chapters(NameRequests(report, list))
	pick := func(names ...string) string {
		for _, n := range names {
			for _, p := range parts {
				if strings.HasPrefix(p[0], n) && strings.TrimSpace(p[1]) != "" {
					return strings.TrimSpace(p[1])
				}
			}
		}
		return ""
	}
	d.Description = firstOf(pick("overview", "description", "summary"), summary)
	d.Impact = strings.TrimSpace(pick("impact") + "\n\n" + pick("measured impact"))
	d.StepsText = strings.TrimSpace(pick("reproduction steps", "steps to reproduce", "proof of concept") + "\n\n" + pick("poc"))
	d.StepsText = fillMarks(d.StepsText, list)
	d.Recommendation = pick("remediation", "recommendation", "recommended fix")
	return d
}

var (
	markedHeader = regexp.MustCompile(`(?i)\b(authorization|cookie|x-api-key|api-key|x-auth-token|x-access-token|x-session-token):[ \t]*(?:(?:bearer|basic|token|apikey)[ \t]+)?\[REDACTED\]`)
	command      = regexp.MustCompile(`(?m)^(?:.*\\\r?\n)*.*`)
	assigned     = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)=("[^"\n]*"|'[^'\n]*'|[^\s;]*)`)
	variable     = regexp.MustCompile(`\$(?:\{(\w+)\}|(\w+))`)
	address      = regexp.MustCompile(`https?://[^\s"'\\]+`)
	verb         = regexp.MustCompile(`(?:-X|--request)[ \t=]*['"]?([A-Za-z]+)`)
	hasBody      = regexp.MustCompile(`(?:^|\s)(?:-d|-F|--data\S*|--json|--form\S*)[ \t=]`)
)

// fillMarks puts the session of the captured request where a hunt's commands say
// [REDACTED]. A command that could be of two different sessions stays as it is.
func fillMarks(steps string, list []Exchange) string {
	if !strings.Contains(steps, "[REDACTED]") {
		return steps
	}
	values := map[string]string{}
	for _, m := range assigned.FindAllStringSubmatch(steps, -1) {
		values[m[1]] = strings.Trim(m[2], `"'`)
	}
	expand := func(s string) string {
		for range 4 { // one can be made of another
			s = variable.ReplaceAllStringFunc(s, func(all string) string {
				m := variable.FindStringSubmatch(all)
				if v, ok := values[m[1]+m[2]]; ok {
					return v
				}
				return all
			})
		}
		return s
	}
	of := func(header string, fits func(Exchange) bool) string {
		var found []string
		for _, s := range sessions(list) {
			if strings.EqualFold(s.header, header) && slices.ContainsFunc(s.used, func(n int) bool { return fits(list[n-1]) }) {
				found = append(found, s.value)
			}
		}
		if len(found) == 1 {
			return found[0]
		}
		return ""
	}
	return command.ReplaceAllStringFunc(steps, func(cmd string) string {
		if !strings.Contains(cmd, "[REDACTED]") {
			return cmd
		}
		plain := expand(cmd)
		to, method := address.FindString(plain), "GET"
		if m := verb.FindStringSubmatch(plain); m != nil {
			method = strings.ToUpper(m[1])
		} else if hasBody.MatchString(plain) {
			method = "POST"
		}
		return markedHeader.ReplaceAllStringFunc(cmd, func(all string) string {
			header := markedHeader.FindStringSubmatch(all)[1]
			value := of(header, func(Exchange) bool { return true })
			if value == "" && to != "" {
				value = firstOf(of(header, func(e Exchange) bool { return e.Method == method && e.URL == to }),
					of(header, func(e Exchange) bool { return e.Method == method && withoutQuery(e.URL) == withoutQuery(to) }))
			}
			if value == "" {
				return all
			}
			return all[:strings.Index(all, ":")] + ": " + value
		})
	})
}

// chapters are the headings of a Markdown text, in lower case, with what is below them.
func chapters(text string) [][2]string {
	var heads [][]int
	eachLineOutsideCode(text, func(from, to int) {
		if m := chapter.FindStringSubmatchIndex(text[from:to]); m != nil {
			heads = append(heads, []int{from, to, from + m[2], from + m[3]})
		}
	})
	var out [][2]string
	for i, h := range heads {
		end := len(text)
		if i+1 < len(heads) {
			end = heads[i+1][0]
		}
		out = append(out, [2]string{strings.ToLower(strings.Trim(text[h[2]:h[3]], " *`")), text[h[1]:end]})
	}
	return out
}

func eachLineOutsideCode(text string, fn func(from, to int)) {
	fence, from := "", 0
	for from < len(text) {
		to := len(text)
		if n := strings.IndexByte(text[from:], '\n'); n >= 0 {
			to = from + n
		}
		line := strings.TrimSpace(text[from:to])
		switch {
		case fence != "":
			if strings.HasPrefix(line, fence) {
				fence = ""
			}
		case strings.HasPrefix(line, "```"):
			fence = line[:len(line)-len(strings.TrimLeft(line, "`"))]
		default:
			fn(from, to)
		}
		from = to + 1
	}
}

// CWEOf is the usual CWE of a class as AutoAR names it.
func CWEOf(class string) string {
	return map[string]string{"idor": "CWE-639", "access-control": "CWE-862", "auth-bypass": "CWE-287", "sqli": "CWE-89", "xss": "CWE-79",
		"ssrf": "CWE-918", "ssti": "CWE-1336", "xxe": "CWE-611", "rce": "CWE-94", "csrf": "CWE-352", "cors": "CWE-942", "open-redirect": "CWE-601",
		"race": "CWE-362", "path-traversal": "CWE-22", "mass-assignment": "CWE-915", "business-logic": "CWE-840", "file-upload": "CWE-434",
		"info-disclosure": "CWE-200"}[class]
}
