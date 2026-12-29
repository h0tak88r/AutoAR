package writeup

// What belongs to AutoAR alone and says nothing to a triager: evidence and traffic ids, the
// numbers of hunts, tasks, intents and steps, file paths of a worker, what a hunt recorded
// about itself, links into AutoAR. StripInternal takes it out of prose, InternalRefs finds
// what is still there. Captured requests (```http) are never touched.

import (
	"regexp"
	"slices"
	"strings"
)

type internalRule struct {
	name string
	re   *regexp.Regexp
	with string
}

const evidenceNumbers = `#?\d+(?:\s*(?:,|;|-|–|—|to|and|&|through)\s*#?\d+)*`

// The order counts: whole lines and brackets first, then what is left of them.
var internalRules = []internalRule{
	{"a link into AutoAR", regexp.MustCompile(`(?im)^[ \t>*-]*open in autoar(?: hunt)?\b.*$`), ""},
	{"the evidence version", regexp.MustCompile(`(?im)^.*\bevidence version\b.*\bbindings?\b.*$`), ""},
	{"the recorded state", regexp.MustCompile(`(?im)^[ \t>*_-]*recorded (?:state|severity|status|verification)\b[ \t*_]*:.*$`), ""},
	{"evidence ids", regexp.MustCompile(`(?im)^.*\bnumbers are (?:bound )?(?:traffic )?evidence ids?\b.*$`), ""},
	{"evidence ids", regexp.MustCompile(`(?i)[ \t]*[(\[][^()\[\]\n]*\b(?:evidence(?: version| ids?| bindings?)?|bindings?|traffic(?: ids?)?|exchanges?|captures?)[ \t]*:?[ \t]*` + evidenceNumbers + `[^()\[\]\n]*[)\]]`), ""},
	{"intent or step numbers", regexp.MustCompile(`(?i)[ \t]*[(\[][^()\[\]\n]*\b(?:intent|worker trace|trace step|node)[ \t]*#?\d+[^()\[\]\n]*[)\]]`), ""},
	{"traffic ids", regexp.MustCompile(`(?i)(?:\btraffic(?: ids?)?[ \t]*:?[ \t]*)?` + "`?" + `\b1[5-9]\d{8}-\d{1,9}\b` + "`?"), ""},
	{"evidence ids", regexp.MustCompile(`(?i)\b(?:in |see |from )?(?:traffic )?evidence(?: ids?| bindings?)?[ \t]*:?[ \t]*#?\d+(?:\s*(?:,|-|–|—|to|and|&)\s*#?\d+)*\b`), ""},
	{"evidence ids", regexp.MustCompile(`(?i)\bbindings?[ \t]*:?[ \t]*` + evidenceNumbers + `\b`), ""},
	{"the evidence version", regexp.MustCompile(`(?i)\bevidence version[ \t]*:?[ \t]*\d*`), ""},
	{"intent or step numbers", regexp.MustCompile(`(?i)\b(?:in |by |of )?intent[ \t]*#?\d+(?:[ \t]*,?[ \t]*steps?[ \t]*` + evidenceNumbers + `)?`), ""},
	{"intent or step numbers", regexp.MustCompile(`(?i)\b(?:exploration |finding )node[ \t]*(?:id[ \t]*)?#?\d+\b`), ""},
	{"a worker's file path", regexp.MustCompile("`?" + `/app/data/[^\s` + "`" + `)\]"'<>,;]+` + "`?"), ""},
	{"a link into AutoAR", regexp.MustCompile(`(?i)https?://[^\s/)\]]+/(?:hunts?|findings)(?:/[^\s)\]]*)?\?[^\s)\]]*(?:finding|task|hunt)[^\s)\]]*`), ""},
	{"the recorded severity", regexp.MustCompile(`(?i)\bthe recorded (severity|state|status) is [*_]*\w+[*_]*[.,;]?[ \t]*`), ""},
	{"the recorded severity", regexp.MustCompile(`\bRecorded severity\b`), "Severity"},
	{"the recorded severity", regexp.MustCompile(`(?i)\brecorded (severity|state)\b`), "$1"},
	{"words of the hunt", regexp.MustCompile(`(?i)[^.!?\n|]*\b(?:other |existing )?findings? (?:in|of|for) this (?:task|hunt|run|engagement)\b[^.!?\n]*[.!?]?`), ""},
	{"words of the hunt", regexp.MustCompile(`(?i)\bAutoA(?:i|R(?: Hunt)?)\b`), "the test"},
}

var (
	httpFence = regexp.MustCompile("(?m)^[ \t]*(`{3,})http[ \t]*$")
	manyLines = regexp.MustCompile(`\n{3,}`)
	manyGaps  = regexp.MustCompile(`(\S)[ \t]{2,}`)
	badGap    = regexp.MustCompile(`(\S)[ \t]+([.,;:!?])(\s|$)`)
	emptyPair = regexp.MustCompile(`[ \t]*(?:\([ \t,;]*\)|\[[ \t,;]*\])`)
)

var localPath = regexp.MustCompile(`(?i)(?:^|[^;.,()\n]*[\s"'(=:])(?:~|/(?:users|home)/[^/\s]+|/root)/[^\s;,()]+[;,]?`)

// AccountNote is what a report says of a test account's note: no files on the tester's own
// computer.
func AccountNote(note string) string {
	return strings.Trim(oneLine(StripInternal(localPath.ReplaceAllString(note, ""))), " ;,")
}

// eachProse gives fn every part of text that is not a captured request.
func eachProse(text string, fn func(string) string) string {
	var b strings.Builder
	for {
		at := httpFence.FindStringSubmatchIndex(text)
		if at == nil {
			break
		}
		fence := text[at[2]:at[3]]
		b.WriteString(fn(text[:at[0]]))
		rest := text[at[1]:]
		end := regexp.MustCompile("(?m)^[ \t]*" + fence + "[ \t]*$").FindStringIndex(rest)
		if end == nil {
			b.WriteString(text[at[0]:])
			return b.String()
		}
		b.WriteString(text[at[0]:at[1]] + rest[:end[1]])
		text = rest[end[1]:]
	}
	b.WriteString(fn(text))
	return b.String()
}

// StripInternal takes AutoAR's own references out of a text.
func StripInternal(text string) string {
	if len(InternalRefs(text)) == 0 {
		return text
	}
	return eachProse(text, func(s string) string {
		for _, r := range internalRules {
			s = r.re.ReplaceAllString(s, r.with)
		}
		s = emptyPair.ReplaceAllString(s, "")
		s = badGap.ReplaceAllString(s, "$1$2$3")
		s = manyGaps.ReplaceAllString(s, "$1 ")
		return manyLines.ReplaceAllString(s, "\n\n")
	})
}

// InternalRefs names what a report still says about AutoAR's insides.
func InternalRefs(text string) []string {
	var out []string
	eachProse(text, func(s string) string {
		for _, r := range internalRules {
			if found := r.re.FindString(s); strings.TrimSpace(found) != "" {
				if say := r.name + " (" + clip(oneLine(found), 80) + ")"; !slices.Contains(out, say) {
					out = append(out, say)
				}
			}
		}
		return s
	})
	return out
}
