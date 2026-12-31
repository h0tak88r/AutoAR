// Package cloudgraph reads configuration exports of AWS, Google Cloud, Azure and Kubernetes
// that their operator already has and computes which identities and workloads reach
// administrator rights through permissions, trust and settings, also from a cluster into the
// cloud account behind it. It works offline: it opens no file and no connection and starts
// nothing. The exports are hostile input, so everything that they can make large has a
// limit. Of their content only the fields that the analysis needs are kept: no value of a
// Secret or, except for the IAM principals in aws-auth, of a ConfigMap, no environment
// variable, no command line, no key and no token.
package cloudgraph

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits bounds what is read and kept. A zero field means its default.
type Limits struct {
	FileBytes   int64 // of one export, 256 MiB
	RecordBytes int64 // of one record of an export, 32 MiB
	YAMLBytes   int64 // of an export in YAML, which is held in memory as a tree, 32 MiB
	YAMLValues  int   // in one export, also those that an alias repeats, 1,000,000
	Depth       int   // nesting of one record, 64
	Objects     int   // 200,000
	KeptBytes   int64 // of everything that is kept of all exports, 64 MiB
	Edges       int   // of the graph, 3,000,000
	Work        int   // steps to evaluate the permissions, 1,000,000,000
}

func (l Limits) withDefaults() Limits {
	set := func(field *int, value int) {
		if *field <= 0 {
			*field = value
		}
	}
	setBytes := func(field *int64, value int64) {
		if *field <= 0 {
			*field = value
		}
	}
	setBytes(&l.FileBytes, 256<<20)
	setBytes(&l.RecordBytes, 32<<20)
	setBytes(&l.YAMLBytes, 32<<20)
	setBytes(&l.KeptBytes, 64<<20)
	set(&l.YAMLValues, 1_000_000)
	set(&l.Depth, 64)
	set(&l.Objects, 200_000)
	set(&l.Edges, 3_000_000)
	set(&l.Work, 1_000_000_000)
	return l
}

// Provider is where a permission is decided.
type Provider string

const (
	AWS        Provider = "aws"
	GCP        Provider = "gcp"
	Azure      Provider = "azure"
	Kubernetes Provider = "k8s"
	// Cross is for what leads from one of them to another, such as a service account of a
	// cluster that a cloud role trusts.
	Cross Provider = "cross-boundary"
)

// answer is what the exports say about a condition.
type answer uint8

// The order counts: all takes the lowest.
const (
	no answer = iota
	unknown
	yes
)

func all(answers ...answer) answer {
	out := yes
	for _, a := range answers {
		out = min(out, a)
	}
	return out
}

func answerOf(b bool) answer {
	if b {
		return yes
	}
	return no
}

func (a answer) not() answer { return yes - a }

// like tells whether s fits a pattern in which "*" stands for any text and "?" for one
// character. It also gives the steps that this took, because a pattern can be made to need many.
func like(pattern, s string) (ok bool, steps int) {
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		steps++
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case star >= 0:
			mark++
			p, i = star+1, mark
		default:
			return false, steps
		}
	}
	return strings.Trim(pattern[p:], "*") == "", steps
}

// maxLabel bounds a name or a text in the output.
const maxLabel = 256

// clean makes text of an export fit for the output: one line, without control or invisible
// characters, limited in length.
func clean(s string, limit int) string {
	if len(s) > 4*limit {
		s = s[:4*limit]
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case r == utf8.RuneError:
			return -1
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) <= limit {
		return s
	}
	cut := limit - len("...")
	for !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
