package writeup

import (
	"regexp"
	"slices"
	"strconv"
)

// Vault holds the passwords and tokens of one report. Everything that is stored, shown to
// a member or given to an AI has {{secret-1}} in their place; Fill puts the exact values
// back in for an admin. Nothing is lost that way: Fill(text) is the text as it was.
type Vault struct {
	Values []string `json:"values"`
}

var secretRef = regexp.MustCompile(`\{\{secret-(\d+)\}\}`)

// Put keeps a value and returns what stands for it. The same value stands for itself again.
func (v *Vault) Put(value string) string {
	at := slices.Index(v.Values, value)
	if at < 0 {
		v.Values = append(v.Values, value)
		at = len(v.Values) - 1
	}
	return "{{secret-" + strconv.Itoa(at+1) + "}}"
}

// Fill puts the values back in.
func (v *Vault) Fill(text string) string {
	return secretRef.ReplaceAllStringFunc(text, func(ref string) string {
		n, _ := strconv.Atoi(secretRef.FindStringSubmatch(ref)[1])
		if n < 1 || n > len(v.Values) || v.Values[n-1] == "" {
			return ref
		}
		return v.Values[n-1]
	})
}

// HasSecrets tells whether a text has something that Fill would put in.
func HasSecrets(text string) bool { return secretRef.MatchString(text) }
