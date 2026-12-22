package server

import (
	"encoding/json"
	"regexp"
)

var providerMessage = regexp.MustCompile(`"message"\s*:\s*("(?:[^"\\]|\\.)*")`)

// plainError is the sentence a model provider answered with, without the JSON and
// the steps around it. A text without such an answer stays as it is.
func plainError(text string) string {
	var plain string
	if m := providerMessage.FindStringSubmatch(text); m != nil && json.Unmarshal([]byte(m[1]), &plain) == nil && plain != "" {
		return plain
	}
	return text
}
