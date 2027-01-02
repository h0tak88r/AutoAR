package utils

import (
	"encoding/json"
	"regexp"
)

// secretPartsRE is the field in which TruffleHog repeats a key it found, in JSON that may be
// cut off anywhere.
var secretPartsRE = regexp.MustCompile(`(?i)"secretparts"\s*:\s*(\{(?:\s*"(?:[^"\\]|\\.)*"\s*[:,]?)*\s*(?:\}|(?:"(?:[^"\\]|\\.)*\\?)?$))\s*,?`)

// StripSecretParts takes that field out of a JSON text. keys are the values it had.
func StripSecretParts(text string) (stripped string, keys []string) {
	stripped = secretPartsRE.ReplaceAllStringFunc(text, func(m string) string {
		var parts map[string]string
		if json.Unmarshal([]byte(secretPartsRE.FindStringSubmatch(m)[1]), &parts) == nil {
			for _, v := range parts {
				keys = append(keys, v)
			}
		}
		return ""
	})
	return stripped, keys
}
