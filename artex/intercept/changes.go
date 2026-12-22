package intercept

import (
	"net/http"
	"strings"
)

// Changes reports whether a captured request may have changed something on the
// target: not one that only reads, signs in or searches. path has no query.
func Changes(method, path, body string) bool {
	switch method {
	case http.MethodPost:
	case http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
	if askingPathRe.MatchString(path) {
		return false
	}
	return !graphQLRe.MatchString(path) || strings.Contains(strings.ToLower(body), "mutation")
}
