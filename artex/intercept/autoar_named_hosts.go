package intercept

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// ARTEX counts every host in the text of a change as one that is changed. Many are only a
// value that the change sends: the origin it claims, the address a sign-in returns to, the
// namespace of a document.

// valueRe finds where such values stand. The last group is the value.
var valueRe = regexp.MustCompile(`(?i)(?:` + strings.Join([]string{
	`\b(?:origin|referer|forwarded|x-forwarded-(?:for|host|server)|x-real-ip|x-client-ip|true-client-ip|x-original-host)\\?["']?\s*:\s*[rbuf]?\\?["']?`,
	`(?:^|\s)(?:-e|--referer)\s+["']?`,
	`\b(?:post_logout_)?redirect_?ur[il]\\?["']?\s*(?:=|:|%3d)\s*[rbuf]?\\?["']?`,
	`\b(?:xmlns(?::[\w-]+)?|(?:xsi:)?schemaLocation|targetNamespace|Algorithm)\s*=\s*\\?["']`,
}, "|") + `)([^\s"'\\&;,]+(?:,\s*[^\s"'\\&;,]+)*)`)

// changedHosts are those of hosts that a call that changes something may change: not the ones
// that are only such a value, the names that are reserved for examples, and names without a
// dot, as long as another one is left.
func changedHosts(toolName string, input json.RawMessage, rendered, method string, hosts []string) []string {
	if len(hosts) < 2 {
		return hosts
	}
	keep := func(test func(h string) bool) {
		if left := slices.DeleteFunc(slices.Clone(hosts), func(h string) bool { return !test(h) }); len(left) > 0 {
			hosts = left
		}
	}
	blank := func(text string) string {
		out := []byte(text)
		for _, m := range valueRe.FindAllStringSubmatchIndex(text, -1) {
			for i := m[2]; i < m[3]; i++ {
				out[i] = 'x'
			}
		}
		return string(out)
	}
	if inner, innerInput, ok := UnwrapExtraTool(toolName, input); ok {
		toolName, input = inner, innerInput
	}
	f := declaredFields(input)
	switch {
	case rendered != "":
		rendered = blank(rendered)
	case toolName == "py_exec":
		input = withField(input, "code", blank(f.Code))
	case f.Command != "":
		input = withField(input, "command", blank(f.Command))
	case f.Text != "":
		input = withField(input, "text", blank(f.Text))
	}
	named, _, _ := classifyHTTPActionOther(toolName, input, rendered, method)
	keep(func(h string) bool { return slices.Contains(named, h) })
	keep(func(h string) bool {
		if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			return true
		}
		return strings.Contains(h, ".") && !strings.HasSuffix(h, ".invalid") && !strings.HasSuffix(h, ".example") && !strings.HasSuffix(h, ".test")
	})
	return hosts
}
