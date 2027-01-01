package writeup

// The control request of a scan's hit: the same host asked without the payload. A site that
// answers every address with one page matches a template that looks only at the status, and
// the answer alone does not tell.

import (
	"regexp"
	"strings"
)

// changing are values that are others on each visit: nonces, tokens, times.
var changing = regexp.MustCompile(`[A-Za-z0-9+/_=-]{16,}|\d{4,}`)

// controlText shows the AI the control request, and whether its page is that of the hit.
func controlText(h Hit, hit Exchange) string {
	c := h.Control
	if c == nil {
		return "\n# The control request\n\nNone could be sent.\n"
	}
	same := ""
	if c.Status == hit.Status && samePage(hit, *c) {
		same = "\nAutoAR compared both answers: the same page, apart from values that change each time.\n"
	}
	return "\n# The control request\n\n" + h.ControlIs + "\n\n" + httpBlock(c.ReqHead, c.ReqBody, c.ReqSize, c.ReqCut, 1000) +
		"\n# Its answer\n\n" + httpBlock(statusLine(c.RespHead), c.RespBody, c.RespSize, c.RespCut, 6000) + same
}

func urlPath(at string) string {
	if _, rest, ok := strings.Cut(at, "://"); ok {
		at = rest
	}
	if i := strings.IndexByte(at, '/'); i >= 0 {
		return at[i:]
	}
	return "/"
}

// samePage compares two answers without the address in them and the values that change.
func samePage(a, b Exchange) bool {
	plain := func(e Exchange) string {
		text := strings.TrimSpace(strings.ReplaceAll(e.RespBody, "\r\n", "\n"))
		if p := urlPath(e.URL); len(p) > 1 {
			text = strings.ReplaceAll(text, p, "")
		}
		return changing.ReplaceAllString(text, "#")
	}
	x, y := plain(a), plain(b)
	if x == "" || y == "" {
		return false
	}
	if !a.RespCut && !b.RespCut {
		return x == y
	}
	n := min(len(x), len(y)) - 64 // the end of a cut answer can be half a value
	return n >= 512 && x[:n] == y[:n]
}
