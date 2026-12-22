package intercept

import (
	"path"
	"strings"
)

// nonRoutingHeaders are request headers whose value claims where a request
// came from, or what page referred it. A client sends the value to the
// destination it connects to; the value never names that destination. Reading
// one as a target opened an approval request for the claimed address, for
// example 127.0.0.1 in a header-injection test (#1196). Routing headers are
// not here: Host and User-Agent stay targets, as does every header not listed.
var nonRoutingHeaders = strSet(
	"forwarded",
	"x-forwarded-for", "x-forwarded-host", "x-forwarded-port",
	"x-forwarded-proto", "x-forwarded-server",
	"x-real-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip",
	"referer", "referrer", "origin",
)

// headerOptionSet is the small set of curl or wget options this file can
// prove the arity of. An option outside the set, a non-literal word, or a
// command that is not one simple curl or wget call keeps the conservative
// full scan, so an unproven word is never blanked.
type headerOptionSet struct {
	shortFlags  string // short options that take no value
	shortArgs   string // short options whose value stays scanned
	shortHeader byte   // short option whose value is a header, 0 when none
	shortRefer  byte   // short option whose value is a referer, 0 when none
	longFlags   map[string]bool
	longArgs    map[string]bool // long options whose value stays scanned
}

func nameSetOf(names string) map[string]bool {
	out := map[string]bool{}
	for _, name := range strings.Fields(names) {
		out[name] = true
	}
	return out
}

var curlHeaderOptions = headerOptionSet{
	shortFlags:  "012346aBgGIijkLlNnOpqRsvSvfZ",
	shortArgs:   "AbcCdDEFKmoPQrtTuUwxXyYz",
	shortHeader: 'H',
	shortRefer:  'e',
	longFlags: nameSetOf("silent show-error include insecure location verbose fail " +
		"globoff head get http1.0 http1.1 http2 ipv4 ipv6 compressed remote-name " +
		"remote-header-name create-dirs path-as-is disable no-buffer"),
	longArgs: nameSetOf("user-agent cookie cookie-jar dump-header output request " +
		"upload-file user proxy proxy-user proxy-header data data-ascii data-binary " +
		"data-raw data-urlencode json form form-string url config max-time " +
		"connect-timeout retry write-out cert key cacert resolve connect-to " +
		"interface range continue-at"),
}

var wgetHeaderOptions = headerOptionSet{
	shortFlags: "bcHkmNpqrSv",
	shortArgs:  "aABDeilOoPQRtTUwX",
	longFlags: nameSetOf("quiet verbose no-verbose server-response spider continue " +
		"timestamping no-clobber recursive mirror page-requisites convert-links " +
		"no-parent no-host-directories no-directories no-check-certificate " +
		"https-only no-cache"),
	longArgs: nameSetOf("output-document output-file append-output user-agent " +
		"timeout tries wait directory-prefix level quota accept reject domains " +
		"exclude-domains include-directories exclude-directories input-file base " +
		"execute load-cookies save-cookies ca-certificate certificate private-key " +
		"method body-data post-data"),
}

// What the next word is, while the options of a command are read.
const (
	nextOperand = iota
	nextScannedArg
	nextHeaderArg
	nextRefererArg
)

func blankNonRoutingHeaderValues(command string) (string, bool) {
	words, err := ParseSimpleCommand(command)
	if err != nil || len(words) == 0 || !words[0].Literal {
		return "", false
	}
	var opts headerOptionSet
	switch path.Base(words[0].Value) {
	case "curl", "curl.exe":
		opts = curlHeaderOptions
	case "wget", "wget.exe":
		opts = wgetHeaderOptions
	default:
		return "", false
	}
	// Blank in a copy of the command line. Blanks keep every offset, quote and
	// separator of the other words, so the targets and their order stay the
	// same as a scan of the command without the blanked values.
	filtered := []byte(command)
	blank := func(w argvWord) {
		for i := w.Start; i < w.End && i < len(filtered); i++ {
			filtered[i] = ' '
		}
	}
	next := nextOperand
	optionsDone := false
	for _, w := range words[1:] {
		if !w.Literal {
			return "", false
		}
		switch next {
		case nextScannedArg:
			next = nextOperand
			continue
		case nextHeaderArg:
			if nonRoutingHeaderValue(w.Value) {
				blank(w)
			}
			next = nextOperand
			continue
		case nextRefererArg:
			if !strings.ContainsAny(w.Value, "\r\n") {
				blank(w)
			}
			next = nextOperand
			continue
		}
		if optionsDone || w.Value == "-" || !strings.HasPrefix(w.Value, "-") {
			continue // an operand: the destination, scanned as written
		}
		if w.Value == "--" {
			optionsDone = true
			continue
		}
		if strings.HasPrefix(w.Value, "--") {
			name, value, hasValue := strings.Cut(w.Value[2:], "=")
			switch {
			case name == "header":
				if hasValue {
					if nonRoutingHeaderValue(value) {
						blank(w)
					}
				} else {
					next = nextHeaderArg
				}
			case name == "referer":
				if hasValue {
					if !strings.ContainsAny(value, "\r\n") {
						blank(w)
					}
				} else {
					next = nextRefererArg
				}
			case opts.longArgs[name]:
				if !hasValue {
					next = nextScannedArg
				}
			case opts.longFlags[name]:
				if hasValue {
					return "", false
				}
			default:
				return "", false
			}
			continue
		}
		// A short option cluster, read left to right. An option that takes a
		// value ends the cluster: the rest of the word is its attached value,
		// or the next word is its value when it is last in the cluster.
		cluster := w.Value[1:]
		for i := 0; i < len(cluster); i++ {
			c := cluster[i]
			attached, hasAttached := cluster[i+1:], i+1 < len(cluster)
			switch {
			case opts.shortHeader != 0 && c == opts.shortHeader:
				if hasAttached {
					if nonRoutingHeaderValue(attached) {
						blank(w)
					}
				} else {
					next = nextHeaderArg
				}
				i = len(cluster)
			case opts.shortRefer != 0 && c == opts.shortRefer:
				if hasAttached {
					if !strings.ContainsAny(attached, "\r\n") {
						blank(w)
					}
				} else {
					next = nextRefererArg
				}
				i = len(cluster)
			case strings.IndexByte(opts.shortArgs, c) >= 0:
				if !hasAttached {
					next = nextScannedArg
				}
				i = len(cluster)
			case strings.IndexByte(opts.shortFlags, c) >= 0:
				// A flag: keep reading the cluster.
			default:
				return "", false
			}
		}
	}
	if next != nextOperand {
		return "", false // an option is missing its value
	}
	return string(filtered), true
}

// nonRoutingHeaderValue reports whether a header option value is one
// non-routing header. A value with a line break could carry a second header,
// and a value without a colon is not a header this file can prove, so both
// stay scanned.
func nonRoutingHeaderValue(value string) bool {
	if strings.ContainsAny(value, "\r\n") {
		return false
	}
	name, _, ok := strings.Cut(value, ":")
	return ok && nonRoutingHeaders[strings.ToLower(strings.TrimSpace(name))]
}
