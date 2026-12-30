package intercept

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

var (
	// A URL a request connects to. The one of a smuggled request is a path.
	reWireURL = regexp.MustCompile(`(?i)^\s*https?://`)
	// What a body needs to carry a request of its own, as request smuggling does.
	reWireInBody = regexp.MustCompile(`(?i)HTTP/\d|(?:^|[\r\n])[ \t]*Host[ \t]*:`)
	// The blank line that ends the head of a raw request.
	reWireHeadEnd = regexp.MustCompile(`\r?\n\r?\n`)
	// A request line whose target is a path, with the query that follows it. One that names a
	// server (http://…, //…) is left to the scan.
	reWirePath = regexp.MustCompile(`^\S+[ \t]+(/(?:[^/\\\s]\S*)?)(?:[ \t]|$)`)
)

// scanWire reads the targets of RawHTTP and RaceHTTP: where their requests connect to and what
// else can route them. That is the address of each request, its headers, and a request inside a
// body or raw_wire. The rest of a body or a path is what is sent there: a host in it, such as
// https://x'or'1'='1.example.com, is a payload and no target. Each request is checked once more
// where it leaves, with its name looked up and its address pinned (validateWireRequests,
// wirePolicyDial).
func (l *targetList) scanWire(input []byte) {
	if !json.Valid(input) { // the tool refuses it, too
		l.scanStrings(input)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	tok, _ := dec.Token()
	l.scanWireValue(dec, tok, "")
}

// scanWireValue reads the value that begins with tok and stands under key. It walks the tokens
// as scanStrings does, so both values of a duplicated key are read.
func (l *targetList) scanWireValue(dec *json.Decoder, tok json.Token, key string) {
	switch v := tok.(type) {
	case string:
		l.scanWireField(key, v)
	case json.Delim:
		var name, value []string // of a header
		for dec.More() {
			field := key
			tok, _ := dec.Token()
			if v == '{' {
				field, _ = tok.(string)
				l.scan(field)
				tok, _ = dec.Token()
			}
			s, text := tok.(string)
			switch header := text && v == '{' && strings.EqualFold(key, "headers"); {
			case header && strings.EqualFold(field, "name"):
				name = append(name, s)
			case header && strings.EqualFold(field, "value"):
				value = append(value, s)
			default:
				l.scanWireValue(dec, tok, field)
			}
		}
		_, _ = dec.Token() // the closing bracket
		if !claimsOnly(name, value) {
			for _, s := range append(name, value...) {
				l.scan(s)
			}
		}
	}
}

// claimsOnly reports whether a header only says where a request came from (nonRoutingHeaders).
func claimsOnly(name, value []string) bool {
	for _, n := range name {
		for _, v := range value {
			if !nonRoutingHeaderValue(n + ":" + v) {
				return false
			}
		}
	}
	return len(name) > 0 && len(value) > 0
}

func (l *targetList) scanWireField(key, s string) {
	switch {
	case strings.EqualFold(key, "url"):
		l.scanWireURL(s)
	case strings.EqualFold(key, "body"):
		l.scanWireBody(s)
	case strings.EqualFold(key, "raw_wire"):
		l.scanRawWire(s)
	default:
		l.scan(s)
	}
}

// scanWireURL reads the address as the client does (GateRenderedURL), so its path and query
// are not read.
func (l *targetList) scanWireURL(s string) {
	if reWireURL.MatchString(s) {
		s = strings.TrimSpace(s)
		if t, err := urlTarget(s); err == nil {
			l.add(t)
			l.urls = append(l.urls, s)
			return
		}
	} else if m := reWirePath.FindStringSubmatchIndex("GET " + s); m != nil && m[3] == len("GET ")+len(s) {
		return
	}
	l.scan(s)
}

func (l *targetList) scanWireBody(s string) {
	if reWireInBody.MatchString(s) {
		l.scan(s)
	}
}

func (l *targetList) scanRawWire(s string) {
	head, body := s, ""
	if m := reWireHeadEnd.FindStringIndex(s); m != nil {
		head, body = s[:m[0]], s[m[1]:]
	}
	var kept strings.Builder
	for i, line := range strings.Split(head, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.Contains(line, "\r") { // some servers end a line there
			kept.WriteString(line + "\n")
			continue
		}
		if m := reWirePath.FindStringSubmatchIndex(line); i == 0 && m != nil {
			line = line[:m[2]] + line[m[3]:]
		}
		if i == 0 || !nonRoutingHeaderValue(line) {
			kept.WriteString(line + "\n")
		}
	}
	l.scan(kept.String())
	l.scanWireBody(body)
}
