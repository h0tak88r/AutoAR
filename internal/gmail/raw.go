package gmail

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
)

// Over IMAP a mail comes as it was sent. Here it is taken apart into what Google's API
// gives of it, so that everything after that is the same for both ways.

// fromRaw reads a mail Google took at that time. ok is false when the end of its header is
// not there: a recipient that is cut could look like another one.
func fromRaw(raw string, at time.Time) (m message, ok bool) {
	headers, body, ok := splitHeader([]byte(raw))
	if !ok {
		return m, false
	}
	return message{InternalDate: strconv.FormatInt(at.UnixMilli(), 10), Payload: readPart(headers, body, 0)}, true
}

// splitHeader reads the header lines before the first empty line. A line that is none is
// passed over, as Google does.
func splitHeader(raw []byte) (out []header, body []byte, ok bool) {
	var whole []byte // a line, and those that go on with it
	take := func() {
		if name, value, ok := strings.Cut(string(whole), ":"); ok {
			out = append(out, header{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value)})
		}
		whole = whole[:0]
	}
	for len(raw) > 0 {
		line, rest, _ := bytes.Cut(raw, []byte("\n"))
		raw, line = rest, bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			take()
			return out, raw, true
		}
		if line[0] != ' ' && line[0] != '\t' {
			take()
		}
		whole = append(whole, line...)
	}
	return nil, nil, false
}

func readPart(headers []header, body []byte, level int) part {
	p := part{Headers: headers, MimeType: "text/plain"}
	first := func(name string) string {
		for _, v := range p.header(name) {
			return v
		}
		return ""
	}
	var params map[string]string
	if v := first("Content-Type"); v != "" {
		p.MimeType, params = mediaType(v)
	}
	p.Filename = params["name"]
	if v := first("Content-Disposition"); v != "" {
		_, shown, err := mime.ParseMediaType(v)
		if err != nil {
			p.Filename = v // not known to be a text of the mail itself
		} else if shown["filename"] != "" {
			p.Filename = shown["filename"]
		}
	}
	switch {
	case strings.HasPrefix(p.MimeType, "multipart/") && params["boundary"] != "" && level <= partsMax:
		r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			c, err := r.NextRawPart()
			if err != nil {
				break
			}
			var within []header
			for name, values := range c.Header {
				for _, v := range values {
					within = append(within, header{Name: name, Value: v})
				}
			}
			b, _ := io.ReadAll(c) // the last part of a long mail is cut
			p.Parts = append(p.Parts, readPart(within, b, level+1))
		}
	case p.MimeType == "text/plain" || p.MimeType == "text/html":
		p.text = inUTF8(decoded(body, first("Content-Transfer-Encoding")), params["charset"])
	}
	return p
}

// mediaType reads a Content-Type, also one with parameters nobody can read.
func mediaType(v string) (string, map[string]string) {
	kind, params, err := mime.ParseMediaType(v)
	if err != nil && !errors.Is(err, mime.ErrInvalidMediaParameter) {
		kind, _, _ = strings.Cut(v, ";")
		kind = strings.ToLower(strings.TrimSpace(kind))
	}
	return kind, params
}

func decoded(b []byte, encoding string) []byte {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		b = bytes.Map(func(r rune) rune {
			if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '/' {
				return r
			}
			return -1
		}, b)
		if len(b)%4 == 1 { // cut
			b = b[:len(b)-1]
		}
		b, _ = base64.RawStdEncoding.DecodeString(string(b))
	case "quoted-printable":
		b, _ = io.ReadAll(quotedprintable.NewReader(bytes.NewReader(b)))
	}
	return b
}

// inUTF8 is a text in the character set its mail names. Many mails name none, or us-ascii,
// and are in UTF-8.
func inUTF8(b []byte, label string) string {
	set, name := charset.Lookup(label)
	if set == nil || name == "windows-1252" {
		if utf8.Valid(b) {
			return string(b)
		}
		set, _ = charset.Lookup("windows-1252")
	}
	if out, err := set.NewDecoder().Bytes(b); err == nil {
		b = out
	}
	return string(b)
}
