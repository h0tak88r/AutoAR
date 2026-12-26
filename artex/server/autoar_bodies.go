package server

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Bodies are stored as they were sent. To a member they go decoded, because a password in a
// compressed one cannot be found and hidden.

// maskBody returns a stored body with the secrets masked, and its new length. head is the one
// it was sent with.
func maskBody(m *textMasker, head string, f io.ReadSeeker, size int64) (io.ReadSeeker, int64, error) {
	if m == nil {
		return f, size, nil
	}
	stored, err := io.ReadAll(f)
	if err != nil {
		return nil, size, err
	}
	_, body, err := m.body(head, stored)
	if err != nil {
		return nil, size, err
	}
	return bytes.NewReader(body), int64(len(body)), nil
}

// file is maskBody for an archive, with the head that fits. The place of a body that is refused
// says why.
func (m *textMasker) file(head string, f io.ReadSeeker) (string, io.ReadSeeker, error) {
	if m == nil {
		return head, f, nil
	}
	stored, err := io.ReadAll(f)
	if err != nil {
		return "", nil, err
	}
	fits, body, err := m.body(head, stored)
	if err != nil {
		return head, strings.NewReader("[" + err.Error() + "]\n"), nil
	}
	return fits, bytes.NewReader(body), nil
}

var (
	codingLine = regexp.MustCompile(`(?im)^(?:content|transfer)-encoding[ \t]*:.*\n?`)
	lengthLine = regexp.MustCompile(`(?im)^(content-length[ \t]*:[ \t]*)\d+`)
	blankLine  = regexp.MustCompile(`\n\r?\n`)
	hexMessage = regexp.MustCompile(`(?m)^hex:[0-9a-f]+$`)
)

// body returns a stored body with the secrets masked, and a head that fits it. One that does not
// decode whole is refused.
func (m *textMasker) body(head string, stored []byte) (string, []byte, error) {
	sent := traffic.Unchunked(head, stored)
	plain, cut, err := decodeEvidenceBody(head, bytes.NewReader(sent), heldMax)
	switch {
	case cut:
		err = errors.New("it is too large")
	case err != nil && isText(sent): // it is not compressed: a browser saves a HAR with the text and the head as it was
		plain, err = sent, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("the passwords and keys in this body cannot be hidden, ask an admin for it: %w", err)
	}
	body := m.message(string(plain))
	if body == string(sent) { // nothing to hide: its chunks stay, they can be what a finding is about
		return head, []byte(m.Replace(string(stored))), nil
	}
	head = codingLine.ReplaceAllString(head, "")
	return lengthLine.ReplaceAllString(head, "${1}"+strconv.Itoa(len(body))), []byte(body), nil
}

// message is Replace for a decoded body. The transcript of a stream has its binary messages as
// hex (traffic.StreamTranscript).
func (m *textMasker) message(body string) string {
	if strings.HasPrefix(body, "#") {
		body = hexMessage.ReplaceAllStringFunc(body, func(line string) string {
			raw, _ := hex.DecodeString(line[len("hex:"):])
			if masked := m.Replace(string(raw)); masked != string(raw) {
				return "hex:" + hex.EncodeToString([]byte(masked))
			}
			return line
		})
	}
	return m.Replace(body)
}

// unchunked is one side of an exchange, as the exchange page shows it, without its chunks when
// there is something to hide: a chunk can end in the middle of a password.
func (m *textMasker) unchunked(text string) string {
	if m == nil {
		return text
	}
	end := blankLine.FindStringIndex(text)
	if end == nil {
		return text
	}
	head, body, rest := text[:end[1]], text[end[1]:], ""
	if i := strings.LastIndex(body, "\n…[truncated]"); i >= 0 { // where the whole body is
		body, rest = body[:i], body[i:]
	}
	if sent := string(traffic.Unchunked(head, []byte(body))); m.Replace(sent) != sent {
		return head + sent + rest
	}
	return text
}

// isText reports whether b reads as text, which nothing compressed does.
func isText(b []byte) bool {
	return utf8.Valid(b) && !bytes.ContainsFunc(b, func(r rune) bool { return r < ' ' && r != '\t' && r != '\n' && r != '\r' })
}

// evidenceHead is the head that one side of a snapshot was sent with.
func evidenceHead(s db.TrafficEvidenceSnapshot, side string) string {
	if side == "response" {
		return s.RespHead
	}
	return s.ReqHead
}
