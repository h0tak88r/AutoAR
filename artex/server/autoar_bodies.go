package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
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
	_, body, err := m.body(head, stored, heldMax)
	if err != nil {
		return nil, size, err
	}
	return bytes.NewReader(body), int64(len(body)), nil
}

// shownBody is maskBody for a page or a report: it unpacks a compressed body for everybody. One
// that does not decode whole, or unpacks to too much, stays as it was sent.
func shownBody(m *textMasker, head string, f io.ReadSeeker, size int64) (io.ReadSeeker, int64, error) {
	if m != nil || !contentCoding.MatchString(head) {
		return maskBody(m, head, f, size)
	}
	stored, err := io.ReadAll(f)
	if err != nil {
		return nil, size, err
	}
	if plain, cut, err := decodeEvidenceBody(head, bytes.NewReader(traffic.Unchunked(head, stored)), heldMax); err == nil && !cut {
		return bytes.NewReader(plain), int64(len(plain)), nil
	}
	return bytes.NewReader(stored), size, nil
}

// file is maskBody for an archive begun at start, with the head that fits. The place of a body
// that is refused says why.
func (m *textMasker) file(head string, f io.ReadSeeker, start time.Time) (string, io.ReadSeeker, error) {
	if m == nil {
		return head, f, nil
	}
	stored, err := io.ReadAll(f)
	if err != nil {
		return "", nil, err
	}
	fits, body, err := m.body(head, stored, decodeMax(start))
	if err != nil {
		return head, strings.NewReader("[" + err.Error() + "]\n"), nil
	}
	return fits, bytes.NewReader(body), nil
}

// proof hides in the requests of a proof what the texts made of them would not show: a password
// in a compressed or chunked body. Such a body goes in decoded, so its step cannot be sent again.
func (m *textMasker) proof(b *evidence.PoCBundle, bindings []db.FindingTrafficBinding) {
	if m == nil {
		return
	}
	start := time.Now()
	for i := range b.Steps {
		step := &b.Steps[i]
		sent := []byte(step.BodyText)
		if step.BodyBase64 != "" {
			sent, _ = base64.StdEncoding.DecodeString(step.BodyBase64)
		}
		if len(sent) == 0 {
			continue
		}
		head := ""
		for _, x := range bindings {
			if x.ID == step.BindingID {
				head = x.Snapshot.ReqHead
			}
		}
		_, shown, err := m.body(head, sent, decodeMax(start))
		if err != nil {
			shown = []byte("[" + err.Error() + "]")
		}
		if !bytes.Equal(shown, sent) {
			step.BodyText, step.BodyBase64, step.BodyEncoding = string(shown), "", "text"
			step.NonReplayable, step.NonReplayableReasons = true, append(step.NonReplayableReasons, "body_hidden")
		}
	}
}

var (
	contentCoding = regexp.MustCompile(`(?im)^content-encoding[ \t]*:`)
	codingLine    = regexp.MustCompile(`(?im)^(?:content|transfer)-encoding[ \t]*:.*\n?`)
	transferLine  = regexp.MustCompile(`(?im)^transfer-encoding[ \t]*:(.*)`)
	lengthLine    = regexp.MustCompile(`(?im)^(content-length[ \t]*:[ \t]*)\d+`)
	blankLine     = regexp.MustCompile(`\n\r?\n`)
	hexMessage    = regexp.MustCompile(`(?m)^hex:[0-9a-f]+$`)
)

// decodeMax is how much one of many bodies may unpack to in an answer begun at start. A target can
// answer every request with a decompression bomb, so after ten seconds only small ones are unpacked.
func decodeMax(start time.Time) int {
	if time.Since(start) > 10*time.Second {
		return 1 << 20
	}
	return heldMax
}

// body returns a stored body with the secrets masked, and a head that fits it. One that does not
// decode whole is refused, and one that is compressed and decodes to more than limit.
func (m *textMasker) body(head string, stored []byte, limit int) (string, []byte, error) {
	sent := traffic.Unchunked(head, stored)
	codings := head
	for _, line := range transferLine.FindAllStringSubmatch(head, -1) { // gzip, chunked
		// In front: what follows the empty line of a head is no header any more.
		codings = "Content-Encoding:" + strings.ReplaceAll(strings.ToLower(line[1]), "chunked", "") + "\n" + codings
	}
	limit = max(limit, len(sent))
	plain, cut, err := decodeEvidenceBody(codings, bytes.NewReader(sent), limit)
	switch {
	case cut:
		err = errors.New("it is too large")
	case err != nil && isText(sent): // it is not compressed: a browser saves a HAR with the text and the head as it was
		plain, err = sent, nil
	}
	if err == nil {
		err = m.gzipped(plain, limit)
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

// gzipped says why b stays with the admins when it is a gzip file: it has something to hide, or
// does not unpack. One can have another in it, and even itself.
func (m *textMasker) gzipped(b []byte, limit int) error {
	for range 3 {
		if !bytes.HasPrefix(b, []byte("\x1f\x8b")) {
			return nil
		}
		file, cut, err := decodeEvidenceBody("Content-Encoding: gzip", bytes.NewReader(b), limit)
		switch {
		case err != nil:
			return err
		case cut:
			return errors.New("what the gzip file unpacks to is too large")
		case m.Replace(string(file)) != string(file):
			return errors.New("they are in a gzip file")
		}
		b = file
	}
	return nil
}

// message is Replace for a decoded body. The transcript of a stream has its binary messages as
// hex (traffic.StreamTranscript).
func (m *textMasker) message(body string) string {
	if strings.HasPrefix(body, "#") && len(body) <= verificationReadCap { // no transcript is larger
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

// readBinding is Store.WithBinding, but without the evidence lock while read runs: for a member it
// unpacks and masks whole bodies, and every hunt waits for that lock to save its evidence.
func readBinding(ctx context.Context, store *evidence.Store, findingID, bindingID int64, read func(db.FindingTrafficBinding) error) error {
	b, err := store.Binding(ctx, findingID, bindingID)
	if err != nil {
		return err
	}
	return read(b)
}

// evidenceHead is the head that one side of a snapshot was sent with.
func evidenceHead(s db.TrafficEvidenceSnapshot, side string) string {
	if side == "response" {
		return s.RespHead
	}
	return s.ReqHead
}
