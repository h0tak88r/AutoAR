package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"unicode/utf8"
)

// maxStreamTranscript bounds each direction of a transcript. The check of a
// quote reads no more than this of a bound body, so it must not grow past
// verificationReadCap of the server.
const maxStreamTranscript = 4 << 20

// StreamTranscript returns the recorded messages of a WebSocket or SSE exchange
// as text, one side each, for the evidence of a finding. ok is false when the
// exchange has none. A message is framed as "#<seq> bytes=<len>", with the event
// name when it is not "message", a line feed, the exact <len> bytes of its
// payload (as recorded, or as "hex:" when it is no text), and a trailing line
// feed. The explicit byte length keeps payload text from forging a message
// boundary. Many servers send their JSON in binary messages, so the kind of a
// message does not decide that. Nothing else is added. A side that does not fit
// keeps its newest messages; the first number shows that others came before.
//
// It takes no lock: the evidence store calls it from the ReadEvidence callback,
// which holds wmu.
func (t *Traffic) StreamTranscript(ctx context.Context, id string) (c2s, s2c []byte, ok bool, err error) {
	rows, err := t.db.QueryContext(ctx, `SELECT seq,direction,event,payload,COALESCE(payload_blob,''),truncated
FROM stream_messages WHERE exchange_id=? AND direction IN ('c2s','s2c') ORDER BY seq DESC`, id)
	if err != nil {
		return nil, nil, false, err
	}
	defer rows.Close()
	type side struct {
		frames [][]byte
		size   int
		full   bool
	}
	sides := map[string]*side{"c2s": {}, "s2c": {}}
	for rows.Next() {
		var seq int64
		var direction, event, blob string
		var payload []byte
		var truncated bool
		if err := rows.Scan(&seq, &direction, &event, &payload, &blob, &truncated); err != nil {
			return nil, nil, false, err
		}
		ok = true
		s := sides[direction]
		if s.full {
			continue
		}
		if blob != "" {
			if payload, err = t.messageBlob(blob); err != nil {
				return nil, nil, false, fmt.Errorf("message %d: %w", seq, err)
			}
		}
		if truncated {
			// The size limit may have cut a character in two.
			payload = trimIncompleteUTF8Tail(payload)
		}
		body := transcriptText(payload)
		frame := fmt.Appendf(nil, "#%d bytes=%d", seq, len(body))
		if event != "" && event != "message" {
			frame = append(append(frame, ' '), transcriptHeaderText([]byte(event))...)
		}
		frame = append(frame, '\n')
		frame = append(append(frame, body...), '\n')
		if s.size+len(frame) > maxStreamTranscript {
			s.full = true
			continue
		}
		s.size += len(frame)
		s.frames = append(s.frames, frame)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, false, err
	}
	for _, s := range sides {
		slices.Reverse(s.frames)
	}
	return bytes.Join(sides["c2s"].frames, nil), bytes.Join(sides["s2c"].frames, nil), ok, nil
}

// messageBlob reads a spilled message whole and checks it against its hash.
func (t *Traffic) messageBlob(hash string) ([]byte, error) {
	f, _, err := t.Blob(hash)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != hash {
		return nil, fmt.Errorf("stored message %s is damaged", hash)
	}
	return data, nil
}

// trimIncompleteUTF8Tail drops a trailing UTF-8 sequence that the size limit
// cut in two, so the half character does not turn the text into hex. Every
// other byte is kept: a complete character at the end is recorded evidence,
// and a payload that is not text up to the cut (binary, shown as hex) is
// never trimmed at all.
func trimIncompleteUTF8Tail(b []byte) []byte {
	if utf8.Valid(b) {
		return b
	}
	// Walk back over the trailing continuation bytes to the lead byte of
	// the last sequence. A rune is at most 4 bytes.
	i := len(b) - 1
	for i >= 0 && len(b)-i <= utf8.UTFMax-1 && b[i]&0xC0 == 0x80 {
		i--
	}
	if i < 0 || utf8.FullRune(b[i:]) {
		// No lead byte, or the last sequence is already decided (complete,
		// or invalid whatever followed): the limit cut nothing here.
		return b
	}
	if prefix := b[:i]; !utf8.Valid(prefix) || bytes.IndexByte(prefix, 0) >= 0 {
		return b
	}
	return b[:i]
}

// transcriptText keeps a transcript readable as text: one byte that is not
// would make the whole body unusable for a quote.
func transcriptText(b []byte) []byte {
	if bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return hex.AppendEncode([]byte("hex:"), b)
	}
	return b
}

// transcriptHeaderText keeps an event name on a single header line.
func transcriptHeaderText(b []byte) []byte {
	if bytes.IndexAny(b, "\x00\r\n") >= 0 || !utf8.Valid(b) {
		return hex.AppendEncode([]byte("hex:"), b)
	}
	return b
}
