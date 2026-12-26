package server

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// parseStreamHeader parses one traffic.StreamTranscript frame header line of
// the form "#<seq> bytes=<len>[ <event>]" (without its trailing '\n') and
// returns <len>. Only ASCII digits are accepted for <seq> and <len>.
func parseStreamHeader(line []byte) (int, bool) {
	if len(line) == 0 || line[0] != '#' {
		return 0, false
	}
	i := 1
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i == 1 || !bytes.HasPrefix(line[i:], []byte(" bytes=")) {
		return 0, false
	}
	rest := line[i+len(" bytes="):]
	j := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	if j == 0 || (j < len(rest) && rest[j] != ' ') {
		return 0, false
	}
	n, err := strconv.Atoi(string(rest[:j]))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// streamMessages returns the messages of a bound WebSocket or SSE exchange, and nil
// for any other body. Each frame is length-delimited by its header, so payload
// content cannot forge additional message boundaries.
func streamMessages(snap db.TrafficEvidenceSnapshot, body []byte) []string {
	ct := strings.ToLower(snap.ContentType)
	if ct != "websocket" && !strings.Contains(ct, "text/event-stream") || len(body) == 0 {
		return nil
	}
	var out []string
	pos := 0
	for pos < len(body) {
		nl := bytes.IndexByte(body[pos:], '\n')
		if nl < 0 {
			return nil
		}
		n, ok := parseStreamHeader(body[pos : pos+nl])
		if !ok {
			return nil
		}
		payloadStart := pos + nl + 1
		if n > len(body)-payloadStart-1 || body[payloadStart+n] != '\n' {
			return nil
		}
		out = append(out, strings.TrimSpace(string(body[payloadStart:payloadStart+n])))
		pos = payloadStart + n + 1
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// streamClaim judges each message like a body of its own: a receipt or a beacon
// can be one of many. The other messages can still corroborate a quote, each by
// itself: the lines between them are not words of the target.
func streamClaim(snap db.TrafficEvidenceSnapshot, messages []string) boundClaim {
	claim := boundClaim{restrictOutput: true}
	proves := func(text string) bool {
		cl := classifyBoundBody(snap, boundBody{text: text})
		if cl.note != "" {
			claim.note = cl.note
			claim.outputs = append(claim.outputs, cl.outputs...)
		}
		return cl.note == ""
	}
	readable := false
	for _, message := range messages {
		text := normalizeEvidenceText(message)
		if text == "" || strings.HasPrefix(text, "hex:") {
			continue // the hex of a binary message would hide a receipt from the rule
		}
		readable = true
		if !proves(text) {
			continue
		}
		// The recorder splits an event stream at two line feeds only. With CRLF line
		// endings all its events are one message, a receipt and a beacon among them.
		if lines := strings.Split(message, "\n"); len(lines) > 1 && !json.Valid([]byte(message)) {
			var rest []string
			for _, line := range lines {
				if line = normalizeEvidenceText(line); line == "" || proves(line) {
					rest = append(rest, line)
				}
			}
			if len(rest) < len(lines) {
				claim.outputs = append(claim.outputs, rest...)
				continue
			}
		}
		claim.outputs = append(claim.outputs, text)
	}
	if !readable {
		claim.note = classifyBoundBody(snap, boundBody{}).note
	}
	return claim
}
