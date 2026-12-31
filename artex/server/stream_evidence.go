package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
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

const (
	// embeddedJSONFailedScanBudget bounds total bytes read across failed or
	// overlapping embedded JSON parse attempts per stream message, preventing
	// superlinear scanning on pathological inputs such as repeated `{"x":` tails.
	embeddedJSONFailedScanBudget = 256 * 1024
	// embeddedJSONMaxFailedAttempts bounds how many failed embedded JSON parse
	// attempts a single message may perform before rejecting its remainder.
	embeddedJSONMaxFailedAttempts = 128
)

var errEmbeddedJSONBudgetExhausted = errors.New("embedded JSON parse budget exhausted")

type parseBudgetReader struct {
	s       string
	pos     int
	limit   int
	limited bool
}

func (r *parseBudgetReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.s) {
		return 0, io.EOF
	}
	if r.limit >= 0 && r.pos >= r.limit {
		r.limited = true
		return 0, errEmbeddedJSONBudgetExhausted
	}
	n := len(p)
	if rem := len(r.s) - r.pos; n > rem {
		n = rem
	}
	if r.limit >= 0 {
		if allow := r.limit - r.pos; n > allow {
			n = allow
		}
	}
	copy(p[:n], r.s[r.pos:r.pos+n])
	r.pos += n
	return n, nil
}

// looksLikeJSONObjectStart reports whether s[start:] begins with '{' followed
// by optional JSON whitespace and either '"' or '}', which is necessary for any
// valid JSON object or partial telemetry beacon.
func looksLikeJSONObjectStart(s string, start int) bool {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case '"', '}':
			return true
		default:
			return false
		}
	}
	return false
}

// findBalancedBraceSpan locates the end offset (exclusive) of a brace-delimited
// span starting at s[start] == '{', ignoring braces inside double-quoted
// strings. If the span never closes (or ends inside an unclosed string), closed
// is false.
func findBalancedBraceSpan(s string, start int) (end int, closed bool) {
	depth := 0
	inString := false
	escaped := false
	for i := start; i < len(s); i++ {
		b := s[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
				continue
			}
			if b == '"' {
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return len(s), false
}

// cutBeaconBudgeted mirrors cutBeacon while enforcing a shared byte budget and
// failing immediately upon encountering any non-beacon key.
func cutBeaconBudgeted(s string, failedBudget *int) (hit bool, exhausted bool) {
	if *failedBudget <= 0 {
		return false, true
	}
	seen := map[string]json.RawMessage{"host": nil, "user": nil, "cwd": nil, "cmd": nil}
	br := &parseBudgetReader{s: s, limit: *failedBudget}
	dec := json.NewDecoder(br)
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		*failedBudget -= br.pos
		return false, br.limited || *failedBudget <= 0
	}
	for {
		token, err := dec.Token()
		if err == nil {
			key, ok := token.(string)
			if !ok {
				*failedBudget -= br.pos
				return false, br.limited || *failedBudget <= 0
			}
			seen[key] = nil
			if !beaconObject(seen) {
				*failedBudget -= br.pos
				return false, br.limited || *failedBudget <= 0
			}
			var value json.RawMessage
			err = dec.Decode(&value)
		}
		if err != nil {
			*failedBudget -= br.pos
			if br.limited || errors.Is(err, errEmbeddedJSONBudgetExhausted) {
				return false, true
			}
			return (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && beaconObject(seen), *failedBudget <= 0
		}
	}
}

// stripRejectedEmbeddedJSON scans a non-JSON-valid stream message for embedded
// JSON objects (single-line, multi-line, or truncated/unclosed tails) and runs
// each candidate through classifyBoundBody before any per-line fallback.
// Rejected object spans are removed so their interior lines cannot survive line
// splitting and corroborate quotes; remaining non-JSON slices stay separated so
// removed spans cannot fuse adjacent text into synthetic phrases. Failed parses
// share a bounded budget per message and fail closed on the unprocessed suffix
// if the budget is exhausted.
func stripRejectedEmbeddedJSON(snap db.TrafficEvidenceSnapshot, message string) (chunks []string, rejected bool, note string, outputs []string) {
	isCallback := db.CallbackPath(snap.URL)
	failedBudget := embeddedJSONFailedScanBudget
	failedAttempts := 0
	// Allow a single valid embedded object up to the full message size while
	// bounding cumulative total parsing work across the message linearly.
	totalBudget := len(message) * 2
	if totalBudget < embeddedJSONFailedScanBudget {
		totalBudget = embeddedJSONFailedScanBudget
	}

	lastCopy := 0
	rejectTail := func(cutAt int, reason string) {
		if cutAt > lastCopy {
			chunks = append(chunks, message[lastCopy:cutAt])
		}
		lastCopy = len(message)
		rejected = true
		if reason != "" {
			note = reason
		} else if note == "" {
			note = "stream message contains excessive malformed embedded JSON, not corroboration"
		}
	}

	firstUnresolvedStart := -1
	for i := 0; i < len(message); {
		rel := strings.IndexByte(message[i:], '{')
		if rel < 0 {
			break
		}
		start := i + rel
		tailStart := start
		if firstUnresolvedStart >= lastCopy && firstUnresolvedStart < tailStart {
			tailStart = firstUnresolvedStart
		}
		decodeAttempted := false
		if looksLikeJSONObjectStart(message, start) {
			if failedBudget <= 0 || failedAttempts >= embeddedJSONMaxFailedAttempts || totalBudget <= 0 {
				rejectTail(tailStart, "")
				break
			}
			decodeAttempted = true
			br := &parseBudgetReader{s: message[start:], limit: totalBudget}
			dec := json.NewDecoder(br)
			var raw json.RawMessage
			if err := dec.Decode(&raw); err == nil {
				consumed := int(dec.InputOffset())
				end := start + consumed
				if consumed > 0 {
					totalBudget -= consumed
				}
				if end > start {
					span := normalizeEvidenceText(message[start:end])
					cl := classifyBoundBody(snap, boundBody{text: span})
					if cl.note != "" {
						if start > lastCopy {
							chunks = append(chunks, message[lastCopy:start])
						}
						lastCopy = end
						rejected = true
						note = cl.note
						outputs = append(outputs, cl.outputs...)
					}
					i = end
					continue
				}
			} else {
				failedAttempts++
				failedBudget -= br.pos
				totalBudget -= br.pos
				if firstUnresolvedStart < lastCopy {
					firstUnresolvedStart = start
				}
				if br.limited || errors.Is(err, errEmbeddedJSONBudgetExhausted) || failedBudget <= 0 || failedAttempts >= embeddedJSONMaxFailedAttempts || totalBudget <= 0 {
					reason := ""
					if isCallback {
						reason = "callback response is an unreadable JSON object, not corroboration"
					}
					rejectTail(firstUnresolvedStart, reason)
					break
				}
			}
		}
		if isCallback {
			// Distinguish closed non-JSON brace spans (e.g. "hello {world}\n..."
			// or malformed closed receipts) from unclosed JSON tails so a
			// rejected closed span cannot corroborate quotes while valid text
			// or later JSON objects after it are still classified.
			end, closed := findBalancedBraceSpan(message, start)
			span := message[start:end]
			cl := classifyBoundBody(snap, boundBody{text: normalizeEvidenceText(span), truncated: true})
			if cl.note != "" {
				if start > lastCopy {
					chunks = append(chunks, message[lastCopy:start])
				}
				lastCopy = end
				rejected = true
				note = cl.note
				outputs = append(outputs, cl.outputs...)
				firstUnresolvedStart = -1
				if !closed {
					break
				}
				i = end
				continue
			}
			firstUnresolvedStart = -1
			if closed {
				i = end
				continue
			}
			break
		}
		if decodeAttempted {
			hit, exhausted := cutBeaconBudgeted(message[start:], &failedBudget)
			if hit {
				cl := classifyBoundBody(snap, boundBody{text: normalizeEvidenceText(message[start:]), truncated: true})
				if cl.note != "" {
					if start > lastCopy {
						chunks = append(chunks, message[lastCopy:start])
					}
					lastCopy = len(message)
					rejected = true
					note = cl.note
					outputs = append(outputs, cl.outputs...)
					break
				}
			}
			if exhausted {
				rejectTail(firstUnresolvedStart, "")
				break
			}
		}
		i = start + 1
	}
	if !rejected {
		return nil, false, "", nil
	}
	if lastCopy < len(message) {
		chunks = append(chunks, message[lastCopy:])
	}
	return chunks, true, note, outputs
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
	appendNonJSONChunk := func(chunk string) {
		text := normalizeEvidenceText(chunk)
		if text == "" {
			return
		}
		if lines := strings.Split(chunk, "\n"); len(lines) > 1 {
			var rest []string
			rejectedLine := false
			for _, line := range lines {
				line = normalizeEvidenceText(line)
				if line == "" {
					continue
				}
				if proves(line) {
					rest = append(rest, line)
				} else {
					rejectedLine = true
				}
			}
			if rejectedLine {
				claim.outputs = append(claim.outputs, rest...)
				return
			}
		}
		if proves(text) {
			claim.outputs = append(claim.outputs, text)
		}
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
		if !json.Valid([]byte(message)) {
			// Detect embedded (including multi-line and partial) JSON objects
			// before falling back to per-line checks, so a non-JSON prefix or
			// line cannot hide a receipt or telemetry beacon from classifyBoundBody.
			if chunks, rejected, note, outputs := stripRejectedEmbeddedJSON(snap, message); rejected {
				claim.note = note
				claim.outputs = append(claim.outputs, outputs...)
				for _, chunk := range chunks {
					appendNonJSONChunk(chunk)
				}
				continue
			}
			// The recorder splits an event stream at two line feeds only. With CRLF line
			// endings all its events are one message, a receipt and a beacon among them.
			if lines := strings.Split(message, "\n"); len(lines) > 1 {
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
		}
		claim.outputs = append(claim.outputs, text)
	}
	if !readable {
		claim.note = classifyBoundBody(snap, boundBody{}).note
	}
	return claim
}
