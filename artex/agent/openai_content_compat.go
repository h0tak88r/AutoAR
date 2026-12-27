package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// openAIMaxBufferedResponseBytes matches Norma's non-streaming response limit
// (64 MiB). The adapter buffers JSON replies to normalize content chunks, so it
// must enforce the same bound before reading the body.
const (
	openAIMaxBufferedResponseBytes int64 = 64 << 20
	openAIMaxSSELineBytes          int64 = 4 << 20
	openAIMaxSSEEventBytes         int64 = 16 << 20
)

// openAIContentCompatTransport normalizes OpenAI-compatible reply content that
// arrives as a list of typed chunks instead of a string. Mistral reasoning
// models do this for both non-streaming `choices[].message.content` and
// streaming `choices[].delta.content`, while Norma decodes both fields as
// strings: non-streaming calls fail to decode and streaming frames carrying an
// array are dropped whole (losing their first text token, tool calls, stop
// reason and usage). Plain string/null content and every non-content field are
// passed through unchanged.
type openAIContentCompatTransport struct {
	base http.RoundTripper
}

func (t openAIContentCompatTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	// Norma accepts only HTTP 200 for Chat Completions; leave failed responses
	// untouched so its smaller diagnostic read limit still applies.
	if err != nil || resp == nil || resp.Body == nil || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	// Follow the requested streaming mode, not the response media type. A
	// non-streaming request whose response is mislabeled text/event-stream must
	// not enter the SSE line reader, and a requested stream labeled JSON must
	// stay incremental.
	acceptSSE := strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/event-stream")
	if acceptSSE {
		resp.Body = newOpenAIContentSSEBody(resp.Body)
		resp.ContentLength = -1
		if resp.Header != nil {
			resp.Header.Del("Content-Length")
		}
		return resp, nil
	}
	if contentType != "" && !strings.Contains(contentType, "json") {
		return resp, nil
	}

	// Buffer lazily on the response body, not inside RoundTrip: a body read
	// error must surface to the caller's response reader without looking like a
	// failed connection and causing Norma to retry the completion POST.
	resp.Body = &openAIContentJSONBody{rc: resp.Body, limit: openAIMaxBufferedResponseBytes}
	resp.ContentLength = -1
	if resp.Header != nil {
		resp.Header.Del("Content-Length")
	}
	return resp, nil
}

// openAIContentJSONBody reads and normalizes a non-streaming JSON response on
// first Read, bounded to limit bytes. Errors are returned from Read, keeping
// them after the transport handoff so Norma does not retry a response it already
// received.
type openAIContentJSONBody struct {
	rc     io.ReadCloser
	limit  int64
	reader io.Reader
	err    error
	loaded bool
}

func (b *openAIContentJSONBody) load() {
	b.loaded = true
	limit := b.limit
	if limit <= 0 {
		limit = openAIMaxBufferedResponseBytes
	}
	raw, err := io.ReadAll(io.LimitReader(b.rc, limit+1))
	if err != nil {
		b.err = err
		return
	}
	if int64(len(raw)) > limit {
		b.err = fmt.Errorf("response body exceeds %d bytes", limit)
		return
	}
	normalized, changed := normalizeOpenAIContentJSON(raw, "message")
	if changed {
		raw = normalized
	}
	b.reader = bytes.NewReader(raw)
}

func (b *openAIContentJSONBody) Read(p []byte) (int, error) {
	if !b.loaded {
		b.load()
	}
	if b.err != nil {
		return 0, b.err
	}
	return b.reader.Read(p)
}

func (b *openAIContentJSONBody) Close() error {
	return b.rc.Close()
}

// normalizeOpenAIContentJSON rewrites `choices[].<container>.content` arrays of
// typed chunks into the concatenated text of their text chunks. container is
// "message" for a complete reply and "delta" for one SSE frame. Other fields
// are kept verbatim as json.RawMessage, so tool calls, finish_reason and usage
// survive a frame that previously failed to decode.
func normalizeOpenAIContentJSON(raw []byte, container string) ([]byte, bool) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return raw, false
	}
	choicesRaw, ok := root["choices"]
	if !ok {
		return raw, false
	}
	var choices []map[string]json.RawMessage
	if err := json.Unmarshal(choicesRaw, &choices); err != nil {
		return raw, false
	}
	changed := false
	for i := range choices {
		containerRaw, ok := choices[i][container]
		if !ok || len(bytes.TrimSpace(containerRaw)) == 0 {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(containerRaw, &fields); err != nil {
			continue
		}
		contentRaw, ok := fields["content"]
		if !ok {
			continue
		}
		text, isArray := openAIContentArrayText(contentRaw)
		if !isArray {
			continue
		}
		encodedText, err := json.Marshal(text)
		if err != nil {
			continue
		}
		fields["content"] = encodedText
		encodedFields, err := json.Marshal(fields)
		if err != nil {
			continue
		}
		choices[i][container] = encodedFields
		changed = true
	}
	if !changed {
		return raw, false
	}
	encodedChoices, err := json.Marshal(choices)
	if err != nil {
		return raw, false
	}
	root["choices"] = encodedChoices
	out, err := json.Marshal(root)
	if err != nil {
		return raw, false
	}
	return out, true
}

// openAIContentArrayText reports whether raw is a JSON array of content chunks
// and returns the text of its text chunks. Thinking chunks (whose own text is
// model reasoning, not reply text) and unknown chunk types are ignored. A
// malformed array or text/type field reports false so the original array is
// left for Norma's decoder to reject clearly.
func openAIContentArrayText(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return "", false
	}
	var chunks []json.RawMessage
	if err := json.Unmarshal(trimmed, &chunks); err != nil {
		return "", false
	}
	var b strings.Builder
	for _, chunkRaw := range chunks {
		chunkTrimmed := bytes.TrimSpace(chunkRaw)
		if len(chunkTrimmed) == 0 {
			continue
		}
		if chunkTrimmed[0] == '"' {
			var s string
			if err := json.Unmarshal(chunkTrimmed, &s); err != nil {
				return "", false
			}
			b.WriteString(s)
			continue
		}
		var chunk map[string]json.RawMessage
		if err := json.Unmarshal(chunkTrimmed, &chunk); err != nil {
			return "", false
		}
		var typ string
		if rawType, ok := chunk["type"]; ok {
			if err := json.Unmarshal(rawType, &typ); err != nil {
				return "", false
			}
		}
		switch strings.ToLower(strings.TrimSpace(typ)) {
		case "thinking", "reasoning", "redacted_thinking":
			continue
		case "", "text", "output_text":
		default:
			continue
		}
		var text string
		if rawText, ok := chunk["text"]; ok {
			if err := json.Unmarshal(rawText, &text); err != nil {
				return "", false
			}
		}
		b.WriteString(text)
	}
	return b.String(), true
}

// transformOpenAISSEDataLines normalizes the data: lines of one SSE event.
// Multiple data lines are joined with '\n' before normalization, matching how
// SSE readers parse them; a changed event becomes one data: line while all
// other fields are emitted separately by the caller.
func transformOpenAISSEDataLines(lines [][]byte) []byte {
	if len(lines) == 0 {
		return nil
	}
	joined := bytes.Join(lines, nil)
	var payloads []string
	var eol []byte
	for _, line := range lines {
		body := bytes.TrimRight(line, "\r\n")
		if !bytes.HasPrefix(body, []byte("data:")) {
			continue
		}
		if eol == nil {
			switch {
			case bytes.HasSuffix(line, []byte("\r\n")):
				eol = []byte("\r\n")
			case bytes.HasSuffix(line, []byte("\n")):
				eol = []byte("\n")
			default:
				eol = []byte("\n")
			}
		}
		value := body[len("data:"):]
		if len(value) > 0 && value[0] == ' ' {
			value = value[1:]
		}
		payloads = append(payloads, string(value))
	}
	if len(payloads) == 0 {
		return joined
	}
	trimmed := bytes.TrimSpace([]byte(strings.Join(payloads, "\n")))
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[DONE]")) {
		return joined
	}
	normalized, changed := normalizeOpenAIContentJSON(trimmed, "delta")
	if !changed {
		return joined
	}
	out := make([]byte, 0, len("data: ")+len(normalized)+len(eol))
	out = append(out, "data: "...)
	out = append(out, normalized...)
	out = append(out, eol...)
	return out
}

// openAIContentSSEBody transforms SSE events while keeping streaming
// incremental and memory bounded. Non-data lines pass through immediately;
// data lines of the current event are held up to maxEventBytes (each line up
// to maxLineBytes), normalized together at the blank line, and emitted. An
// incomplete final line without a newline is discarded like Norma's SSE
// scanner.
type openAIContentSSEBody struct {
	rc            io.ReadCloser
	br            *bufio.Reader
	pending       []byte
	dataLines     [][]byte
	dataBytes     int64
	maxLineBytes  int64
	maxEventBytes int64
	tailErr       error
}

func newOpenAIContentSSEBody(rc io.ReadCloser) *openAIContentSSEBody {
	return &openAIContentSSEBody{
		rc:            rc,
		br:            bufio.NewReaderSize(rc, 64*1024),
		maxLineBytes:  openAIMaxSSELineBytes,
		maxEventBytes: openAIMaxSSEEventBytes,
	}
}

func (b *openAIContentSSEBody) readLine() ([]byte, error) {
	maxLine := b.maxLineBytes
	if maxLine <= 0 {
		maxLine = openAIMaxSSELineBytes
	}
	var line []byte
	for {
		frag, err := b.br.ReadSlice('\n')
		if len(frag) > 0 {
			if int64(len(line))+int64(len(frag)) > maxLine {
				return nil, fmt.Errorf("SSE line exceeds %d bytes", maxLine)
			}
			line = append(line, frag...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if err == io.EOF {
				return line, io.EOF
			}
			return nil, err
		}
		return line, nil
	}
}

func (b *openAIContentSSEBody) flushDataLines() ([]byte, error) {
	if len(b.dataLines) == 0 {
		return nil, nil
	}
	last := b.dataLines[len(b.dataLines)-1]
	multi := len(b.dataLines) > 1
	out := transformOpenAISSEDataLines(b.dataLines)
	b.dataLines = nil
	b.dataBytes = 0
	if err := openAIStreamError(out); err != nil {
		return out, err
	}
	if multi {
		if err := openAIStreamError(last); err != nil {
			return out, err
		}
	}
	return out, nil
}

// openAIStreamError returns the error a gateway reported inside the stream,
// after its 200 status. Norma ignores such a frame, so the cut reply would pass
// as a complete one.
func openAIStreamError(event []byte) error {
	var payload []byte
	for _, line := range bytes.Split(event, []byte("\n")) {
		if value, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			payload = append(append(payload, value...), '\n')
		}
	}
	var frame struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(payload, &frame) != nil {
		return nil
	}
	var value any
	_ = json.Unmarshal(frame.Error, &value)
	if object, ok := value.(map[string]any); value == nil || value == "" || value == false || ok && len(object) == 0 {
		return nil
	}
	var detail struct {
		Message string          `json:"message"`
		Code    json.RawMessage `json:"code"`
	}
	_ = json.Unmarshal(frame.Error, &detail)
	message := detail.Message
	if message == "" {
		message = string(frame.Error)
	}
	// Retry and failover read the HTTP status from the error text.
	code, err := strconv.Atoi(strings.Trim(string(detail.Code), `"`))
	if err == nil && code >= 400 && code <= 599 {
		return fmt.Errorf("openai: stream error: status %d: %s", code, message)
	}
	return fmt.Errorf("openai: stream error: %s", message)
}

func (b *openAIContentSSEBody) Read(p []byte) (int, error) {
	for len(b.pending) == 0 {
		if b.tailErr != nil {
			return 0, b.tailErr
		}
		line, err := b.readLine()
		if err != nil {
			if err == io.EOF {
				// Norma's SSE scanner drops a final line without a newline, so
				// it is not passed on. It can still be the error frame, either
				// on its own (after another data line with no blank separator)
				// or as the tail of a split data frame.
				if err := openAIStreamError(line); err != nil {
					return 0, err
				}
				last := append(bytes.Join(b.dataLines, nil), line...)
				if err := openAIStreamError(last); err != nil {
					return 0, err
				}
				flushed, err := b.flushDataLines()
				if err != nil {
					return 0, err
				}
				if len(flushed) > 0 {
					b.pending = flushed
					b.tailErr = io.EOF
					break
				}
				return 0, io.EOF
			}
			return 0, err
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			flushed, err := b.flushDataLines()
			if err != nil {
				return 0, err
			}
			b.pending = append(flushed, line...)
			break
		}
		if bytes.HasPrefix(line, []byte("data:")) {
			maxEvent := b.maxEventBytes
			if maxEvent <= 0 {
				maxEvent = openAIMaxSSEEventBytes
			}
			if b.dataBytes+int64(len(line)) > maxEvent {
				return 0, fmt.Errorf("SSE event exceeds %d bytes", maxEvent)
			}
			b.dataLines = append(b.dataLines, line)
			b.dataBytes += int64(len(line))
			continue
		}
		// Other fields and comments are ignored by the SSE consumer, so pass
		// them through without retaining them in the event buffer.
		b.pending = line
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}

func (b *openAIContentSSEBody) Close() error {
	return b.rc.Close()
}
