package server

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/andybalholm/brotli"
)

// S1 receipt check. A finding is verified only when a proof/verification
// traffic body is bound, the agent declared POE L3 or higher, and every quote
// appears verbatim (after whitespace normalization) in one of those response
// bodies, or is made of complete header lines of one of those responses.
// Anything else is unverified, blocked or not_assessed, with a note.

const (
	verificationMinPOE        = 3
	verificationMinQuoteRunes = 8       // shorter normalized quotes are ignored: "x7" proves nothing
	verificationReadCap       = 4 << 20 // decoded bytes read per bound body; a quote beyond this cannot be confirmed
	verificationNoteQuoteLen  = 60
)

// boundBody is one bound response body, read through the evidence store and
// normalized for the substring check.
type boundBody struct {
	claimOnly string   // callback/telemetry acknowledgement cannot corroborate execution
	text      string   // whitespace-normalized text (only when !nonText)
	status    int      // recorded response status
	reason    string   // text after the code in the recorded status line
	head      []string // recorded header lines, see headLines
	// outputs and restrictOutput describe a callback acknowledgement that also
	// carries actual output: only these original member fragments may
	// corroborate a quote, while acknowledgement fields keep the receipt note.
	outputs        []string
	restrictOutput bool
	truncated      bool // body was longer than verificationReadCap
	nonText        bool // binary or non-UTF-8 content: never claimed as a match
	// messages are those of a WebSocket or SSE exchange (stream_evidence.go).
	messages []string
}

// normalizeEvidenceText trims and collapses every run of whitespace to one space.
// Case is kept.
func normalizeEvidenceText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// decodeEvidenceBody undoes the HTTP Content-Encoding declared in respHead on a
// captured response body, returning at most limit decoded bytes. Compressed input
// is not limited, because a stream that is cut fails to decode. Only identity
// and one layer of gzip, deflate or br are handled. Any other coding, a stacked
// coding or a stream that does not decode is an error: the raw bytes are never
// returned in place of a failed decode.
func decodeEvidenceBody(respHead string, body io.Reader, limit int) (out []byte, truncated bool, err error) {
	coding := ""
	for _, line := range headLines(respHead) {
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "Content-Encoding") {
			continue
		}
		for v := range strings.SplitSeq(value, ",") {
			switch v = strings.ToLower(strings.TrimSpace(v)); v {
			case "", "identity", "none": // streaming servers send "none" to keep proxies from compressing
			case "gzip", "deflate", "br":
				if coding != "" {
					return nil, false, fmt.Errorf("unsupported content-encoding: more than one compressed layer")
				}
				coding = v
			default:
				return nil, false, fmt.Errorf("unsupported content-encoding: %q", v)
			}
		}
	}
	br := bufio.NewReader(body)
	start, peekErr := br.Peek(2)
	if peekErr != nil && peekErr != io.EOF {
		return nil, false, peekErr
	}
	var zr io.Reader = br
	switch {
	case coding == "" || len(start) == 0: // a HEAD or 304 answer declares a coding without a body
	case coding == "gzip":
		zr, err = gzip.NewReader(br)
	case coding == "br":
		zr = brotli.NewReader(br)
	case len(start) == 2 && start[0]&0x0f == 8 && start[0]>>4 <= 7 && (uint(start[0])<<8|uint(start[1]))%31 == 0:
		// HTTP "deflate" is the zlib format (RFC 9110); some servers send a bare
		// deflate stream instead, told apart by the zlib header.
		zr, err = zlib.NewReader(br)
	default:
		zr = flate.NewReader(br)
	}
	if err == nil {
		out, err = io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s body: %w", coding, err)
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// readBoundResponse reads the response side of a bound snapshot through the
// evidence store (same bytes the UI shows) and decodes its Content-Encoding, up
// to verificationReadCap decoded bytes.
func readBoundResponse(store *evidence.Store, snap db.TrafficEvidenceSnapshot) (boundBody, error) {
	f, _, err := store.OpenBody(snap, "response")
	if err != nil {
		return boundBody{}, err
	}
	defer f.Close()
	raw, truncated, err := decodeEvidenceBody(snap.RespHead, f, verificationReadCap)
	if err != nil {
		return boundBody{}, err
	}
	bb := boundBody{truncated: truncated, status: db.ResponseStatus(snap.Status, snap.RespHead)}
	bb.head = headLines(snap.RespHead)
	_, bb.reason = statusLine(bb.head[0])
	bb.head = bb.head[1:]
	if end := slices.Index(bb.head, ""); end >= 0 {
		bb.head = bb.head[:end]
	}
	if bb.truncated {
		// The cap may cut a multi-byte rune: drop at most UTFMax-1 trailing bytes.
		for i := 0; i < utf8.UTFMax-1 && !utf8.Valid(raw) && len(raw) > 0; i++ {
			raw = raw[:len(raw)-1]
		}
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		bb.nonText = true
		return bb, nil
	}
	bb.text = normalizeEvidenceText(string(raw))
	bb.messages = streamMessages(snap, raw)
	return bb, nil
}

// assessFindingVerification computes the verification state of a finding from
// its bound traffic and the quotes the agent supplied. poe is the declared POE
// level (0 when absent). It never returns "verified" unless every rule passes.
// hasVersion is true when bound traffic was read, in which case assessedVersion
// is the finding evidence_version that was actually assessed.
func (s *Server) assessFindingVerification(ctx context.Context, findingID int64, poe int, quotes []string) (status, note string, assessedVersion int64, hasVersion bool) {
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return db.VerificationNotAssessed, "finding read error: " + err.Error(), 0, false
	}
	if finding == nil {
		return db.VerificationNotAssessed, "finding not found", 0, false
	}
	tr, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return db.VerificationNotAssessed, "binding read error: " + err.Error(), 0, false
	}
	v := tr.Version
	var proofs []db.FindingTrafficBinding
	for _, b := range tr.Bindings {
		if b.Role == "proof" || b.Role == "verification" {
			proofs = append(proofs, b)
		}
	}
	if len(proofs) == 0 {
		return db.VerificationUnverified, "no proof traffic bound", v, true
	}
	if db.IsCORSFinding(finding.VulnClass) {
		for _, proof := range proofs {
			if err := db.ValidateCORSProofHeads(proof.Snapshot.ReqHead, proof.Snapshot.RespHead); err != nil {
				return db.VerificationUnverified, "CORS proof validation failed: " + err.Error(), v, true
			}
		}
	}
	if poe < verificationMinPOE {
		return db.VerificationUnverified, s.lowProof(poe, quotes, proofs), v, true // AutoAR: it says when the proof shows a change
	}
	if len(quotes) == 0 {
		return db.VerificationUnverified, "no evidence quotes provided", v, true
	}
	var checked []string
	for _, q := range quotes {
		if utf8.RuneCountInString(normalizeEvidenceText(q)) >= verificationMinQuoteRunes {
			checked = append(checked, q)
		}
	}
	if len(checked) == 0 {
		return db.VerificationUnverified, "evidence quote too short", v, true
	}
	store := s.evidenceStore()
	bodies := make([]boundBody, 0, len(proofs))
	for _, b := range proofs {
		if err := validateVerificationBinding(b); err != nil {
			return db.VerificationNotAssessed, "evidence provenance invalid: " + err.Error(), v, true
		}
		bb, err := readBoundResponse(store, b.Snapshot)
		if err != nil {
			// Fail closed: an unreadable body is never an "unverified" verdict.
			return db.VerificationNotAssessed, "evidence body unreadable: " + err.Error(), v, true
		}
		cl := classifyBoundBody(b.Snapshot, bb)
		bb.claimOnly, bb.outputs, bb.restrictOutput = cl.note, cl.outputs, cl.restrictOutput
		bodies = append(bodies, bb)
	}
	st, nt := assessBoundQuotes(checked, bodies)
	return st, nt, v, true
}

// validateVerificationBinding accepts only an immutable traffic snapshot whose
// binding, source record and snapshot identity still agree. The rewritten flag
// is authoritative; rule IDs remain optional because hook and imported
// exchanges can record a rewrite without a rule identifier.
func validateVerificationBinding(b db.FindingTrafficBinding) error {
	if b.Role != "proof" && b.Role != "verification" {
		return fmt.Errorf("role %q is not proof evidence", b.Role)
	}
	if strings.TrimSpace(b.Snapshot.SourceTrafficID) == "" {
		return errors.New("traffic source is missing")
	}
	if b.SnapshotID == "" || b.Snapshot.ID == "" {
		return errors.New("traffic snapshot identity is missing")
	}
	if b.SnapshotID != b.Snapshot.ID {
		return errors.New("binding and traffic snapshot identities differ")
	}
	if got := db.TrafficSnapshotID(b.Snapshot); got != b.Snapshot.ID {
		return errors.New("traffic snapshot identity does not match its contents")
	}
	if !b.Snapshot.Rewritten && len(b.Snapshot.RewriteRuleIDs) != 0 {
		return errors.New("unrewritten traffic carries rewrite provenance")
	}
	return nil
}

func assessBoundQuotes(quotes []string, bodies []boundBody) (status, note string) {
	for _, q := range quotes {
		nq := normalizeEvidenceText(q)
		if nq == "" {
			return db.VerificationUnverified, "evidence quote is empty"
		}
		headProves := func(bb boundBody) bool { return bb.claimOnly == "" && quoteInHead(q, bb) }
		if quoteInBodies(nq, bodies) || slices.ContainsFunc(bodies, headProves) {
			continue
		}
		for _, bb := range bodies {
			if !bb.truncated && !bb.nonText && bb.claimOnly != "" && (strings.Contains(bb.text, nq) || quoteInHead(q, bb)) {
				return db.VerificationUnverified, bb.claimOnly
			}
		}
		for _, bb := range bodies {
			if bb.nonText {
				return db.VerificationNotAssessed, "non-text evidence"
			}
		}
		for _, bb := range bodies {
			if bb.truncated {
				return db.VerificationNotAssessed, "evidence read incomplete: quote not found within read cap of bound evidence"
			}
		}
		for _, bb := range bodies {
			if len(bb.messages) > 0 && strings.HasPrefix(nq, "hex:") {
				return db.VerificationUnverified, "a binary message is no text evidence"
			}
		}
		return db.VerificationUnverified, "quote not found in bound evidence: " + shortQuote(q)
	}
	return db.VerificationVerified, ""
}

// boundClaim is how one bound response may corroborate a quote.
type boundClaim struct {
	note           string   // reason the body (or its acknowledgement part) cannot corroborate
	outputs        []string // normalized eligible JSON members when restrictOutput is set
	restrictOutput bool     // mixed acknowledgement: only output fields may corroborate
}

// classifyBoundBody recognizes acknowledgements on an explicit callback
// endpoint and telemetry beacons wherever they are posted. Status codes and
// generic fields such as user or hostname alone are not a signal: normal
// resource creation and data disclosure can have both. A mixed callback
// response may verify from its output fields only; its acknowledgement text
// never corroborates a quote. A receipt status is a receipt even when the body
// is truncated or non-text.
func classifyBoundBody(snap db.TrafficEvidenceSnapshot, body boundBody) boundClaim {
	status := responseStatus(db.FindingTrafficBinding{Snapshot: snap})
	// A 2xx answer without readable text on a callback path leaves only header
	// lines to quote, and those are the headers of a receipt.
	if db.CallbackReceipt(snap.URL, status) || body.text == "" && status/100 == 2 && db.CallbackPath(snap.URL) {
		return boundClaim{note: "a callback acknowledgement is receipt, not execution"}
	}
	if body.nonText {
		return boundClaim{}
	}
	if len(body.messages) > 0 {
		return streamClaim(snap, body.messages)
	}
	// A truncated body can still hold a complete JSON object when padding
	// after it is what reached the read cap. Unmarshal decides whether the
	// retained text is complete.
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(body.text), &obj) != nil || len(obj) == 0 {
		if db.CallbackPath(snap.URL) && startsJSONObject(body.text) {
			// A JSON object that does not parse is a partial one, and a
			// partial acknowledgement is still an acknowledgement: the target
			// chose this body, so its text cannot corroborate execution just
			// because the framing was cut short.
			return boundClaim{note: "callback response is an unreadable JSON object, not corroboration"}
		}
		if body.truncated && cutBeacon(body.text) {
			return boundClaim{note: "response may be a telemetry beacon, cut by the read cap"}
		}
		return boundClaim{}
	}
	if beaconObject(obj) {
		return boundClaim{note: "a callback telemetry beacon identifies the operator, not target execution"}
	}
	if !db.CallbackPath(snap.URL) || !acknowledgementObject(obj) {
		return boundClaim{}
	}
	note := "a callback acknowledgement is receipt, not execution"
	outputs := outputFieldFragments(body.text)
	if len(outputs) == 0 {
		return boundClaim{note: note}
	}
	return boundClaim{note: note, outputs: outputs, restrictOutput: true}
}

// startsJSONObject reports whether the retained evidence text opens a JSON
// object, ignoring the whitespace normalization applied to evidence.
func startsJSONObject(text string) bool {
	return strings.HasPrefix(strings.TrimLeft(text, " \t\r\n"), "{")
}

// callbackClaim reports a reason the whole response is claim-only, empty when
// the body may corroborate a quote. A mixed acknowledgement/output response is
// not claim-only: classifyBoundBody restricts it to its output fields.
func callbackClaim(snap db.TrafficEvidenceSnapshot, body boundBody) string {
	cl := classifyBoundBody(snap, body)
	if cl.restrictOutput {
		return ""
	}
	return cl.note
}

// acknowledgementObject reports whether a callback JSON object carries an
// acknowledgement signal. Generic metadata such as message or status "ok"
// alone is not one.
func acknowledgementObject(obj map[string]json.RawMessage) bool {
	for key, raw := range obj {
		switch strings.ToLower(key) {
		case "received", "accepted", "acknowledged":
			var ack bool
			if json.Unmarshal(raw, &ack) == nil && ack {
				return true
			}
		case "status":
			var ack string
			if json.Unmarshal(raw, &ack) != nil {
				continue
			}
			switch strings.ToLower(ack) {
			case "received", "accepted", "acknowledged":
				return true
			}
		}
	}
	return false
}

// ackField reports whether a callback response field is acknowledgement or
// metadata rather than output.
func ackField(key string) bool {
	switch strings.ToLower(key) {
	case "received", "accepted", "acknowledged", "status", "ok", "success",
		"message", "msg", "id", "code", "timestamp", "time":
		return true
	}
	return false
}

// outputFieldFragments returns each non-acknowledgement top-level JSON member
// with its original key and syntax. Keeping members separate prevents a quote
// from matching across a synthetic join of unrelated fields.
func outputFieldFragments(text string) []string {
	dec := json.NewDecoder(strings.NewReader(text))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	var out []string
	for dec.More() {
		start := dec.InputOffset()
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil
		}
		if ackField(key) || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			continue
		}
		fragment := normalizeEvidenceText(text[start:dec.InputOffset()])
		fragment = strings.TrimLeft(fragment, "{, ")
		if fragment != "" {
			out = append(out, fragment)
		}
	}
	return out
}

func responseStatus(b db.FindingTrafficBinding) int {
	return db.ResponseStatus(b.Snapshot.Status, b.Snapshot.RespHead)
}

// A beacon requires host, identity and workspace telemetry together plus an
// explicit command or parent-process signal. Environment fields may accompany
// a beacon but generic system information with env names alone is ordinary
// application data.
func beaconObject(obj map[string]json.RawMessage) bool {
	host, identity, location, signal := false, false, false, false
	for key := range obj {
		switch strings.ToLower(key) {
		case "host", "hostname":
			host = true
		case "user", "username":
			identity = true
		case "cwd", "pwd", "workdir":
			location = true
		case "parents", "parent", "ppid", "cmd":
			signal = true
		case "env", "env_names", "environment":
		default:
			return false
		}
	}
	return host && identity && location && signal
}

// cutBeacon reports whether text is a JSON object that ends early and has shown
// only beacon members so far, so that the unread rest may complete a beacon.
func cutBeacon(text string) bool {
	seen := map[string]json.RawMessage{"host": nil, "user": nil, "cwd": nil, "cmd": nil}
	dec := json.NewDecoder(strings.NewReader(text))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	for {
		token, err := dec.Token()
		if err == nil {
			key, ok := token.(string)
			if !ok {
				return false // the object is complete, and more than an object follows
			}
			seen[key] = nil
			var value json.RawMessage
			err = dec.Decode(&value)
		}
		if err != nil {
			return (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && beaconObject(seen)
		}
	}
}

// quoteInBodies also searches a truncated body: what stands in the part that was
// read stands in the whole.
func quoteInBodies(nq string, bodies []boundBody) bool {
	for _, bb := range bodies {
		if bb.nonText {
			continue
		}
		if bb.restrictOutput {
			if !strings.Contains(bb.text, nq) {
				continue
			}
			for _, output := range bb.outputs {
				if strings.Contains(output, nq) {
					return true
				}
			}
			continue
		}
		if bb.claimOnly != "" {
			continue
		}
		if strings.Contains(bb.text, nq) {
			return true
		}
	}
	return false
}

// headLines splits a message head, or a quote of one, into lines with normalized
// whitespace. A folded line belongs to the line that it continues.
func headLines(head string) []string {
	var out []string
	for line := range strings.SplitSeq(head, "\n") {
		text := normalizeEvidenceText(line)
		if len(out) > 0 && out[len(out)-1] != "" && len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			if text != "" {
				out[len(out)-1] += " " + text
			}
			continue
		}
		out = append(out, text)
	}
	return out
}

var statusLineStart = regexp.MustCompile(`^HTTP(/[0-9](\.[0-9])?)? `)

// statusLine returns what follows the protocol in the first of these lines.
func statusLine(line string) (code, reason string) {
	_, rest, _ := strings.Cut(line, " ")
	code, reason, _ = strings.Cut(rest, " ")
	return code, reason
}

func headerField(line string) (name, value string) {
	name, value, _ = strings.Cut(line, ":")
	return strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
}

// quoteInHead reports whether every line of quote is a complete header line of
// the recorded response. A part of a value is not enough: a cookie quoted without
// its HttpOnly would claim what the response does not say. The status line and
// headers that only describe the message may stand beside such a line, but prove
// nothing by themselves.
func quoteInHead(quote string, bb boundBody) bool {
	proven := false
	for _, line := range headLines(quote) {
		if line == "" {
			continue
		}
		if statusLineStart.MatchString(line) {
			// The proxy records no reason phrase. Its client is sent the usual one, and
			// "status code 419" for a code that has none.
			code, reason := statusLine(line)
			usual := cmp.Or(http.StatusText(bb.status), "status code "+code)
			if code != strconv.Itoa(bb.status) || reason != "" && reason != bb.reason && !strings.EqualFold(reason, usual) {
				return false
			}
			continue
		}
		name, value := headerField(line)
		if !slices.ContainsFunc(bb.head, func(recorded string) bool {
			n, v := headerField(recorded)
			return n == name && v == value
		}) {
			return false
		}
		switch name {
		case "content-encoding", "content-length", "content-type", "transfer-encoding", "connection", "keep-alive", "date":
		default:
			proven = proven || value != ""
		}
	}
	return proven
}

// All text after the first cookie name goes: a script may print the header with quotes
// or as a list, and one value may hold several cookies.
var cookieValues = regexp.MustCompile(`(?is)(cookie[^=]*=).*`)

// shortQuote returns the first verificationNoteQuoteLen runes of the trimmed
// quote, for use in a note. The note is stored in clear, so it names a cookie
// without its value.
func shortQuote(q string) string {
	r := []rune(strings.TrimSpace(cookieValues.ReplaceAllString(q, "$1...")))
	if len(r) > verificationNoteQuoteLen {
		r = r[:verificationNoteQuoteLen]
	}
	return string(r)
}

// seedFindingVerificationSchema adds the S1 optional properties to the
// update_finding_report schema of existing databases. Idempotent: a property is
// added only when the stored schema lacks it, and user edits are preserved.
func (s *Server) seedFindingVerificationSchema() {
	raw, err := json.Marshal(s.toolUpdateFindingReport().InputSchema())
	if err != nil {
		log.Printf("[verification] tool schema: %v", err)
		return
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return
	}
	var properties map[string]json.RawMessage
	if err := json.Unmarshal(obj["properties"], &properties); err != nil {
		return
	}
	for _, name := range []string{"poe_level", "evidence_quotes"} {
		if len(properties[name]) == 0 {
			continue
		}
		_, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, "update_finding_report", name, string(properties[name]))
		if err != nil {
			log.Printf("[verification] upgrade update_finding_report.%s: %v", name, err)
		}
	}
}

// seedFindingEvidenceSchema adds the optional counterevidence /
// confidence_rationale / grants / cvss_vector properties to the report_finding schema of existing
// databases (SeedTool is first-insert only, so without this the model would never
// see them). Idempotent: a property is added only when the stored schema lacks it,
// and user edits are preserved.
func (s *Server) seedFindingEvidenceSchema() {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "report_finding" {
			continue
		}
		raw, err := json.Marshal(seed.Schema)
		if err != nil {
			log.Printf("[evidence] report_finding schema: %v", err)
			return
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return
		}
		var properties map[string]json.RawMessage
		if err := json.Unmarshal(obj["properties"], &properties); err != nil {
			return
		}
		for _, name := range []string{"counterevidence", "confidence_rationale", "grants", "cvss_vector"} {
			if len(properties[name]) == 0 {
				continue
			}
			_, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, "report_finding", name, string(properties[name]))
			if err != nil {
				log.Printf("[evidence] upgrade report_finding.%s: %v", name, err)
			}
		}
		return
	}
}
