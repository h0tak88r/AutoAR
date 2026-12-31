package evidence

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net"
	"net/textproto"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sourceintel"
	"github.com/andybalholm/brotli"
)

const (
	// PoCBundleSchema identifies the versioned JSON schema of compiled PoC bundles.
	PoCBundleSchema = "artex.poc_bundle.v1"

	// PoCCompletenessExecutable means the bundle has at least one replayable
	// proof-bearing HTTP step, strong differentiating assertions, and no missing
	// external secrets or non-replayable steps.
	PoCCompletenessExecutable = "executable"
	// PoCCompletenessPartial means the bundle has bound HTTP steps, but requires
	// operator-supplied credentials, has weak assertions, lacks proof steps, or
	// contains non-replayable/truncated/withheld steps.
	PoCCompletenessPartial = "partial"
	// PoCCompletenessNarrativeOnly means the finding has no replayable bound HTTP
	// traffic snapshots.
	PoCCompletenessNarrativeOnly = "narrative_only"

	// Deterministic replay verdicts shared by repro.py and POST /verify-replay.
	PoCVerdictReproduced    = "reproduced"
	PoCVerdictNotReproduced = "not_reproduced"
	PoCVerdictInconclusive  = "inconclusive"

	// PoCMaxSteps bounds the number of HTTP replay steps included in one bundle.
	PoCMaxSteps = 16
	// PoCMaxBodyBytes caps request and decoded response reads per step (256 KiB).
	PoCMaxBodyBytes = 256 << 10

	pocMaxMarkers     = 4
	pocMinMarkerRunes = 6
	pocMaxMarkerRunes = 80
)

// PoCBundle is a secret-safe, self-contained, proof-carrying reproduction spec
// compiled deterministically from a finding and its bound traffic snapshots.
type PoCBundle struct {
	Schema       string     `json:"schema"`
	FindingID    int64      `json:"finding_id"`
	Title        string     `json:"title"`
	VulnClass    string     `json:"vuln_class,omitempty"`
	Severity     string     `json:"severity"`
	ProofBasis   string     `json:"proof_basis,omitempty"`
	GeneratedAt  time.Time  `json:"generated_at"`
	Completeness string     `json:"completeness"`
	TargetOrigin string     `json:"target_origin,omitempty"`
	Warnings     []string   `json:"warnings,omitempty"`
	Parameters   []PoCParam `json:"parameters,omitempty"`
	Steps        []PoCStep  `json:"steps"`
}

// PoCParam describes one parameterized secret or credential placeholder
// referenced in Steps as {{NAME}}. Raw secret values are never stored here.
type PoCParam struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"` // header | cookie | query | body_field | path | token
	HeaderName  string `json:"header_name,omitempty"`
	FieldName   string `json:"field_name,omitempty"`
	Scheme      string `json:"scheme,omitempty"`
	Encoding    string `json:"encoding,omitempty"` // literal | url_path | url_query | form | json_string | json_number | json_bool | xml_text
	Required    bool   `json:"required"`
	Description string `json:"description"`
	StepIndices []int  `json:"step_indices,omitempty"`
}

// PoCHeader is a sanitized HTTP request header entry.
type PoCHeader struct {
	Name          string `json:"name"`
	Value         string `json:"value"`
	Parameterized bool   `json:"parameterized,omitempty"`
	ParamName     string `json:"param_name,omitempty"`
}

// PoCAssertion captures deterministic, secret-free checks derived from the
// recorded response snapshot.
type PoCAssertion struct {
	StatusCode        int      `json:"status_code,omitempty"`
	ContentTypePrefix string   `json:"content_type_prefix,omitempty"`
	LocationPrefix    string   `json:"location_prefix,omitempty"`
	BodyContains      []string `json:"body_contains,omitempty"`
	BodyNotContains   []string `json:"body_not_contains,omitempty"`
	MinResponseBytes  int      `json:"min_response_bytes,omitempty"`
	BaselineBodyBytes int      `json:"baseline_body_bytes,omitempty"`
	MaxBodyDeltaRatio float64  `json:"max_body_delta_ratio,omitempty"`
}

// PoCStep is one ordered, replayable HTTP step derived from a bound snapshot.
type PoCStep struct {
	Index                int          `json:"index"`
	BindingID            int64        `json:"binding_id"`
	SourceTrafficID      string       `json:"source_traffic_id,omitempty"`
	Role                 string       `json:"role"`
	Note                 string       `json:"note,omitempty"`
	Method               string       `json:"method"`
	Scheme               string       `json:"scheme"`
	Host                 string       `json:"host"`
	Port                 int          `json:"port,omitempty"`
	Path                 string       `json:"path"`
	RawTarget            string       `json:"raw_target"`
	Headers              []PoCHeader  `json:"headers,omitempty"`
	BodyText             string       `json:"body_text,omitempty"`
	BodyBase64           string       `json:"body_base64,omitempty"`
	BodyEncoding         string       `json:"body_encoding,omitempty"` // json | form | xml | multipart | text
	BodyTruncated        bool         `json:"body_truncated,omitempty"`
	NonReplayable        bool         `json:"non_replayable,omitempty"`
	NonReplayableReasons []string     `json:"non_replayable_reasons,omitempty"`
	WeakAssertion        bool         `json:"weak_assertion,omitempty"`
	ContentType          string       `json:"content_type,omitempty"`
	Mutating             bool         `json:"mutating"`
	Expected             PoCAssertion `json:"expected"`
}

// ObservedHTTPResponse is the normalized outcome of replaying one PoCStep.
type ObservedHTTPResponse struct {
	StatusCode  int
	ContentType string
	Location    string
	Body        []byte
	LatencyMS   int64
	Error       string
}

// StepEvalResult is the secret-free deterministic evaluation of one replayed step.
type StepEvalResult struct {
	Index                   int      `json:"index"`
	BindingID               int64    `json:"binding_id"`
	Role                    string   `json:"role"`
	Method                  string   `json:"method"`
	Path                    string   `json:"path"`
	Passed                  bool     `json:"passed"`
	WeakAssertion           bool     `json:"weak_assertion,omitempty"`
	LatencyMS               int64    `json:"latency_ms"`
	ExpectedStatus          int      `json:"expected_status,omitempty"`
	ObservedStatus          int      `json:"observed_status,omitempty"`
	ExpectedContentType     string   `json:"expected_content_type,omitempty"`
	ObservedContentType     string   `json:"observed_content_type,omitempty"`
	ExpectedLocationPrefix  string   `json:"expected_location_prefix,omitempty"`
	ObservedLocationMatched *bool    `json:"observed_location_matched,omitempty"`
	MatchedMarkers          []string `json:"matched_markers,omitempty"`
	MissingMarkers          []string `json:"missing_markers,omitempty"`
	ForbiddenMarkersFound   []string `json:"forbidden_markers_found,omitempty"`
	ExpectedMinBytes        int      `json:"expected_min_bytes,omitempty"`
	ObservedBytes           int      `json:"observed_bytes"`
	FailureReasons          []string `json:"failure_reasons,omitempty"`
	Error                   string   `json:"error,omitempty"`
}

// MarshalPoCBundleJSON encodes b as deterministic, readable JSON without HTML
// escaping (so reflected HTML/XSS markers stay verbatim in poc.json).
func MarshalPoCBundleJSON(b *PoCBundle) ([]byte, error) {
	if b == nil {
		return nil, errors.New("nil poc bundle")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeHTTPBody decodes a single HTTP Content-Encoding layer (identity, none,
// gzip, deflate/zlib, or br) with a strict decoded byte cap to guard against
// decompression bombs.
func DecodeHTTPBody(contentEncoding string, r io.Reader, limit int) (out []byte, truncated bool, err error) {
	if limit <= 0 {
		limit = PoCMaxBodyBytes
	}
	coding := ""
	for part := range strings.SplitSeq(contentEncoding, ",") {
		switch v := strings.ToLower(strings.TrimSpace(part)); v {
		case "", "identity", "none":
		case "gzip", "deflate", "br":
			if coding != "" {
				return nil, false, errors.New("unsupported stacked content-encoding")
			}
			coding = v
		default:
			return nil, false, fmt.Errorf("unsupported content-encoding %q", v)
		}
	}
	br := bufio.NewReader(r)
	start, peekErr := br.Peek(2)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, bufio.ErrBufferFull) {
		return nil, false, peekErr
	}
	var zr io.Reader = br
	var closer io.Closer
	switch {
	case coding == "" || len(start) == 0:
	case coding == "gzip":
		gr, gerr := gzip.NewReader(br)
		if gerr != nil {
			return nil, false, fmt.Errorf("gzip body: %w", gerr)
		}
		zr, closer = gr, gr
	case coding == "br":
		zr = brotli.NewReader(br)
	case len(start) == 2 && start[0]&0x0f == 8 && start[0]>>4 <= 7 && (uint(start[0])<<8|uint(start[1]))%31 == 0:
		zlr, zerr := zlib.NewReader(br)
		if zerr != nil {
			return nil, false, fmt.Errorf("deflate body: %w", zerr)
		}
		zr, closer = zlr, zlr
	default:
		fr := flate.NewReader(br)
		zr, closer = fr, fr
	}
	if closer != nil {
		defer closer.Close()
	}
	out, err = io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	if err != nil {
		if coding != "" {
			return nil, false, fmt.Errorf("%s body: %w", coding, err)
		}
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// BuildPoCBundle compiles a secret-safe, executable PoC bundle from finding f
// and its bound traffic snapshots in store.
func BuildPoCBundle(f *db.DBFinding, store *Store, now time.Time) (*PoCBundle, error) {
	if f == nil {
		return nil, errors.New("finding is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	title := strings.TrimSpace(f.Name)
	if title == "" {
		title = strings.TrimSpace(f.VulnClass)
	}
	if title == "" {
		title = fmt.Sprintf("Finding #%d", f.ID)
	}
	sev := db.NormalizeSeverity(f.Severity)
	if sev == "" {
		sev = "info"
	}

	b := &PoCBundle{
		Schema:      PoCBundleSchema,
		FindingID:   f.ID,
		Title:       redactText(title),
		VulnClass:   strings.TrimSpace(f.VulnClass),
		Severity:    sev,
		ProofBasis:  buildProofBasis(f),
		GeneratedAt: now,
		Steps:       []PoCStep{},
	}

	if len(f.TrafficBindings) == 0 {
		b.Completeness = PoCCompletenessNarrativeOnly
		b.Warnings = []string{"no_bound_traffic"}
		return b, nil
	}

	warnings := newWarningSet()
	params := newParamRegistry()

	// Sort bindings stably so baseline/control steps come before proof,
	// verification, and supporting steps, preserving order within each role.
	ordered := slices.Clone(f.TrafficBindings)
	sort.SliceStable(ordered, func(i, j int) bool {
		return roleOrder(ordered[i].Role) < roleOrder(ordered[j].Role)
	})

	type rawBindingData struct {
		binding     db.FindingTrafficBinding
		parsedURL   *url.URL
		method      string
		badMethod   bool
		reqHeaders  []rawHeader
		respHeaders []rawHeader
		reqBody     []byte
		reqTrunc    bool
		reqDecoded  bool
		reqDecFail  bool
		respBody    []byte
		respBinary  bool
		respText    string
		respStatus  int
		respCT      string
	}

	var prepared []rawBindingData
	var baselineTexts []string
	var baselineObs []ObservedHTTPResponse

	for _, binding := range ordered {
		snap := binding.Snapshot
		ctLower := strings.ToLower(strings.TrimSpace(snap.ContentType))
		if ctLower == "websocket" || strings.Contains(ctLower, "text/event-stream") {
			warnings.add("skipped_stream_binding")
			continue
		}
		u, err := url.Parse(strings.TrimSpace(snap.URL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Hostname()) == "" {
			warnings.add("skipped_non_http_binding")
			continue
		}
		if len(prepared) >= PoCMaxSteps {
			warnings.add("steps_truncated")
			break
		}

		reqLine, reqHeaders := parseRawHead(snap.ReqHead)
		_, respHeaders := parseRawHead(snap.RespHead)

		rawMethod := strings.TrimSpace(snap.Method)
		if rawMethod == "" {
			if parts := strings.Fields(reqLine); len(parts) > 0 {
				rawMethod = parts[0]
			}
		}
		if rawMethod == "" {
			rawMethod = "GET"
		}
		badMethod := !isValidHTTPMethodToken(rawMethod)
		method := sanitizeHTTPMethodToken(rawMethod)

		reqCE := firstHeaderValue(reqHeaders, "content-encoding")
		reqBody, reqTrunc, reqErr := readSnapshotBodyBounded(store, snap, "request", reqCE, PoCMaxBodyBytes)
		reqDecoded := false
		reqDecFail := false
		if reqErr != nil {
			if isBlobStorageError(reqErr) {
				return nil, fmt.Errorf("read request body for binding %d: %w", binding.ID, reqErr)
			}
			// Unsupported or corrupt request Content-Encoding: do not export raw bytes unsanitized.
			reqDecFail = true
			reqBody = nil
		} else if strings.TrimSpace(reqCE) != "" && !isIdentityEncoding(reqCE) {
			reqDecoded = true
		}

		respCE := firstHeaderValue(respHeaders, "content-encoding")
		respBody, respTrunc, respErr := readSnapshotBodyBounded(store, snap, "response", respCE, PoCMaxBodyBytes)
		if respErr != nil {
			if isBlobStorageError(respErr) {
				return nil, fmt.Errorf("read response body for binding %d: %w", binding.ID, respErr)
			}
			warnings.add("response_decode_failed")
			respBody = nil
		}

		// Trim an incomplete trailing multibyte UTF-8 rune split by the 256 KiB cap
		// before binary/UTF-8 classification so truncated UTF-8 text keeps markers.
		if respTrunc && len(respBody) > 0 {
			respBody = trimTruncatedUTF8(respBody)
		}
		respBinary := len(respBody) > 0 && (bytes.IndexByte(respBody, 0) >= 0 || !utf8.Valid(respBody))
		respText := ""
		if !respBinary && len(respBody) > 0 {
			respText = string(respBody)
		}
		respStatus := db.ResponseStatus(snap.Status, snap.RespHead)
		respCT := normalizeContentType(firstHeaderValue(respHeaders, "content-type"))
		if respCT == "" && strings.TrimSpace(snap.RespHead) == "" && len(respBody) > 0 {
			respCT = normalizeContentType(snap.ContentType)
		}

		if strings.EqualFold(binding.Role, "baseline") {
			if respText != "" {
				baselineTexts = append(baselineTexts, respText)
			}
			baselineObs = append(baselineObs, ObservedHTTPResponse{
				StatusCode:  respStatus,
				ContentType: respCT,
				Location:    strings.TrimSpace(firstHeaderValue(respHeaders, "location")),
				Body:        respBody,
			})
		}

		prepared = append(prepared, rawBindingData{
			binding:     binding,
			parsedURL:   u,
			method:      method,
			badMethod:   badMethod,
			reqHeaders:  reqHeaders,
			respHeaders: respHeaders,
			reqBody:     reqBody,
			reqTrunc:    reqTrunc,
			reqDecoded:  reqDecoded,
			reqDecFail:  reqDecFail,
			respBody:    respBody,
			respBinary:  respBinary,
			respText:    respText,
			respStatus:  respStatus,
			respCT:      respCT,
		})
	}

	if len(prepared) == 0 {
		b.Completeness = PoCCompletenessNarrativeOnly
		warnings.add("no_bound_traffic")
		b.Warnings = warnings.list()
		return b, nil
	}

	findingQuotes := extractFindingCandidateQuotes(f)

	anyNonReplayable := false
	anyStrongProof := false
	hasExplicitProofRole := false
	proofBearingCount := 0
	primaryOrigin := ""

	for idx, item := range prepared {
		u := item.parsedURL
		scheme := strings.ToLower(u.Scheme)
		host := u.Hostname()
		port := parsePortOrDefault(scheme, u.Port())

		var nonReplayReasons []string
		addNonReplay := func(reason string) {
			if reason == "" {
				return
			}
			if !slices.Contains(nonReplayReasons, reason) {
				nonReplayReasons = append(nonReplayReasons, reason)
			}
			warnings.add(reason)
		}

		if item.badMethod {
			addNonReplay("invalid_http_method")
		}
		if u.User != nil {
			warnings.add("url_userinfo_stripped")
		}

		// Detect explicit Host-header overrides that differ from the URL authority
		// so host-header injection steps are never silently replayed to the wrong Host.
		if capturedHost := firstHeaderValue(item.reqHeaders, "host"); capturedHost != "" {
			if !hostHeaderMatchesAuthority(capturedHost, scheme, host, port) {
				addNonReplay("host_header_override")
			}
		}

		// Sanitize path segments and raw query preserving non-secret payload encoding.
		sanitizedPath, pathParamHit := sanitizeURLPathAndQuery(u, idx, params)
		if pathParamHit {
			warnings.add("credentials_parameterized")
		}

		origin := formatOrigin(scheme, host, port)
		rawTarget := origin + sanitizedPath

		// Sanitize headers, skipping hop-by-hop headers (and Content-Encoding if decoded)
		// and parameterizing credentials.
		headers, rawReqCT, reqCT, headerParamHit := sanitizeRequestHeaders(item.reqHeaders, item.reqDecoded, idx, params)
		if headerParamHit {
			warnings.add("credentials_parameterized")
		}

		// Sanitize request body with UTF-8 boundary trimming, multipart/XML/JSON/form
		// awareness, and fail-closed withholding for unsafe binary/unparseable bodies.
		var bodyText, bodyB64, bodyEncoding string
		if item.reqDecFail {
			addNonReplay("request_decode_failed")
		}
		if item.reqTrunc {
			addNonReplay("request_body_truncated")
		}
		if len(item.reqBody) > 0 && !item.reqDecFail {
			reqBytes := item.reqBody
			if item.reqTrunc {
				reqBytes = trimTruncatedUTF8(reqBytes)
			}
			bodyRes := sanitizeRequestBodyBytes(reqBytes, rawReqCT, reqCT, idx, params)
			if bodyRes.paramHit {
				warnings.add("credentials_parameterized")
			}
			if bodyRes.withheldReason != "" {
				addNonReplay(bodyRes.withheldReason)
			} else {
				bodyText = bodyRes.text
				bodyB64 = bodyRes.base64
				bodyEncoding = bodyRes.encoding
				if bodyB64 != "" {
					warnings.add("binary_body_base64")
				}
			}
		}

		mutating := !isSafeHTTPMethod(item.method)
		if mutating {
			warnings.add("non_idempotent_method")
		}

		role := strings.ToLower(strings.TrimSpace(item.binding.Role))
		if role == "" {
			role = "supporting"
		}
		isBaseline := role == "baseline"
		var contrastBodies []string
		if !isBaseline {
			contrastBodies = baselineTexts
		}
		expected := buildAssertion(item.respStatus, item.respCT, item.respHeaders, item.respBody, item.respText, item.respBinary, u, findingQuotes, contrastBodies)

		step := PoCStep{
			Index:                idx,
			BindingID:            item.binding.ID,
			SourceTrafficID:      item.binding.Snapshot.SourceTrafficID,
			Role:                 role,
			Note:                 truncateRunes(redactText(strings.TrimSpace(item.binding.Note)), 200),
			Method:               item.method,
			Scheme:               scheme,
			Host:                 host,
			Port:                 port,
			Path:                 sanitizedPath,
			RawTarget:            rawTarget,
			Headers:              headers,
			BodyText:             bodyText,
			BodyBase64:           bodyB64,
			BodyEncoding:         bodyEncoding,
			BodyTruncated:        item.reqTrunc,
			NonReplayable:        len(nonReplayReasons) > 0,
			NonReplayableReasons: nonReplayReasons,
			ContentType:          reqCT,
			Mutating:             mutating,
			Expected:             expected,
		}

		if step.NonReplayable {
			anyNonReplayable = true
		}

		// Evaluate non-baseline proof assertions against every recorded baseline
		// response. If a baseline satisfies the proof assertion, mark it weak so
		// normal behavior can never produce a false "reproduced" verdict.
		if !isBaseline && len(baselineObs) > 0 {
			for _, bo := range baselineObs {
				if EvaluatePoCStep(step, bo).Passed {
					step.WeakAssertion = true
					warnings.add("weak_assertions")
					break
				}
			}
		}

		if role == "proof" || role == "verification" {
			hasExplicitProofRole = true
			proofBearingCount++
			if primaryOrigin == "" {
				primaryOrigin = origin
			}
			if isStrongAssertion(step.Expected) && !step.WeakAssertion {
				anyStrongProof = true
			}
		} else if !isBaseline {
			proofBearingCount++
		}

		b.Steps = append(b.Steps, step)
	}

	if primaryOrigin == "" && len(b.Steps) > 0 {
		for _, s := range b.Steps {
			if s.Role != "baseline" {
				primaryOrigin = formatOrigin(s.Scheme, s.Host, s.Port)
				break
			}
		}
		if primaryOrigin == "" {
			primaryOrigin = formatOrigin(b.Steps[0].Scheme, b.Steps[0].Host, b.Steps[0].Port)
		}
	}
	b.TargetOrigin = primaryOrigin
	b.Parameters = params.list()

	// Fallback to supporting steps ONLY when no explicit proof/verification step
	// exists. Baseline steps never prove a vulnerability.
	if !hasExplicitProofRole {
		for _, s := range b.Steps {
			if s.Role != "baseline" && isStrongAssertion(s.Expected) && !s.WeakAssertion {
				anyStrongProof = true
				break
			}
		}
	}
	if proofBearingCount == 0 {
		warnings.add("no_proof_steps")
	}

	switch {
	case proofBearingCount == 0:
		b.Completeness = PoCCompletenessPartial
	case anyNonReplayable:
		b.Completeness = PoCCompletenessPartial
	case len(b.Parameters) > 0:
		b.Completeness = PoCCompletenessPartial
	case !anyStrongProof:
		warnings.add("weak_assertions")
		b.Completeness = PoCCompletenessPartial
	default:
		b.Completeness = PoCCompletenessExecutable
	}

	b.Warnings = warnings.list()
	return b, nil
}

// EvaluatePoCStep checks one live HTTP replay response against step.Expected.
func EvaluatePoCStep(step PoCStep, obs ObservedHTTPResponse) StepEvalResult {
	res := StepEvalResult{
		Index:                  step.Index,
		BindingID:              step.BindingID,
		Role:                   step.Role,
		Method:                 step.Method,
		Path:                   step.Path,
		WeakAssertion:          step.WeakAssertion,
		LatencyMS:              obs.LatencyMS,
		ExpectedStatus:         step.Expected.StatusCode,
		ObservedStatus:         obs.StatusCode,
		ExpectedContentType:    step.Expected.ContentTypePrefix,
		ObservedContentType:    normalizeContentType(obs.ContentType),
		ExpectedLocationPrefix: step.Expected.LocationPrefix,
		ExpectedMinBytes:       step.Expected.MinResponseBytes,
		ObservedBytes:          len(obs.Body),
	}

	if strings.TrimSpace(obs.Error) != "" {
		res.Error = truncateRunes(redactText(obs.Error), 300)
		res.Passed = false
		res.FailureReasons = []string{"transport_error"}
		return res
	}

	passed := true

	if step.Expected.StatusCode > 0 && obs.StatusCode != step.Expected.StatusCode {
		passed = false
		res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("status %d != expected %d", obs.StatusCode, step.Expected.StatusCode))
	}

	if step.Expected.ContentTypePrefix != "" {
		obsCT := normalizeContentType(obs.ContentType)
		if obsCT != step.Expected.ContentTypePrefix && !strings.HasPrefix(obsCT, step.Expected.ContentTypePrefix) {
			passed = false
			res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("content_type %q != expected %q", obsCT, step.Expected.ContentTypePrefix))
		}
	}

	if step.Expected.LocationPrefix != "" {
		loc := strings.TrimSpace(obs.Location)
		matched := loc != "" && strings.HasPrefix(loc, step.Expected.LocationPrefix)
		res.ObservedLocationMatched = &matched
		if !matched {
			passed = false
			res.FailureReasons = append(res.FailureReasons, "location header did not match expected prefix")
		}
	}

	if step.Expected.MinResponseBytes > 0 && len(obs.Body) < step.Expected.MinResponseBytes {
		passed = false
		res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("response size %d < min %d", len(obs.Body), step.Expected.MinResponseBytes))
	}

	bodyStr := string(obs.Body)
	for _, marker := range step.Expected.BodyContains {
		if strings.Contains(bodyStr, marker) {
			res.MatchedMarkers = append(res.MatchedMarkers, marker)
		} else {
			res.MissingMarkers = append(res.MissingMarkers, marker)
			passed = false
		}
	}
	if len(res.MissingMarkers) > 0 {
		res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("missing %d expected body marker(s)", len(res.MissingMarkers)))
	}

	for _, forbidden := range step.Expected.BodyNotContains {
		if strings.Contains(bodyStr, forbidden) {
			res.ForbiddenMarkersFound = append(res.ForbiddenMarkersFound, forbidden)
			passed = false
		}
	}
	if len(res.ForbiddenMarkersFound) > 0 {
		res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("matched %d forbidden body marker(s)", len(res.ForbiddenMarkersFound)))
	}

	res.Passed = passed
	return res
}

// EvaluatePoCVerdict aggregates per-step replay outcomes into a single verdict:
// "reproduced", "not_reproduced", or "inconclusive".
func EvaluatePoCVerdict(bundle *PoCBundle, results []StepEvalResult) (verdict string, summary string) {
	if bundle == nil || len(bundle.Steps) == 0 || len(results) == 0 {
		return PoCVerdictInconclusive, "no replayable steps were executed"
	}

	for _, r := range results {
		if r.Error != "" {
			return PoCVerdictInconclusive, fmt.Sprintf("step %d (%s %s) encountered a transport error", r.Index, r.Method, r.Path)
		}
	}

	hasExplicitProof := false
	for _, r := range results {
		if r.Role == "proof" || r.Role == "verification" {
			hasExplicitProof = true
			break
		}
	}

	proofTotal, proofPassed, strongProofPassed := 0, 0, 0
	baselineTotal, baselineFailed := 0, 0
	unexpectedGatewayError := false

	for _, r := range results {
		if r.Role == "baseline" {
			baselineTotal++
			if !r.Passed {
				baselineFailed++
			}
			continue
		}
		isProof := r.Role == "proof" || r.Role == "verification" || !hasExplicitProof
		if !isProof {
			continue
		}
		proofTotal++
		if r.Passed {
			proofPassed++
			if !r.WeakAssertion {
				strongProofPassed++
			}
		} else if isUnexpectedAvailabilityStatus(r.ExpectedStatus, r.ObservedStatus) {
			unexpectedGatewayError = true
		}
	}

	// Never treat baseline-only bundles as proof of reproduction or fix.
	if proofTotal == 0 {
		return PoCVerdictInconclusive, "no proof-bearing steps were executed"
	}
	// Baseline control failures invalidate both reproduced and fixed conclusions.
	if baselineTotal > 0 && baselineFailed > 0 {
		return PoCVerdictInconclusive, fmt.Sprintf("%d of %d baseline control step(s) failed; environment or authentication state may have changed", baselineFailed, baselineTotal)
	}
	if unexpectedGatewayError {
		return PoCVerdictInconclusive, "target returned an unexpected availability or rate-limit status (429/502/503/504)"
	}
	if proofPassed == proofTotal {
		if strongProofPassed == 0 {
			return PoCVerdictInconclusive, "proof assertions do not differentiate from recorded baseline responses"
		}
		return PoCVerdictReproduced, fmt.Sprintf("all %d proof step(s) matched recorded vulnerability assertions", proofTotal)
	}
	if proofPassed > 0 {
		return PoCVerdictInconclusive, fmt.Sprintf("partial proof match: %d of %d proof step(s) still matched vulnerability assertions", proofPassed, proofTotal)
	}
	return PoCVerdictNotReproduced, fmt.Sprintf("all %d proof step(s) no longer matched vulnerability assertions", proofTotal)
}

func isUnexpectedAvailabilityStatus(expected, observed int) bool {
	if observed == expected {
		return false
	}
	switch observed {
	case 429, 502, 503, 504:
		return true
	}
	return false
}

// ---------- Context-aware credential substitution (shared by server replay) ----------

var (
	reJSONNumberLiteral = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)
)

// ValidatePoCParamValue verifies that supplied value val is valid for param p's
// encoding context (e.g. strict JSON number or boolean when required).
func ValidatePoCParamValue(p PoCParam, val string) error {
	switch p.Encoding {
	case "json_number":
		if !reJSONNumberLiteral.MatchString(strings.TrimSpace(val)) {
			return fmt.Errorf("parameter %s requires a valid JSON number", p.Name)
		}
	case "json_bool":
		v := strings.TrimSpace(val)
		if v != "true" && v != "false" {
			return fmt.Errorf("parameter %s requires JSON boolean true or false", p.Name)
		}
	}
	return nil
}

// SubstitutePoCHeaderValue replaces {{ARTEX_POC_*}} placeholders literally in a header value.
func SubstitutePoCHeaderValue(val string, values map[string]string) string {
	return substituteWithEncoder(val, values, func(_ string, v string) string { return v })
}

// SubstitutePoCPath replaces {{ARTEX_POC_*}} placeholders in a request path and
// query string using URL path escaping before '?' and URL query escaping after '?'.
func SubstitutePoCPath(rawPath string, values map[string]string) string {
	if rawPath == "" || len(values) == 0 {
		return rawPath
	}
	pathPart, queryPart, hasQuery := strings.Cut(rawPath, "?")
	outPath := substituteWithEncoder(pathPart, values, func(_ string, v string) string {
		return url.PathEscape(v)
	})
	if !hasQuery {
		return outPath
	}
	outQuery := substituteWithEncoder(queryPart, values, func(_ string, v string) string {
		return url.QueryEscape(v)
	})
	return outPath + "?" + outQuery
}

// SubstitutePoCURL replaces {{ARTEX_POC_*}} placeholders in a full target URL
// using context-aware URL path/query escaping.
func SubstitutePoCURL(rawTarget string, values map[string]string) string {
	if rawTarget == "" || len(values) == 0 {
		return rawTarget
	}
	idx := strings.Index(rawTarget, "://")
	if idx < 0 {
		return SubstitutePoCPath(rawTarget, values)
	}
	afterScheme := rawTarget[idx+3:]
	slash := strings.IndexByte(afterScheme, '/')
	if slash < 0 {
		return rawTarget
	}
	origin := rawTarget[:idx+3+slash]
	rest := afterScheme[slash:]
	return origin + SubstitutePoCPath(rest, values)
}

// SubstitutePoCBody replaces {{ARTEX_POC_*}} placeholders in step.BodyText using
// context-appropriate encoding (form URL-encoding, JSON string escaping or raw
// validated JSON number/boolean, XML text escaping, or literal).
func SubstitutePoCBody(body, bodyEncoding string, params []PoCParam, values map[string]string) (string, error) {
	if body == "" || len(values) == 0 {
		return body, nil
	}
	paramEnc := make(map[string]string, len(params))
	for _, p := range params {
		paramEnc[p.Name] = p.Encoding
	}
	var firstErr error
	out := substituteWithEncoder(body, values, func(name, v string) string {
		switch bodyEncoding {
		case "form":
			return url.QueryEscape(v)
		case "json":
			switch paramEnc[name] {
			case "json_number":
				trimmed := strings.TrimSpace(v)
				if !reJSONNumberLiteral.MatchString(trimmed) {
					if firstErr == nil {
						firstErr = fmt.Errorf("parameter %s requires a valid JSON number", name)
					}
					return ""
				}
				return trimmed
			case "json_bool":
				trimmed := strings.TrimSpace(v)
				if trimmed != "true" && trimmed != "false" {
					if firstErr == nil {
						firstErr = fmt.Errorf("parameter %s requires JSON boolean true or false", name)
					}
					return ""
				}
				return trimmed
			default:
				return jsonEscapeInner(v)
			}
		case "xml":
			return xmlEscapeText(v)
		default:
			return v
		}
	})
	if firstErr != nil {
		return "", firstErr
	}
	return out, nil
}

func substituteWithEncoder(s string, values map[string]string, encode func(name, val string) string) string {
	if s == "" || len(values) == 0 {
		return s
	}
	return rePlaceholderTok.ReplaceAllStringFunc(s, func(match string) string {
		sub := rePlaceholderTok.FindStringSubmatch(match)
		if len(sub) == 2 {
			if val, ok := values[sub[1]]; ok {
				return encode(sub[1], val)
			}
		}
		return match
	})
}

func jsonEscapeInner(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	raw := strings.TrimSuffix(buf.String(), "\n")
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return raw[1 : len(raw)-1]
	}
	return raw
}

func xmlEscapeText(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&#39;",
	)
	return r.Replace(s)
}

// ---------- Python 3 standalone repro script renderer ----------

// RenderReproPython generates a standalone, stdlib-only Python 3 script that
// deterministically replays the bundle and exits 0 (reproduced), 1 (not
// reproduced / fix verified), or 2 (inconclusive / error / missing credential).
// All bundle data is embedded as pure base64 ASCII and decoded via
// json.loads(base64.b64decode(...)) so untrusted HTTP payloads can never inject
// Python syntax.
func RenderReproPython(b *PoCBundle) string {
	if b == nil {
		b = &PoCBundle{
			Schema:       PoCBundleSchema,
			Completeness: PoCCompletenessNarrativeOnly,
			Steps:        []PoCStep{},
		}
	}
	rawJSON, err := MarshalPoCBundleJSON(b)
	if err != nil {
		rawJSON = []byte(`{"schema":"artex.poc_bundle.v1","completeness":"narrative_only","steps":[]}`)
	}
	b64 := base64.StdEncoding.EncodeToString(rawJSON)

	var out strings.Builder
	out.WriteString("#!/usr/bin/env python3\n")
	out.WriteString("# ARTEX Proof-Carrying Reproduction Script (stdlib-only Python 3)\n")
	fmt.Fprintf(&out, "# Finding #%d: %s\n", b.FindingID, sanitizeSingleLineComment(b.Title))
	fmt.Fprintf(&out, "# Severity: %s | Completeness: %s\n", sanitizeSingleLineComment(b.Severity), sanitizeSingleLineComment(b.Completeness))
	if b.TargetOrigin != "" {
		fmt.Fprintf(&out, "# Target Origin: %s\n", sanitizeSingleLineComment(b.TargetOrigin))
	}
	if len(b.Parameters) > 0 {
		names := make([]string, 0, len(b.Parameters))
		for _, p := range b.Parameters {
			names = append(names, p.Name)
		}
		fmt.Fprintf(&out, "# Required env vars: %s\n", sanitizeSingleLineComment(strings.Join(names, ", ")))
	}
	out.WriteString("# Exit codes: 0 = REPRODUCED (vulnerable), 1 = NOT REPRODUCED (fix verified), 2 = INCONCLUSIVE / ERROR\n\n")

	out.WriteString("import argparse\n")
	out.WriteString("import base64\n")
	out.WriteString("import gzip\n")
	out.WriteString("import http.client\n")
	out.WriteString("import io\n")
	out.WriteString("import json\n")
	out.WriteString("import os\n")
	out.WriteString("import re\n")
	out.WriteString("import socket\n")
	out.WriteString("import ssl\n")
	out.WriteString("import sys\n")
	out.WriteString("import threading\n")
	out.WriteString("import time\n")
	out.WriteString("import urllib.parse\n")
	out.WriteString("import zlib\n\n")

	out.WriteString("MAX_BODY_BYTES = 262144\n\n")
	out.WriteString("_BUNDLE_B64 = (\n")
	for i := 0; i < len(b64); i += 76 {
		end := min(i+76, len(b64))
		fmt.Fprintf(&out, "    \"%s\"\n", b64[i:end])
	}
	out.WriteString(")\n")
	out.WriteString("BUNDLE = json.loads(base64.b64decode(_BUNDLE_B64).decode(\"utf-8\"))\n\n")

	out.WriteString(reproPythonRuntime)
	return out.String()
}

const reproPythonRuntime = `_PLACEHOLDER_RE = re.compile(r"\{\{(ARTEX_POC_[A-Z0-9_]+)\}\}")
_JSON_NUM_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$")


class UnsupportedEncodingError(ValueError):
    pass


class RequestDeadlineExceeded(TimeoutError):
    pass


def normalize_content_type(val):
    if not val:
        return ""
    return val.split(";", 1)[0].strip().lower()


def format_origin(scheme, host, port):
    is_default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if is_default:
        return f"{scheme}://{host_fmt}"
    return f"{scheme}://{host_fmt}:{port}"


def decode_body(raw, content_encoding):
    parts = [p.strip().lower() for p in (content_encoding or "").split(",") if p.strip()]
    codings = [p for p in parts if p not in ("identity", "none")]
    if not codings or not raw:
        return raw[:MAX_BODY_BYTES]
    if len(codings) > 1:
        raise UnsupportedEncodingError("unsupported_response_encoding")
    enc = codings[0]
    if enc == "gzip":
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return decomp.decompress(raw, MAX_BODY_BYTES)
        except zlib.error:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                return gz.read(MAX_BODY_BYTES)
    if enc == "deflate":
        try:
            decomp = zlib.decompressobj()
            return decomp.decompress(raw, MAX_BODY_BYTES)
        except zlib.error:
            decomp = zlib.decompressobj(-zlib.MAX_WBITS)
            return decomp.decompress(raw, MAX_BODY_BYTES)
    raise UnsupportedEncodingError("unsupported_response_encoding")


def parse_cli_headers(raw_headers):
    pairs = []
    by_lower = {}
    for item in raw_headers or []:
        if ":" not in item:
            raise ValueError("header must be formatted as Name:Value")
        name, val = item.split(":", 1)
        name = name.strip()
        if not name or any(c in name for c in "\r\n \t") or any(c in val for c in "\r\n\x00"):
            raise ValueError("invalid header name or value")
        val = val.strip()
        pairs.append((name, val))
        by_lower.setdefault(name.lower(), []).append((name, val))
    return pairs, by_lower


def xml_escape_text(val):
    return (
        val.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def substitute_with_encoder(text, values, encoder):
    if not text or not values:
        return text
    return _PLACEHOLDER_RE.sub(
        lambda m: encoder(m.group(1), values[m.group(1)]) if m.group(1) in values else m.group(0),
        text,
    )


def substitute_path(path_text, values):
    if not path_text or not values:
        return path_text
    if "?" in path_text:
        path_part, query_part = path_text.split("?", 1)
        p_out = substitute_with_encoder(path_part, values, lambda _n, v: urllib.parse.quote(v, safe=""))
        q_out = substitute_with_encoder(query_part, values, lambda _n, v: urllib.parse.quote_plus(v))
        return p_out + "?" + q_out
    return substitute_with_encoder(path_text, values, lambda _n, v: urllib.parse.quote(v, safe=""))


def substitute_body(body_text, body_encoding, param_encodings, values):
    if not body_text or not values:
        return body_text
    def encode(name, val):
        if body_encoding == "form":
            return urllib.parse.quote_plus(val)
        if body_encoding == "json":
            enc = param_encodings.get(name, "")
            if enc == "json_number":
                trimmed = val.strip()
                if not _JSON_NUM_RE.match(trimmed):
                    raise ValueError("invalid_json_number_param")
                return trimmed
            if enc == "json_bool":
                trimmed = val.strip()
                if trimmed not in ("true", "false"):
                    raise ValueError("invalid_json_bool_param")
                return trimmed
            return json.dumps(val, ensure_ascii=False)[1:-1]
        if body_encoding == "xml":
            return xml_escape_text(val)
        return val
    return substitute_with_encoder(body_text, values, encode)


def resolve_target(step, base_url):
    orig_scheme = (step.get("scheme") or "http").lower()
    orig_host = step.get("host") or ""
    orig_port = int(step.get("port") or (443 if orig_scheme == "https" else 80))
    orig_origin = format_origin(orig_scheme, orig_host, orig_port)
    if base_url:
        u = urllib.parse.urlsplit(base_url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("invalid --base-url (must be http:// or https://)")
        scheme = u.scheme.lower()
        host = u.hostname
        port = u.port or (443 if scheme == "https" else 80)
        prefix = u.path.rstrip("/")
        override_origin = format_origin(scheme, host, port)
        return scheme, host, port, prefix, orig_origin, override_origin
    return orig_scheme, orig_host, orig_port, "", orig_origin, ""


def remap_expected_location(exp_loc, orig_origin, override_origin):
    if not exp_loc or not override_origin or not orig_origin:
        return exp_loc
    if exp_loc == orig_origin or exp_loc.startswith(orig_origin + "/"):
        return override_origin + exp_loc[len(orig_origin):]
    return exp_loc


def read_response_bounded(conn, resp, deadline):
    chunks = []
    total = 0
    cap = MAX_BODY_BYTES + 1
    while total < cap:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RequestDeadlineExceeded("request_timeout")
        if conn.sock is not None:
            conn.sock.settimeout(remaining)
        want = min(8192, cap - total)
        part = resp.read1(want)
        if not part:
            break
        chunks.append(part)
        total += len(part)
    return b"".join(chunks)


def safe_error_label(exc):
    if isinstance(exc, (RequestDeadlineExceeded, TimeoutError, socket.timeout)):
        return "request_timeout"
    if isinstance(exc, UnsupportedEncodingError):
        return "unsupported_response_encoding"
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    return type(exc).__name__


def evaluate_step(step, status, content_type, location, body_bytes, latency_ms, err_msg, orig_origin="", override_origin=""):
    exp = step.get("expected") or {}
    res = {
        "index": step.get("index", 0),
        "binding_id": step.get("binding_id", 0),
        "role": step.get("role", "supporting"),
        "method": step.get("method", "GET"),
        "path": step.get("path", "/"),
        "passed": False,
        "weak_assertion": bool(step.get("weak_assertion", False)),
        "latency_ms": latency_ms,
        "expected_status": exp.get("status_code", 0),
        "observed_status": status,
        "expected_content_type": exp.get("content_type_prefix", ""),
        "observed_content_type": normalize_content_type(content_type),
        "observed_bytes": len(body_bytes),
        "failure_reasons": [],
    }
    if err_msg:
        res["error"] = err_msg
        res["failure_reasons"].append("transport_error")
        return res

    passed = True
    exp_status = exp.get("status_code") or 0
    if exp_status > 0 and status != exp_status:
        passed = False
        res["failure_reasons"].append(f"status {status} != expected {exp_status}")

    exp_ct = exp.get("content_type_prefix") or ""
    obs_ct = normalize_content_type(content_type)
    if exp_ct and obs_ct != exp_ct and not obs_ct.startswith(exp_ct):
        passed = False
        res["failure_reasons"].append(f"content_type {obs_ct!r} != expected {exp_ct!r}")

    exp_loc = remap_expected_location(exp.get("location_prefix") or "", orig_origin, override_origin)
    if exp_loc:
        matched = bool(location) and location.strip().startswith(exp_loc)
        res["expected_location_prefix"] = exp_loc
        res["observed_location_matched"] = matched
        if not matched:
            passed = False
            res["failure_reasons"].append("location header did not match expected prefix")

    min_bytes = exp.get("min_response_bytes") or 0
    if min_bytes > 0 and len(body_bytes) < min_bytes:
        passed = False
        res["failure_reasons"].append(f"response size {len(body_bytes)} < min {min_bytes}")

    body_text = body_bytes.decode("utf-8", errors="replace")
    matched_markers = []
    missing_markers = []
    for marker in exp.get("body_contains") or []:
        if marker in body_text:
            matched_markers.append(marker)
        else:
            missing_markers.append(marker)
            passed = False
    if matched_markers:
        res["matched_markers"] = matched_markers
    if missing_markers:
        res["missing_markers"] = missing_markers
        res["failure_reasons"].append(f"missing {len(missing_markers)} expected body marker(s)")

    forbidden_found = []
    for marker in exp.get("body_not_contains") or []:
        if marker in body_text:
            forbidden_found.append(marker)
            passed = False
    if forbidden_found:
        res["forbidden_markers_found"] = forbidden_found
        res["failure_reasons"].append(f"matched {len(forbidden_found)} forbidden body marker(s)")

    res["passed"] = passed
    return res


def evaluate_verdict(results):
    if not results:
        return "inconclusive", "no replayable steps were executed"
    for r in results:
        if r.get("error"):
            return "inconclusive", f"step {r['index']} ({r['method']} {r['path']}) encountered a transport error"

    has_explicit_proof = any(r.get("role") in ("proof", "verification") for r in results)
    proof_total = 0
    proof_passed = 0
    strong_proof_passed = 0
    baseline_total = 0
    baseline_failed = 0
    unexpected_gateway = False

    for r in results:
        role = r.get("role")
        if role == "baseline":
            baseline_total += 1
            if not r.get("passed"):
                baseline_failed += 1
            continue
        is_proof = role in ("proof", "verification") or (not has_explicit_proof)
        if not is_proof:
            continue
        proof_total += 1
        if r.get("passed"):
            proof_passed += 1
            if not r.get("weak_assertion"):
                strong_proof_passed += 1
        elif r.get("observed_status") in (429, 502, 503, 504) and r.get("observed_status") != r.get("expected_status"):
            unexpected_gateway = True

    if proof_total == 0:
        return "inconclusive", "no proof-bearing steps were executed"
    if baseline_total > 0 and baseline_failed > 0:
        return "inconclusive", f"{baseline_failed} of {baseline_total} baseline control step(s) failed"
    if unexpected_gateway:
        return "inconclusive", "target returned an unexpected availability or rate-limit status (429/502/503/504)"
    if proof_passed == proof_total:
        if strong_proof_passed == 0:
            return "inconclusive", "proof assertions do not differentiate from recorded baseline responses"
        return "reproduced", f"all {proof_total} proof step(s) matched recorded vulnerability assertions"
    if proof_passed > 0:
        return "inconclusive", f"partial proof match: {proof_passed} of {proof_total} proof step(s) still matched vulnerability assertions"
    return "not_reproduced", f"all {proof_total} proof step(s) no longer matched vulnerability assertions"


def emit_output(as_json, payload, text_lines):
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        for line in text_lines:
            print(line)


def main():
    parser = argparse.ArgumentParser(description="ARTEX deterministic PoC reproduction runner")
    parser.add_argument("--base-url", default="", help="Override target origin (e.g. https://staging.example.test)")
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds (default: 15)")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification (default: verify TLS)")
    parser.add_argument("--allow-mutating", "--yes", dest="allow_mutating", action="store_true", help="Allow mutating HTTP methods (POST/PUT/PATCH/DELETE)")
    parser.add_argument("--header", action="append", default=[], help="Extra or override header as Name:Value (repeatable)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    if args.timeout <= 0:
        print("Error: --timeout must be positive", file=sys.stderr)
        return 2

    steps = BUNDLE.get("steps") or []
    if not steps:
        msg = "bundle has no replayable HTTP steps (narrative_only)"
        emit_output(args.as_json, {"finding_id": BUNDLE.get("finding_id"), "verdict": "inconclusive", "summary": msg, "steps": []}, [f"INCONCLUSIVE: {msg}"])
        return 2

    # Refuse truncated or non-replayable steps before sending any traffic.
    non_replayable = []
    for s in steps:
        if s.get("body_truncated") or s.get("non_replayable"):
            reasons = list(s.get("non_replayable_reasons") or [])
            if s.get("body_truncated") and "request_body_truncated" not in reasons:
                reasons.append("request_body_truncated")
            non_replayable.append(f"step {s.get('index', 0)} ({', '.join(reasons) or 'non_replayable'})")
    if non_replayable:
        msg = "bundle contains non-replayable step(s): " + "; ".join(non_replayable)
        emit_output(args.as_json, {"finding_id": BUNDLE.get("finding_id"), "verdict": "inconclusive", "summary": msg, "steps": []}, [f"INCONCLUSIVE: {msg}"])
        return 2

    if not any(s.get("role") != "baseline" for s in steps):
        msg = "bundle has no proof-bearing HTTP steps (baseline only)"
        emit_output(args.as_json, {"finding_id": BUNDLE.get("finding_id"), "verdict": "inconclusive", "summary": msg, "steps": []}, [f"INCONCLUSIVE: {msg}"])
        return 2

    try:
        cli_header_pairs, cli_headers_by_lower = parse_cli_headers(args.header)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    mutating_methods = sorted({s.get("method", "POST") for s in steps if s.get("mutating")})
    if mutating_methods and not args.allow_mutating:
        msg = f"refusing mutating HTTP step(s) ({', '.join(mutating_methods)}); pass --allow-mutating or --yes to run"
        emit_output(args.as_json, {"finding_id": BUNDLE.get("finding_id"), "verdict": "inconclusive", "summary": msg, "steps": []}, [f"INCONCLUSIVE: {msg}"])
        return 2

    # Validate required parameterized credentials before sending any traffic.
    params = BUNDLE.get("parameters") or []
    header_param_counts = {}
    param_encodings = {}
    for p in params:
        param_encodings[p["name"]] = p.get("encoding") or ""
        hn = (p.get("header_name") or "").lower()
        if hn:
            header_param_counts[hn] = header_param_counts.get(hn, 0) + 1

    param_values = {}
    missing = []
    invalid_params = []
    for p in params:
        name = p["name"]
        val = os.environ.get(name, "")
        if not val:
            hn = (p.get("header_name") or "").lower()
            if hn and header_param_counts.get(hn, 0) == 1 and hn in cli_headers_by_lower:
                val = cli_headers_by_lower[hn][-1][1]
        if not val:
            if p.get("required", True):
                missing.append(name)
            continue
        enc = p.get("encoding") or ""
        if enc == "json_number" and not _JSON_NUM_RE.match(val.strip()):
            invalid_params.append(f"{name} (expected JSON number)")
            continue
        if enc == "json_bool" and val.strip() not in ("true", "false"):
            invalid_params.append(f"{name} (expected true/false)")
            continue
        if p.get("kind") in ("header", "cookie") and any(c in val for c in "\r\n\x00"):
            invalid_params.append(f"{name} (invalid header control characters)")
            continue
        param_values[name] = val

    if missing:
        msg = "missing required credential environment variable(s): " + ", ".join(missing)
        emit_output(args.as_json, {"finding_id": BUNDLE.get("finding_id"), "verdict": "inconclusive", "summary": msg, "missing_parameters": missing, "steps": []}, [f"INCONCLUSIVE: {msg}"])
        return 2
    if invalid_params:
        msg = "invalid credential parameter value(s): " + ", ".join(invalid_params)
        emit_output(args.as_json, {"finding_id": BUNDLE.get("finding_id"), "verdict": "inconclusive", "summary": msg, "steps": []}, [f"INCONCLUSIVE: {msg}"])
        return 2

    ssl_ctx = ssl.create_default_context()
    if args.insecure:
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    started = time.monotonic()
    results = []
    for step in steps:
        t0 = time.monotonic()
        deadline = t0 + args.timeout
        orig_origin = ""
        override_origin = ""
        try:
            scheme, host, port, prefix, orig_origin, override_origin = resolve_target(step, args.base_url)
            req_path = substitute_path(step.get("path") or "/", param_values)
            if prefix:
                if not req_path.startswith("/"):
                    req_path = "/" + req_path
                req_path = prefix + req_path

            # Preserve repeated headers; CLI --header overrides all values of matching name.
            send_pairs = []
            used_cli_keys = set()
            for h in step.get("headers") or []:
                hname = h["name"]
                lower = hname.lower()
                if lower in cli_headers_by_lower:
                    if lower not in used_cli_keys:
                        used_cli_keys.add(lower)
                        send_pairs.extend(cli_headers_by_lower[lower])
                    continue
                hval = substitute_with_encoder(h["value"], param_values, lambda _n, v: v)
                if any(c in hval for c in "\r\n\x00"):
                    raise ValueError("invalid_header_value")
                send_pairs.append((hname, hval))
            for hname, hval in cli_header_pairs:
                if hname.lower() not in used_cli_keys:
                    send_pairs.append((hname, hval))

            if step.get("body_base64"):
                body_bytes = base64.b64decode(step["body_base64"])
            elif step.get("body_text"):
                rendered_body = substitute_body(step["body_text"], step.get("body_encoding") or "", param_encodings, param_values)
                body_bytes = rendered_body.encode("utf-8")
            else:
                body_bytes = None

            rem = deadline - time.monotonic()
            if rem <= 0:
                raise RequestDeadlineExceeded("request_timeout")
            if scheme == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=rem, context=ssl_ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=rem)
            try:
                method = step.get("method", "GET")
                has_host = any(n.lower() == "host" for n, _ in send_pairs)
                has_ae = any(n.lower() == "accept-encoding" for n, _ in send_pairs)
                conn.putrequest(method, req_path, skip_host=has_host, skip_accept_encoding=has_ae)
                has_framing = any(n.lower() in ("content-length", "transfer-encoding") for n, _ in send_pairs)
                for hname, hval in send_pairs:
                    conn.putheader(hname, hval)
                if not has_framing:
                    if body_bytes is not None:
                        conn.putheader("Content-Length", str(len(body_bytes)))
                    elif method.upper() in ("POST", "PUT", "PATCH"):
                        conn.putheader("Content-Length", "0")
                conn.endheaders(body_bytes)
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise RequestDeadlineExceeded("request_timeout")
                active_sock = conn.sock
                if active_sock is not None:
                    active_sock.settimeout(rem)
                step_timed_out = [False]
                def _abort_on_deadline(sock=active_sock, flag=step_timed_out):
                    flag[0] = True
                    if sock is not None:
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        try:
                            sock.close()
                        except OSError:
                            pass
                watchdog = threading.Timer(max(0.0, rem), _abort_on_deadline)
                watchdog.daemon = True
                watchdog.start()
                try:
                    resp = conn.getresponse()
                    raw = read_response_bounded(conn, resp, deadline)
                    if step_timed_out[0] or time.monotonic() > deadline:
                        raise RequestDeadlineExceeded("request_timeout")
                except Exception:
                    if step_timed_out[0]:
                        raise RequestDeadlineExceeded("request_timeout")
                    raise
                finally:
                    watchdog.cancel()
                ct = resp.getheader("Content-Type", "")
                ce = resp.getheader("Content-Encoding", "")
                loc = resp.getheader("Location", "")
                decoded = decode_body(raw, ce)
                latency_ms = int((time.monotonic() - t0) * 1000)
                results.append(evaluate_step(step, resp.status, ct, loc, decoded, latency_ms, "", orig_origin, override_origin))
            finally:
                conn.close()
        except Exception as exc:
            latency_ms = int((time.monotonic() - t0) * 1000)
            results.append(evaluate_step(step, 0, "", "", b"", latency_ms, safe_error_label(exc), orig_origin, override_origin))

    verdict, summary = evaluate_verdict(results)
    duration_ms = int((time.monotonic() - started) * 1000)
    payload = {
        "finding_id": BUNDLE.get("finding_id"),
        "title": BUNDLE.get("title"),
        "verdict": verdict,
        "summary": summary,
        "duration_ms": duration_ms,
        "steps": results,
    }
    lines = [
        f"Finding #{BUNDLE.get('finding_id')}: {BUNDLE.get('title')}",
        f"Verdict: {verdict.upper()} ({summary})",
    ]
    for r in results:
        mark = "PASS" if r["passed"] else "FAIL"
        detail = ", ".join(r.get("failure_reasons") or [])
        suffix = f" -- {detail}" if detail else ""
        lines.append(
            f"  [{mark}] step {r['index']} ({r['role']}) {r['method']} {r['path']} "
            f"status={r['observed_status']}/{r['expected_status']} bytes={r['observed_bytes']} {r['latency_ms']}ms{suffix}"
        )
    emit_output(args.as_json, payload, lines)
    if verdict == "reproduced":
        return 0
    if verdict == "not_reproduced":
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
`

// ---------- POSIX sh curl repro script renderer ----------

// RenderReproShell generates a POSIX-compliant `#!/usr/bin/env sh` curl script
// using strict single-quote shell escaping for all untrusted HTTP data,
// per-step origins (overridden only when $1 or ARTEX_BASE_URL is set), stdin
// body piping (`--data-binary @-`) to prevent `@file` reads and ARG_MAX limits,
// context-aware POSIX encoding helpers, and `${VAR:?set VAR}` credential guards.
func RenderReproShell(b *PoCBundle) string {
	var out strings.Builder
	out.WriteString("#!/usr/bin/env sh\n")
	out.WriteString("set -eu\n")
	if b == nil {
		out.WriteString("printf 'No PoC bundle available\\n' >&2\n")
		out.WriteString("exit 2\n")
		return out.String()
	}

	out.WriteString("# ARTEX Proof-Carrying curl Reproduction Script\n")
	fmt.Fprintf(&out, "# Finding #%d: %s\n", b.FindingID, sanitizeSingleLineComment(b.Title))
	fmt.Fprintf(&out, "# Severity: %s | Completeness: %s\n", sanitizeSingleLineComment(b.Severity), sanitizeSingleLineComment(b.Completeness))

	if len(b.Steps) == 0 {
		out.WriteString("printf 'Bundle has no replayable HTTP steps (narrative_only)\\n' >&2\n")
		out.WriteString("exit 2\n")
		return out.String()
	}

	// Refuse truncated or non-replayable steps before emitting any network calls.
	var nonReplayMsgs []string
	for _, s := range b.Steps {
		if s.BodyTruncated || s.NonReplayable {
			reasons := slices.Clone(s.NonReplayableReasons)
			if s.BodyTruncated && !slices.Contains(reasons, "request_body_truncated") {
				reasons = append(reasons, "request_body_truncated")
			}
			if len(reasons) == 0 {
				reasons = []string{"non_replayable"}
			}
			nonReplayMsgs = append(nonReplayMsgs, fmt.Sprintf("step %d (%s)", s.Index, strings.Join(reasons, ", ")))
		}
	}
	if len(nonReplayMsgs) > 0 {
		fmt.Fprintf(&out, "printf 'Refusing replay: bundle contains non-replayable step(s): %%s\\n' %s >&2\n",
			shellSingleQuote(strings.Join(nonReplayMsgs, "; ")))
		out.WriteString("exit 2\n")
		return out.String()
	}

	hasProofBearing := false
	for _, s := range b.Steps {
		if s.Role != "baseline" {
			hasProofBearing = true
			break
		}
	}
	if !hasProofBearing {
		out.WriteString("printf 'Refusing replay: bundle has no proof-bearing HTTP steps (baseline only)\\n' >&2\n")
		out.WriteString("exit 2\n")
		return out.String()
	}

	out.WriteString("\n")
	out.WriteString("OVERRIDE_BASE_URL=${ARTEX_BASE_URL:-}\n")
	out.WriteString("if [ \"${1:-}\" != \"\" ]; then\n")
	out.WriteString("  OVERRIDE_BASE_URL=\"$1\"\n")
	out.WriteString("fi\n")
	out.WriteString("OVERRIDE_BASE_URL=${OVERRIDE_BASE_URL%/}\n")
	out.WriteString("TIMEOUT=${ARTEX_TIMEOUT:-15}\n\n")

	var mutatingMethods []string
	for _, s := range b.Steps {
		m := sanitizeHTTPMethodToken(s.Method)
		if s.Mutating && !slices.Contains(mutatingMethods, m) {
			mutatingMethods = append(mutatingMethods, m)
		}
	}
	if len(mutatingMethods) > 0 {
		out.WriteString("if [ \"${ALLOW_MUTATING:-0}\" != \"1\" ]; then\n")
		fmt.Fprintf(&out, "  printf 'Refusing mutating HTTP step(s) (%%s); re-run with ALLOW_MUTATING=1\\n' %s >&2\n",
			shellSingleQuote(strings.Join(mutatingMethods, ", ")))
		out.WriteString("  exit 2\n")
		out.WriteString("fi\n\n")
	}

	knownParams := make(map[string]bool, len(b.Parameters))
	paramEnc := make(map[string]string, len(b.Parameters))
	for _, p := range b.Parameters {
		if isValidParamEnvName(p.Name) {
			knownParams[p.Name] = true
			paramEnc[p.Name] = p.Encoding
			if p.Required {
				fmt.Fprintf(&out, ": \"${%s:?set %s}\"\n", p.Name, p.Name)
			}
		}
	}
	if len(b.Parameters) > 0 {
		out.WriteString("\n")
	}

	// Emit only the POSIX awk encoding helpers actually required by this bundle.
	needURL, needJSONStr, needJSONNum, needJSONBool, needXML := detectShellEncodingNeeds(b, knownParams, paramEnc)
	if needURL {
		out.WriteString(shellHelperURLEncode)
	}
	if needJSONStr {
		out.WriteString(shellHelperJSONEscape)
	}
	if needJSONNum {
		out.WriteString(shellHelperJSONNumber)
	}
	if needJSONBool {
		out.WriteString(shellHelperJSONBool)
	}
	if needXML {
		out.WriteString(shellHelperXMLEscape)
	}

	// Validate typed JSON parameters up front before any curl pipeline runs.
	validatedTyped := false
	for _, p := range b.Parameters {
		if !isValidParamEnvName(p.Name) {
			continue
		}
		switch p.Encoding {
		case "json_number":
			fmt.Fprintf(&out, "_ARTEX_V=\"${%s}\" artex_json_number >/dev/null\n", p.Name)
			validatedTyped = true
		case "json_bool":
			fmt.Fprintf(&out, "_ARTEX_V=\"${%s}\" artex_json_bool >/dev/null\n", p.Name)
			validatedTyped = true
		}
	}
	if validatedTyped {
		out.WriteString("\n")
	}

	for _, step := range b.Steps {
		method := sanitizeHTTPMethodToken(step.Method)
		stepOrigin := formatOrigin(step.Scheme, step.Host, parsePortOrDefault(step.Scheme, strconv.Itoa(step.Port)))
		stepPath := step.Path
		if !strings.HasPrefix(stepPath, "/") {
			stepPath = "/" + stepPath
		}

		fmt.Fprintf(&out, "# Step %d (%s): expected status %d\n", step.Index, sanitizeSingleLineComment(step.Role), step.Expected.StatusCode)
		fmt.Fprintf(&out, "printf '\\n=== Step %%d (%%s) %%s ===\\n' %d %s %s\n",
			step.Index,
			shellSingleQuote(step.Role),
			shellSingleQuote(method))
		fmt.Fprintf(&out, "STEP_ORIGIN=${OVERRIDE_BASE_URL:-%s}\n", shellSingleQuote(stepOrigin))

		targetExpr := `"$STEP_ORIGIN"` + shellQuotePathWithPlaceholders(stepPath, knownParams)

		var curlArgs strings.Builder
		curlArgs.WriteString("curl -sS -i --path-as-is --globoff --max-time \"$TIMEOUT\" -X ")
		curlArgs.WriteString(shellSingleQuote(method))
		for _, h := range step.Headers {
			headerLine := h.Name + ": " + h.Value
			curlArgs.WriteString(" \\\n  -H ")
			curlArgs.WriteString(shellQuoteWithPlaceholders(headerLine, knownParams))
		}

		hasBody := step.BodyBase64 != "" || step.BodyText != ""
		if hasBody {
			curlArgs.WriteString(" \\\n  --data-binary @-")
		}
		curlArgs.WriteString(" \\\n  ")
		curlArgs.WriteString(targetExpr)

		switch {
		case step.BodyBase64 != "":
			writeShellBase64HeredocPipe(&out, step.BodyBase64, curlArgs.String())
		case step.BodyText != "":
			writeShellTextBodyPipe(&out, step.BodyText, step.BodyEncoding, knownParams, paramEnc, curlArgs.String())
		default:
			out.WriteString(curlArgs.String())
			out.WriteString("\n\n")
		}
	}

	return out.String()
}

const shellHelperURLEncode = `artex_urlencode() {
  LC_ALL=C awk 'BEGIN{
    for(i=1;i<256;i++) ord[sprintf("%c",i)]=i
    s=ENVIRON["_ARTEX_V"]; out=""
    for(i=1;i<=length(s);i++){
      c=substr(s,i,1)
      if(c ~ /^[A-Za-z0-9._~-]$/) out=out c
      else out=out sprintf("%%%02X", ord[c])
    }
    printf "%s", out
  }'
}

`

const shellHelperJSONEscape = `artex_json_escape() {
  LC_ALL=C awk 'BEGIN{
    for(i=1;i<32;i++) ctrl[sprintf("%c",i)]=sprintf("\\u%04x",i)
    ctrl["\b"]="\\b"; ctrl["\f"]="\\f"; ctrl["\n"]="\\n"; ctrl["\r"]="\\r"; ctrl["\t"]="\\t"
    s=ENVIRON["_ARTEX_V"]; out=""
    for(i=1;i<=length(s);i++){
      c=substr(s,i,1)
      if(c=="\\") out=out "\\\\"
      else if(c=="\"") out=out "\\\""
      else if(c in ctrl) out=out ctrl[c]
      else out=out c
    }
    printf "%s", out
  }'
}

`

const shellHelperJSONNumber = `artex_json_number() {
  LC_ALL=C awk 'BEGIN{
    s=ENVIRON["_ARTEX_V"]
    gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, "", s)
    if(s !~ /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$/) exit 2
    printf "%s", s
  }'
}

`

const shellHelperJSONBool = `artex_json_bool() {
  LC_ALL=C awk 'BEGIN{
    s=ENVIRON["_ARTEX_V"]
    gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, "", s)
    if(s != "true" && s != "false") exit 2
    printf "%s", s
  }'
}

`

const shellHelperXMLEscape = `artex_xml_escape() {
  LC_ALL=C awk 'BEGIN{
    s=ENVIRON["_ARTEX_V"]; out=""
    for(i=1;i<=length(s);i++){
      c=substr(s,i,1)
      if(c=="&") out=out "&amp;"
      else if(c=="<") out=out "&lt;"
      else if(c==">") out=out "&gt;"
      else if(c=="\"") out=out "&quot;"
      else if(c=="\047") out=out "&#39;"
      else out=out c
    }
    printf "%s", out
  }'
}

`

func detectShellEncodingNeeds(b *PoCBundle, knownParams map[string]bool, paramEnc map[string]string) (needURL, needJSONStr, needJSONNum, needJSONBool, needXML bool) {
	for _, s := range b.Steps {
		for _, m := range rePlaceholderTok.FindAllStringSubmatch(s.Path, -1) {
			if len(m) == 2 && knownParams[m[1]] {
				needURL = true
			}
		}
		for _, m := range rePlaceholderTok.FindAllStringSubmatch(s.BodyText, -1) {
			if len(m) != 2 || !knownParams[m[1]] {
				continue
			}
			switch s.BodyEncoding {
			case "form":
				needURL = true
			case "json":
				switch paramEnc[m[1]] {
				case "json_number":
					needJSONNum = true
				case "json_bool":
					needJSONBool = true
				default:
					needJSONStr = true
				}
			case "xml":
				needXML = true
			}
		}
	}
	return
}

func writeShellBase64HeredocPipe(out *strings.Builder, b64, curlCmd string) {
	out.WriteString("base64 -d <<'ARTEX_BODY_EOF' | ")
	out.WriteString(curlCmd)
	out.WriteString("\n")
	for i := 0; i < len(b64); i += 76 {
		end := min(i+76, len(b64))
		out.WriteString(b64[i:end])
		out.WriteByte('\n')
	}
	out.WriteString("ARTEX_BODY_EOF\n\n")
}

// writeShellTextBodyPipe streams step.BodyText to curl via stdin (`--data-binary @-`)
// so payloads starting with '@' never read local files and bodies up to 256 KiB
// never hit ARG_MAX. Literal chunks use base64 heredocs when large or printf '%s'
// when short; placeholders invoke the context-appropriate POSIX encoding helper.
func writeShellTextBodyPipe(out *strings.Builder, body, bodyEncoding string, knownParams map[string]bool, paramEnc map[string]string, curlCmd string) {
	clean := strings.ReplaceAll(body, "\x00", "")
	locs := rePlaceholderTok.FindAllStringSubmatchIndex(clean, -1)
	hasKnown := false
	for _, loc := range locs {
		if knownParams[clean[loc[2]:loc[3]]] {
			hasKnown = true
			break
		}
	}
	if !hasKnown {
		writeShellBase64HeredocPipe(out, base64.StdEncoding.EncodeToString([]byte(clean)), curlCmd)
		return
	}

	writeLiteral := func(chunk string) {
		if chunk == "" {
			return
		}
		if len(chunk) <= 2048 {
			fmt.Fprintf(out, "  printf '%%s' %s\n", shellSingleQuote(chunk))
			return
		}
		b64 := base64.StdEncoding.EncodeToString([]byte(chunk))
		out.WriteString("  base64 -d <<'ARTEX_CHUNK_EOF'\n")
		for i := 0; i < len(b64); i += 76 {
			end := min(i+76, len(b64))
			out.WriteString(b64[i:end])
			out.WriteByte('\n')
		}
		out.WriteString("ARTEX_CHUNK_EOF\n")
	}

	out.WriteString("{\n")
	pos := 0
	for _, loc := range locs {
		varName := clean[loc[2]:loc[3]]
		if !knownParams[varName] || !isValidParamEnvName(varName) {
			continue
		}
		if loc[0] > pos {
			writeLiteral(clean[pos:loc[0]])
		}
		switch bodyEncoding {
		case "form":
			fmt.Fprintf(out, "  _ARTEX_V=\"${%s:?set %s}\" artex_urlencode\n", varName, varName)
		case "json":
			switch paramEnc[varName] {
			case "json_number":
				fmt.Fprintf(out, "  _ARTEX_V=\"${%s:?set %s}\" artex_json_number\n", varName, varName)
			case "json_bool":
				fmt.Fprintf(out, "  _ARTEX_V=\"${%s:?set %s}\" artex_json_bool\n", varName, varName)
			default:
				fmt.Fprintf(out, "  _ARTEX_V=\"${%s:?set %s}\" artex_json_escape\n", varName, varName)
			}
		case "xml":
			fmt.Fprintf(out, "  _ARTEX_V=\"${%s:?set %s}\" artex_xml_escape\n", varName, varName)
		default:
			fmt.Fprintf(out, "  printf '%%s' \"${%s:?set %s}\"\n", varName, varName)
		}
		pos = loc[1]
	}
	if pos < len(clean) {
		writeLiteral(clean[pos:])
	}
	out.WriteString("} | ")
	out.WriteString(curlCmd)
	out.WriteString("\n\n")
}

// ---------- Internal compilation, redaction, and assertion helpers ----------

type rawHeader struct {
	name  string
	value string
}

type warningSet struct {
	seen map[string]bool
	out  []string
}

func newWarningSet() *warningSet {
	return &warningSet{seen: map[string]bool{}}
}

func (w *warningSet) add(code string) {
	if code == "" || w.seen[code] {
		return
	}
	w.seen[code] = true
	w.out = append(w.out, code)
}

func (w *warningSet) list() []string {
	if len(w.out) == 0 {
		return nil
	}
	return slices.Clone(w.out)
}

type paramRegistry struct {
	byKey    map[string]int // dedup key -> index in params
	counters map[string]int // prefix -> next 1-based counter
	params   []PoCParam
}

func newParamRegistry() *paramRegistry {
	return &paramRegistry{
		byKey:    map[string]int{},
		counters: map[string]int{},
	}
}

func (r *paramRegistry) register(prefix, kind, headerName, fieldName, scheme, encoding, description, rawSecret string, stepIdx int) string {
	// Keep typed JSON primitives distinct from text secrets while deduplicating
	// identical secrets within the same category.
	encGroup := "text"
	if encoding == "json_number" || encoding == "json_bool" {
		encGroup = encoding
	}
	sum := sha256.Sum256([]byte(rawSecret))
	key := prefix + "\x00" + strings.ToLower(headerName) + "\x00" + strings.ToLower(fieldName) + "\x00" + encGroup + "\x00" + hex.EncodeToString(sum[:])
	if idx, ok := r.byKey[key]; ok {
		if !slices.Contains(r.params[idx].StepIndices, stepIdx) {
			r.params[idx].StepIndices = append(r.params[idx].StepIndices, stepIdx)
		}
		return r.params[idx].Name
	}
	r.counters[prefix]++
	name := fmt.Sprintf("%s_%d", prefix, r.counters[prefix])
	r.byKey[key] = len(r.params)
	r.params = append(r.params, PoCParam{
		Name:        name,
		Kind:        kind,
		HeaderName:  headerName,
		FieldName:   fieldName,
		Scheme:      scheme,
		Encoding:    encoding,
		Required:    true,
		Description: description,
		StepIndices: []int{stepIdx},
	})
	return name
}

func (r *paramRegistry) list() []PoCParam {
	if len(r.params) == 0 {
		return nil
	}
	return slices.Clone(r.params)
}

func roleOrder(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "baseline":
		return 0
	case "proof":
		return 1
	case "verification":
		return 2
	default:
		return 3
	}
}

func isSafeHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// isValidHTTPMethodToken requires a plain ASCII alphabetic/hyphen HTTP method
// token (no quotes, backticks, whitespace, or shell metacharacters).
func isValidHTTPMethodToken(method string) bool {
	if method == "" || len(method) > 32 {
		return false
	}
	for i := 0; i < len(method); i++ {
		c := method[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func sanitizeHTTPMethodToken(method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	var b strings.Builder
	for i := 0; i < len(method); i++ {
		c := method[i]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "GET"
	}
	return b.String()
}

func parsePortOrDefault(scheme, rawPort string) int {
	if rawPort != "" {
		if p, err := strconv.Atoi(rawPort); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	if scheme == "https" {
		return 443
	}
	return 80
}

func formatOrigin(scheme, host string, port int) string {
	isDefault := (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
	if isDefault {
		if strings.Contains(host, ":") {
			return fmt.Sprintf("%s://[%s]", scheme, host)
		}
		return fmt.Sprintf("%s://%s", scheme, host)
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
}

func hostHeaderMatchesAuthority(capturedHost, scheme, urlHost string, urlPort int) bool {
	capturedHost = strings.TrimSpace(capturedHost)
	if capturedHost == "" {
		return true
	}
	h := capturedHost
	p := parsePortOrDefault(scheme, "")
	if parsedHost, parsedPort, err := net.SplitHostPort(capturedHost); err == nil {
		h = parsedHost
		if pn, perr := strconv.Atoi(parsedPort); perr == nil && pn > 0 && pn <= 65535 {
			p = pn
		} else {
			return false
		}
	} else {
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	}
	return strings.EqualFold(strings.TrimSuffix(h, "."), strings.TrimSuffix(urlHost, ".")) && p == urlPort
}

func parseRawHead(head string) (firstLine string, headers []rawHeader) {
	if strings.TrimSpace(head) == "" {
		return "", nil
	}
	normalized := strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	firstLine = strings.TrimSpace(lines[0])
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && len(headers) > 0 {
			headers[len(headers)-1].value += " " + strings.TrimSpace(line)
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, " \t\r\n") {
			continue
		}
		headers = append(headers, rawHeader{name: name, value: strings.TrimSpace(val)})
	}
	return firstLine, headers
}

func firstHeaderValue(headers []rawHeader, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.name, name) {
			return h.value
		}
	}
	return ""
}

func normalizeContentType(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if semi := strings.IndexByte(raw, ';'); semi >= 0 {
		raw = raw[:semi]
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func isIdentityEncoding(ce string) bool {
	for part := range strings.SplitSeq(ce, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "", "identity", "none":
		default:
			return false
		}
	}
	return true
}

// trimTruncatedUTF8 drops an incomplete trailing multibyte UTF-8 rune split by
// a byte cap while leaving NUL-containing buffers and genuinely invalid UTF-8
// (binary payloads, stray 0xFF/0x80 bytes, or invalid bytes earlier in b)
// untouched.
func trimTruncatedUTF8(b []byte) []byte {
	if len(b) == 0 || bytes.IndexByte(b, 0) >= 0 || utf8.Valid(b) {
		return b
	}
	cut := len(b) - 1
	for cut > 0 && len(b)-cut < utf8.UTFMax && (b[cut]&0xC0) == 0x80 {
		cut--
	}
	tail := b[cut:]
	if len(tail) >= utf8.UTFMax || !utf8.RuneStart(tail[0]) || utf8.FullRune(tail) {
		return b
	}
	b0 := tail[0]
	var expectedLen int
	switch {
	case b0 >= 0xC2 && b0 <= 0xDF:
		expectedLen = 2
	case b0 >= 0xE0 && b0 <= 0xEF:
		expectedLen = 3
	case b0 >= 0xF0 && b0 <= 0xF4:
		expectedLen = 4
	default:
		return b
	}
	if len(tail) >= expectedLen {
		return b
	}
	if len(tail) >= 2 {
		b1 := tail[1]
		if (b0 == 0xE0 && b1 < 0xA0) || (b0 == 0xED && b1 >= 0xA0) ||
			(b0 == 0xF0 && b1 < 0x90) || (b0 == 0xF4 && b1 >= 0x90) {
			return b
		}
	}
	if cut > 0 && utf8.Valid(b[:cut]) {
		return b[:cut]
	}
	return b
}

type blobStorageError struct{ err error }

func (e blobStorageError) Error() string { return e.err.Error() }
func (e blobStorageError) Unwrap() error { return e.err }

func isBlobStorageError(err error) bool {
	var bse blobStorageError
	return errors.As(err, &bse)
}

func readSnapshotBodyBounded(store *Store, snap db.TrafficEvidenceSnapshot, side, contentEncoding string, limit int) ([]byte, bool, error) {
	length := snap.ReqLen
	if side == "response" {
		length = snap.RespLen
	}
	if store == nil {
		if length == 0 {
			return nil, false, nil
		}
		return nil, false, blobStorageError{err: errors.New("evidence store unavailable for non-empty body")}
	}
	f, _, err := store.OpenBody(snap, side)
	if err != nil {
		return nil, false, blobStorageError{err: err}
	}
	defer f.Close()
	if strings.TrimSpace(contentEncoding) != "" && !isIdentityEncoding(contentEncoding) {
		return DecodeHTTPBody(contentEncoding, f, limit)
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, false, blobStorageError{err: err}
	}
	if len(raw) > limit {
		return raw[:limit], true, nil
	}
	return raw, false, nil
}

func isHopByHopHeader(lower string) bool {
	if strings.HasPrefix(lower, "proxy-") {
		return true
	}
	switch lower {
	case "host", "content-length", "transfer-encoding", "connection",
		"keep-alive", "upgrade", "te", "trailer", "accept-encoding":
		return true
	}
	return false
}

// classifySensitiveHeader returns (prefix, kind, scheme, sensitive) for sensitive request headers.
func classifySensitiveHeader(name, value string) (prefix, kind, scheme string, sensitive bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization":
		if sp := strings.IndexByte(value, ' '); sp > 0 && sp <= 24 {
			cand := strings.TrimSpace(value[:sp])
			if isASCIIWord(cand) {
				scheme = cand
			}
		}
		return "ARTEX_POC_AUTH_HEADER", "header", scheme, true
	case "cookie":
		return "ARTEX_POC_COOKIE", "cookie", "", true
	case "x-api-key", "api-key", "apikey", "x-apikey", "x-goog-api-key", "ocp-apim-subscription-key", "x-functions-key":
		return "ARTEX_POC_API_KEY", "header", "", true
	case "x-csrf-token", "x-xsrf-token", "csrf-token", "xsrf-token", "x-csrftoken", "anti-csrf-token":
		return "ARTEX_POC_CSRF_TOKEN", "header", "", true
	case "x-auth-token", "x-access-token", "x-session-token", "x-session-id", "x-token",
		"auth-token", "access-token", "session-token", "private-token", "x-gitlab-token",
		"x-github-token", "x-vault-token", "x-amz-security-token", "x-aws-security-token":
		return "ARTEX_POC_AUTH_TOKEN", "header", "", true
	}

	// Non-secret standard browser/CORS/security headers.
	if strings.HasPrefix(lower, "sec-fetch-") || strings.HasPrefix(lower, "sec-ch-") ||
		strings.HasPrefix(lower, "access-control-") || lower == "content-security-policy" ||
		lower == "strict-transport-security" || lower == "cache-control" ||
		lower == "accept" || lower == "accept-language" || lower == "user-agent" ||
		lower == "content-type" || lower == "origin" || lower == "referer" {
		if looksLikeSecretValue(value) {
			return "ARTEX_POC_SECRET_HEADER", "header", "", true
		}
		return "", "", "", false
	}

	// Name-based catch-all for custom auth/session/token/secret headers.
	for _, kw := range []string{"auth", "cookie", "token", "secret", "apikey", "api-key", "password", "passwd", "credential", "session", "jwt", "bearer", "csrf", "xsrf", "signature"} {
		if strings.Contains(lower, kw) {
			return "ARTEX_POC_AUTH_TOKEN", "header", "", true
		}
	}

	// Value-based catch-all for arbitrary header carrying a secret token.
	if looksLikeSecretValue(value) {
		return "ARTEX_POC_SECRET_HEADER", "header", "", true
	}
	return "", "", "", false
}

func isASCIIWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func sanitizeRequestHeaders(in []rawHeader, dropContentEncoding bool, stepIdx int, params *paramRegistry) (out []PoCHeader, rawContentType, contentType string, paramHit bool) {
	for _, h := range in {
		lower := strings.ToLower(h.name)
		if isHopByHopHeader(lower) {
			continue
		}
		if dropContentEncoding && lower == "content-encoding" {
			continue
		}
		if lower == "content-type" {
			rawContentType = h.value
			contentType = normalizeContentType(h.value)
		}
		if prefix, kind, scheme, sensitive := classifySensitiveHeader(h.name, h.value); sensitive {
			if strings.TrimSpace(h.value) == "" {
				continue
			}
			desc := fmt.Sprintf("Value for request header %s", h.name)
			if scheme != "" {
				desc = fmt.Sprintf("Value for request header %s (e.g. %s <token>)", h.name, scheme)
			}
			envName := params.register(prefix, kind, h.name, "", scheme, "literal", desc, h.value, stepIdx)
			out = append(out, PoCHeader{
				Name:          h.name,
				Value:         "{{" + envName + "}}",
				Parameterized: true,
				ParamName:     envName,
			})
			paramHit = true
			continue
		}

		// Sanitize Referer URLs so credentials or secret query params in Referer never leak.
		val := h.value
		if lower == "referer" {
			val = redactURLString(val)
		} else if redacted := sourceintel.RedactSecrets(val); redacted != val {
			envName := params.register("ARTEX_POC_SECRET_HEADER", "header", h.name, "", "", "literal", fmt.Sprintf("Value for request header %s", h.name), h.value, stepIdx)
			out = append(out, PoCHeader{
				Name:          h.name,
				Value:         "{{" + envName + "}}",
				Parameterized: true,
				ParamName:     envName,
			})
			paramHit = true
			continue
		}
		out = append(out, PoCHeader{Name: h.name, Value: val})
	}
	return out, rawContentType, contentType, paramHit
}

func sanitizeURLPathAndQuery(u *url.URL, stepIdx int, params *paramRegistry) (string, bool) {
	paramHit := false
	rawPath := u.EscapedPath()
	if rawPath == "" {
		rawPath = "/"
	}
	// Check path segments for high-confidence secret tokens (e.g. JWT or vendor token in URL path).
	segs := strings.Split(rawPath, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			decoded = seg
		}
		if looksLikeHighConfidenceSecretToken(decoded) {
			envName := params.register("ARTEX_POC_PATH_TOKEN", "path", "", "", "", "url_path", "Secret token in URL path segment", decoded, stepIdx)
			segs[i] = "{{" + envName + "}}"
			paramHit = true
		}
	}
	rawPath = strings.Join(segs, "/")

	if u.RawQuery == "" {
		return rawPath, paramHit
	}

	parts := strings.Split(u.RawQuery, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		kRaw, vRaw, hasEq := strings.Cut(part, "=")
		if !hasEq || vRaw == "" {
			continue
		}
		kDec, err := url.QueryUnescape(kRaw)
		if err != nil {
			kDec = kRaw
		}
		vDec, err := url.QueryUnescape(vRaw)
		if err != nil {
			vDec = vRaw
		}
		if isSensitiveFieldName(kDec) || looksLikeSecretValue(vDec) {
			prefix := queryParamPrefix(kDec)
			envName := params.register(prefix, "query", "", kDec, "", "url_query", fmt.Sprintf("Secret value for query parameter %q", kDec), vDec, stepIdx)
			parts[i] = kRaw + "={{" + envName + "}}"
			paramHit = true
		}
	}
	return rawPath + "?" + strings.Join(parts, "&"), paramHit
}

func queryParamPrefix(field string) string {
	lower := strings.ToLower(strings.TrimSpace(field))
	switch {
	case strings.Contains(lower, "api") && strings.Contains(lower, "key"):
		return "ARTEX_POC_API_KEY"
	case strings.Contains(lower, "csrf") || strings.Contains(lower, "xsrf"):
		return "ARTEX_POC_CSRF_TOKEN"
	case strings.Contains(lower, "pass") || lower == "pwd" || lower == "pw":
		return "ARTEX_POC_PASSWORD"
	case strings.Contains(lower, "cookie") || strings.Contains(lower, "session") || lower == "sid":
		return "ARTEX_POC_SESSION"
	case strings.Contains(lower, "token") || strings.Contains(lower, "jwt") || strings.Contains(lower, "auth"):
		return "ARTEX_POC_TOKEN"
	default:
		return "ARTEX_POC_SECRET"
	}
}

var sensitiveNameReplacer = strings.NewReplacer("_", "", "-", "")

func isPaginationTokenPrefix(prefixLower string) bool {
	switch prefixLower {
	case "next", "prev", "previous", "page", "nextpage", "prevpage", "previouspage",
		"next_page", "prev_page", "previous_page", "next-page", "prev-page", "previous-page",
		"cursor", "continuation", "resume", "sync", "scroll", "offset", "batch":
		return true
	}
	return false
}

func isPaginationTokenField(name string) bool {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if strings.HasSuffix(lower, "_token") {
		return isPaginationTokenPrefix(lower[:len(lower)-len("_token")])
	}
	if strings.HasSuffix(lower, "-token") {
		return isPaginationTokenPrefix(lower[:len(lower)-len("-token")])
	}
	if len(trimmed) > len("Token") && strings.HasSuffix(trimmed, "Token") {
		return isPaginationTokenPrefix(strings.ToLower(trimmed[:len(trimmed)-len("Token")]))
	}
	return false
}

func isSensitiveFieldName(name string) bool {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return false
	}
	compact := lower
	if strings.ContainsAny(lower, "_-") {
		compact = sensitiveNameReplacer.Replace(lower)
	}
	// Exact matches on separator-normalized names (covers camelCase, snake_case,
	// and kebab-case credential aliases without false positives on counters/policies
	// like tokenCount, maxTokens, passwordPolicy, passwordMinLength, secretCount, keyCount).
	switch compact {
	case "password", "passwords", "passwd", "pwd", "pw", "pass", "passphrase",
		"newpassword", "oldpassword", "currentpassword", "confirmpassword", "userpassword", "adminpassword",
		"secret", "secrets", "apisecret", "clientsecret", "appsecret", "webhooksecret", "sharedsecret", "signingsecret", "authsecret",
		"apikey", "xapikey", "accesskey", "secretkey", "privatekey", "subscriptionkey", "signingkey", "masterkey", "encryptionkey",
		"token", "tokens", "apitoken", "accesstoken", "refreshtoken", "idtoken", "authtoken",
		"sessiontoken", "bearertoken", "resettoken", "verifytoken", "oauthtoken", "jwttoken",
		"csrf", "xsrf", "csrftoken", "xsrftoken", "authenticitytoken",
		"cookie", "cookies", "session", "sessionid", "sid", "phpsessid", "jsessionid",
		"authorization", "auth", "jwt", "credential", "credentials",
		"xamzsignature", "xamzsecuritytoken", "xamzcredential", "sig", "signature":
		return true
	}
	for _, suffix := range []string{"_password", "_passwd", "_pwd", "_pw", "_pass", "_secret", "_token", "_api_key", "_apikey", "_jwt", "_cookie", "_session_id", "_private_key", "_secret_key", "_access_key", "_signing_key", "_master_key", "_encryption_key", "_credential", "_credentials"} {
		if strings.HasSuffix(lower, suffix) {
			if suffix == "_token" && isPaginationTokenPrefix(lower[:len(lower)-len(suffix)]) {
				return false
			}
			return true
		}
	}
	for _, suffix := range []string{"-password", "-passwd", "-pwd", "-pw", "-pass", "-secret", "-token", "-api-key", "-apikey", "-jwt", "-cookie", "-session", "-session-id", "-private-key", "-secret-key", "-access-key", "-signing-key", "-master-key", "-encryption-key", "-credential", "-credentials", "-signature"} {
		if strings.HasSuffix(lower, suffix) {
			if suffix == "-token" && isPaginationTokenPrefix(lower[:len(lower)-len(suffix)]) {
				return false
			}
			return true
		}
	}
	// CamelCase credential suffixes (e.g. myApiToken, userPassword, userPass, serviceSecretKey),
	// excluding boolean/counter/pagination prefixes (has*, is*, max*, nextToken, pageToken, etc.).
	for _, camelSuffix := range []string{"Password", "Passwd", "Pass", "Secret", "Token", "ApiKey", "APIKey", "PrivateKey", "SecretKey", "AccessKey", "SigningKey", "MasterKey", "EncryptionKey", "Credential", "Credentials"} {
		if len(trimmed) > len(camelSuffix) && strings.HasSuffix(trimmed, camelSuffix) {
			prefixLower := strings.ToLower(trimmed[:len(trimmed)-len(camelSuffix)])
			switch prefixLower {
			case "has", "is", "no", "min", "max", "num", "count", "allow", "can", "skip", "enable", "require", "use", "show", "by":
				return false
			}
			if camelSuffix == "Token" && isPaginationTokenPrefix(prefixLower) {
				return false
			}
			return true
		}
	}
	return false
}

type sanitizedBodyResult struct {
	text           string
	base64         string
	encoding       string
	paramHit       bool
	withheldReason string
}

// sanitizeRequestBodyBytes handles multipart, binary safety screening, JSON
// (including duplicate-key/NDJSON detection and non-string credentials), form,
// XML, and generic text bodies. Any body that cannot be proven secret-free or
// safely parameterized is withheld (withheldReason != "") instead of leaking
// raw credentials or emitting literal "[REDACTED]".
func sanitizeRequestBodyBytes(raw []byte, rawContentType, contentType string, stepIdx int, params *paramRegistry) sanitizedBodyResult {
	// Multipart may mix UTF-8 credential fields with binary file parts; inspect
	// multipart before generic binary screening.
	if strings.HasPrefix(contentType, "multipart/") || looksLikeMultipartBytes(raw) {
		return sanitizeMultipartBody(raw, rawContentType, stepIdx, params)
	}

	// Binary body screening: never export unsanitized binary bytes carrying secrets.
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		if !isBinaryBodySafe(raw, contentType) {
			return sanitizedBodyResult{withheldReason: "binary_body_withheld"}
		}
		return sanitizedBodyResult{base64: base64.StdEncoding.EncodeToString(raw)}
	}

	body := string(raw)
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return sanitizedBodyResult{text: body, encoding: "text"}
	}

	// JSON request body: always inspect JSON-shaped bodies regardless of declared
	// Content-Type so mislabelled JSON payloads (e.g. application/javascript with
	// \uXXXX-escaped keys) still go through JSON sanitization. If structural
	// inspection fails, fail closed for declared JSON, empty/generic media types,
	// bodies carrying sensitive tokens, or non-GraphQL types with escape sequences
	// (e.g. application/javascript carrying \x77 or \u). Only application/graphql
	// uses the token-level GraphQL Unicode/comment/identifier safety check before
	// falling through to text sanitization.
	isDeclaredJSON := strings.Contains(contentType, "json")
	isGenericCT := contentType == "" || contentType == "text/plain" || contentType == "application/octet-stream"
	if isDeclaredJSON || looksLikeJSONBody(trimmed) {
		hasDupOrTrailing, hasSensitiveToken, validJSON := inspectJSONStructure(body)
		if !validJSON {
			if isDeclaredJSON || isGenericCT || hasSensitiveToken {
				return sanitizedBodyResult{withheldReason: "json_parse_failed"}
			}
			if contentType == "application/graphql" {
				cleaned, unsafe := sanitizeGraphQLBody(body)
				if unsafe {
					return sanitizedBodyResult{withheldReason: "json_parse_failed"}
				}
				return sanitizedBodyResult{text: cleaned, encoding: "text"}
			} else if strings.Contains(body, `\`) || strings.Contains(contentType, "javascript") || decodedTextHasSensitiveKeyOrSecret(body) {
				return sanitizedBodyResult{withheldReason: "json_parse_failed"}
			}
		} else {
			var parsed any
			dec := json.NewDecoder(strings.NewReader(body))
			dec.UseNumber()
			if err := dec.Decode(&parsed); err != nil {
				return sanitizedBodyResult{withheldReason: "json_parse_failed"}
			}
			// If duplicate keys or trailing JSON values exist alongside any
			// sensitive key (even across shadowed/escaped duplicates) or secret,
			// fail closed rather than silently rewriting the payload.
			if hasDupOrTrailing {
				if hasSensitiveToken || jsonContainsSensitiveData(body, parsed) || hasResidualSecret(body) {
					return sanitizedBodyResult{withheldReason: "duplicate_or_multi_value_json"}
				}
				return sanitizedBodyResult{text: body, encoding: "json"}
			}
			sentinelPrefix := uniqueJSONSentinelPrefix(body, parsed)
			changed := false
			rawPlaceholders := map[string]struct{}{}
			sanitized := sanitizeJSONValue(parsed, "", "", stepIdx, params, sentinelPrefix, &changed, rawPlaceholders)
			if changed {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(sanitized); err != nil {
					return sanitizedBodyResult{withheldReason: "unparameterizable_secret"}
				}
				encoded := replaceJSONRawSentinels(strings.TrimRight(buf.String(), "\n"), sentinelPrefix, rawPlaceholders)
				if hasResidualSecretInJSON(encoded, sanitized, sentinelPrefix, rawPlaceholders) {
					return sanitizedBodyResult{withheldReason: "unparameterizable_secret"}
				}
				return sanitizedBodyResult{text: encoded, encoding: "json", paramHit: true}
			}
			if hasResidualSecretInJSON(body, parsed, "", nil) {
				return sanitizedBodyResult{withheldReason: "unparameterizable_secret"}
			}
			return sanitizedBodyResult{text: body, encoding: "json"}
		}
	}

	// Form-urlencoded request body: parameterize sensitive keys preserving order.
	if contentType == "application/x-www-form-urlencoded" || looksLikeFormBody(trimmed) {
		parts := strings.Split(body, "&")
		probeParts := make([]string, len(parts))
		copy(probeParts, parts)
		changed := false
		for i, part := range parts {
			kRaw, vRaw, hasEq := strings.Cut(part, "=")
			if !hasEq || vRaw == "" {
				continue
			}
			kDec, err := url.QueryUnescape(kRaw)
			if err != nil {
				kDec = kRaw
			}
			vDec, err := url.QueryUnescape(vRaw)
			if err != nil {
				vDec = vRaw
			}
			if isSensitiveFieldName(kDec) || looksLikeSecretValue(vDec) {
				prefix := queryParamPrefix(kDec)
				envName := params.register(prefix, "body_field", "", kDec, "", "form", fmt.Sprintf("Secret value for form field %q", kDec), vDec, stepIdx)
				parts[i] = kRaw + "={{" + envName + "}}"
				probeParts[i] = parts[i]
				changed = true
			} else if isPaginationTokenField(kDec) && !hasResidualSecret(vDec) && !reInlineAuthScheme.MatchString(vDec) {
				probeParts[i] = kRaw + "="
			}
		}
		out := strings.Join(parts, "&")
		if hasResidualSecret(strings.Join(probeParts, "&")) {
			return sanitizedBodyResult{withheldReason: "unparameterizable_secret"}
		}
		return sanitizedBodyResult{text: out, encoding: "form", paramHit: changed}
	}

	// XML request body: parse elements & attributes and parameterize sensitive values.
	if strings.Contains(contentType, "xml") || looksLikeXMLBody(trimmed) {
		return sanitizeXMLBody(body, stepIdx, params)
	}

	// Generic text body fallback (GraphQL, plain text, etc.).
	if contentType == "application/graphql" {
		cleaned, unsafe := sanitizeGraphQLBody(body)
		if unsafe {
			return sanitizedBodyResult{withheldReason: "unparameterizable_secret"}
		}
		return sanitizedBodyResult{text: cleaned, encoding: "text"}
	}
	if strings.Contains(contentType, "javascript") {
		if strings.Contains(body, `\`) {
			return sanitizedBodyResult{withheldReason: "unparameterizable_secret"}
		}
	} else if strings.Contains(body, `\u`) {
		decoded, ok := decodeUnicodeEscapes(body, false)
		if !ok || decodedTextHasSensitiveKeyOrSecret(decoded) {
			return sanitizedBodyResult{withheldReason: "unparameterizable_secret"}
		}
	}
	replaced, changed := replaceSecretTokensInText(body, stepIdx, params)
	if hasResidualSecret(replaced) {
		return sanitizedBodyResult{withheldReason: "unparameterizable_secret"}
	}
	return sanitizedBodyResult{text: replaced, encoding: "text", paramHit: changed}
}

const jsonRawSentinelPrefix = "__ARTEX_RAW_JSON_PARAM__"

// hasResidualSecret checks whether text (ignoring valid {{ARTEX_POC_*}}
// placeholders) still triggers any secret detector.
func hasResidualSecret(s string) bool {
	if s == "" {
		return false
	}
	probe := rePlaceholderTok.ReplaceAllString(s, "")
	return redactText(probe) != probe
}

// hasResidualSecretInJSON runs hasResidualSecret on encoded while masking benign
// pagination-token fields (e.g. nextToken/pageToken with non-secret cursor values)
// so sourceintel.RedactSecrets' broad *token key heuristic does not false-positive
// on harmless pagination cursors.
func hasResidualSecretInJSON(encoded string, parsed any, sentinelPrefix string, rawPlaceholders map[string]struct{}) bool {
	if !hasResidualSecret(encoded) {
		return false
	}
	masked, changed := maskBenignPaginationFields(parsed)
	if !changed {
		return true
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(masked); err != nil {
		return true
	}
	maskedEncoded := replaceJSONRawSentinels(strings.TrimRight(buf.String(), "\n"), sentinelPrefix, rawPlaceholders)
	return hasResidualSecret(maskedEncoded)
}

func maskBenignPaginationFields(v any) (any, bool) {
	switch tv := v.(type) {
	case map[string]any:
		changed := false
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			if s, ok := val.(string); ok && isPaginationTokenField(k) && !hasResidualSecret(s) && !looksLikeSecretValue(s) && !reInlineAuthScheme.MatchString(s) {
				out[k] = ""
				changed = true
				continue
			}
			mv, ch := maskBenignPaginationFields(val)
			out[k] = mv
			if ch {
				changed = true
			}
		}
		return out, changed
	case []any:
		changed := false
		out := make([]any, len(tv))
		for i, elem := range tv {
			mv, ch := maskBenignPaginationFields(elem)
			out[i] = mv
			if ch {
				changed = true
			}
		}
		return out, changed
	default:
		return v, false
	}
}

// isBinaryBodySafe conservatively verifies that a raw binary body does not
// contain embedded ASCII/UTF-16 credentials, serialized credential formats, or
// sensitive key/value patterns. Anything suspect returns false so the body is
// withheld instead of exported as base64.
func isBinaryBodySafe(raw []byte, contentType string) bool {
	switch contentType {
	case "application/x-protobuf", "application/protobuf", "application/grpc",
		"application/msgpack", "application/x-msgpack", "application/cbor",
		"application/x-java-serialized-object", "application/bson", "application/avro":
		return false
	}

	// Build printable ASCII view and NUL-stripped ASCII view (catches both
	// "\x00password=secret" and UTF-16LE/BE "p\x00a\x00s\x00s\x00").
	var asciiRuns, nulStripped strings.Builder
	for _, b := range raw {
		if b >= 0x20 && b <= 0x7e || b == '\t' || b == '\n' || b == '\r' {
			asciiRuns.WriteByte(b)
			nulStripped.WriteByte(b)
		} else if b == 0 {
			asciiRuns.WriteByte(' ')
			// Omit NUL in nulStripped so UTF-16 text coalesces cleanly.
		} else {
			asciiRuns.WriteByte(' ')
			nulStripped.WriteByte(' ')
		}
	}

	for _, view := range []string{asciiRuns.String(), nulStripped.String()} {
		if view == "" {
			continue
		}
		if looksLikeSecretValue(view) || redactText(view) != view {
			return false
		}
		lower := strings.ToLower(view)
		for _, kw := range []string{
			"password", "passwd", "pwd=", "secret", "token", "cookie",
			"authorization", "bearer ", "basic ", "apikey", "api_key", "api-key",
			"session", "csrf", "xsrf", "jwt", "credential", "private key", "private_key",
		} {
			if strings.Contains(lower, kw) {
				return false
			}
		}
	}
	return true
}

func looksLikeMultipartBytes(raw []byte) bool {
	return bytes.HasPrefix(raw, []byte("--")) && bytes.Contains(raw, []byte("Content-Disposition:"))
}

func sanitizeMultipartBody(raw []byte, rawContentType string, stepIdx int, params *paramRegistry) sanitizedBodyResult {
	boundary := ""
	if rawContentType != "" {
		if _, mediaParams, err := mime.ParseMediaType(rawContentType); err == nil {
			boundary = mediaParams["boundary"]
		}
	}
	if boundary == "" {
		// Extract boundary from first "--<boundary>\r\n" or "--<boundary>\n" line.
		firstLine, _, found := bytes.Cut(raw, []byte("\n"))
		firstLine = bytes.TrimSuffix(firstLine, []byte("\r"))
		if found && bytes.HasPrefix(firstLine, []byte("--")) && len(firstLine) > 2 {
			cand := string(bytes.TrimPrefix(firstLine, []byte("--")))
			if !strings.HasSuffix(cand, "--") && !strings.ContainsAny(cand, " \t\r\n") {
				boundary = cand
			}
		}
	}
	if boundary == "" {
		return sanitizedBodyResult{withheldReason: "multipart_parse_failed"}
	}

	mr := multipart.NewReader(bytes.NewReader(raw), boundary)
	var outBuf bytes.Buffer
	mw := multipart.NewWriter(&outBuf)
	if err := mw.SetBoundary(boundary); err != nil {
		return sanitizedBodyResult{withheldReason: "multipart_parse_failed"}
	}

	partCount := 0
	paramHit := false
	hasBinaryPart := false

	for {
		part, err := mr.NextRawPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return sanitizedBodyResult{withheldReason: "multipart_parse_failed"}
		}
		partCount++
		partBytes, rerr := io.ReadAll(io.LimitReader(part, PoCMaxBodyBytes+1))
		_ = part.Close()
		if rerr != nil || len(partBytes) > PoCMaxBodyBytes {
			return sanitizedBodyResult{withheldReason: "multipart_parse_failed"}
		}

		name := part.FormName()
		partCT := normalizeContentType(part.Header.Get("Content-Type"))
		isBin := bytes.IndexByte(partBytes, 0) >= 0 || !utf8.Valid(partBytes)
		var outBytes []byte

		if isBin {
			if isSensitiveFieldName(name) || !isBinaryBodySafe(partBytes, partCT) {
				return sanitizedBodyResult{withheldReason: "binary_body_withheld"}
			}
			hasBinaryPart = true
			outBytes = partBytes
		} else {
			text := string(partBytes)
			if len(partBytes) > 0 && (isSensitiveFieldName(name) || looksLikeSecretValue(text)) {
				prefix := queryParamPrefix(name)
				desc := fmt.Sprintf("Secret value for multipart field %q", name)
				if name == "" {
					desc = "Secret value in multipart body"
				}
				envName := params.register(prefix, "body_field", "", name, "", "literal", desc, text, stepIdx)
				outBytes = []byte("{{" + envName + "}}")
				paramHit = true
			} else {
				replaced, ch := replaceSecretTokensInText(text, stepIdx, params)
				if ch {
					paramHit = true
				}
				if hasResidualSecret(replaced) {
					return sanitizedBodyResult{withheldReason: "unparameterizable_secret"}
				}
				outBytes = []byte(replaced)
			}
		}

		hdr := textproto.MIMEHeader{}
		for _, k := range slices.Sorted(maps.Keys(part.Header)) {
			vals := part.Header[k]
			lower := strings.ToLower(strings.TrimSpace(k))
			cleanVals := make([]string, 0, len(vals))
			for _, v := range vals {
				if lower == "content-disposition" || lower == "content-type" || lower == "content-transfer-encoding" {
					if looksLikeSecretValue(v) || hasResidualSecret(v) {
						return sanitizedBodyResult{withheldReason: "multipart_part_header_withheld"}
					}
					cleanVals = append(cleanVals, v)
					continue
				}
				if prefix, _, scheme, sensitive := classifySensitiveHeader(k, v); sensitive {
					if strings.TrimSpace(v) == "" {
						continue
					}
					if strings.ContainsAny(v, "\r\n\x00") || !utf8.ValidString(v) {
						return sanitizedBodyResult{withheldReason: "multipart_part_header_withheld"}
					}
					desc := fmt.Sprintf("Secret value for multipart part header %s", k)
					if scheme != "" {
						desc = fmt.Sprintf("Secret value for multipart part header %s (e.g. %s <token>)", k, scheme)
					}
					envName := params.register(prefix, "body_field", "", k, scheme, "literal", desc, v, stepIdx)
					cleanVals = append(cleanVals, "{{"+envName+"}}")
					paramHit = true
					continue
				}
				if looksLikeSecretValue(v) || hasResidualSecret(v) {
					if strings.ContainsAny(v, "\r\n\x00") || !utf8.ValidString(v) {
						return sanitizedBodyResult{withheldReason: "multipart_part_header_withheld"}
					}
					envName := params.register("ARTEX_POC_SECRET_HEADER", "body_field", "", k, "", "literal", fmt.Sprintf("Secret value for multipart part header %s", k), v, stepIdx)
					cleanVals = append(cleanVals, "{{"+envName+"}}")
					paramHit = true
					continue
				}
				cleanVals = append(cleanVals, v)
			}
			if len(cleanVals) > 0 {
				hdr[k] = cleanVals
			}
		}
		pw, err := mw.CreatePart(hdr)
		if err != nil {
			return sanitizedBodyResult{withheldReason: "multipart_parse_failed"}
		}
		if _, err := pw.Write(outBytes); err != nil {
			return sanitizedBodyResult{withheldReason: "multipart_parse_failed"}
		}
	}

	if partCount == 0 {
		return sanitizedBodyResult{withheldReason: "multipart_parse_failed"}
	}
	if err := mw.Close(); err != nil {
		return sanitizedBodyResult{withheldReason: "multipart_parse_failed"}
	}

	rebuilt := outBuf.Bytes()
	if hasBinaryPart {
		// Placeholders inside base64-encoded binary multipart bodies cannot be
		// substituted reliably; withhold if both are present.
		if paramHit {
			return sanitizedBodyResult{withheldReason: "binary_body_withheld"}
		}
		return sanitizedBodyResult{base64: base64.StdEncoding.EncodeToString(rebuilt)}
	}
	return sanitizedBodyResult{text: string(rebuilt), encoding: "multipart", paramHit: paramHit}
}

func looksLikeXMLBody(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "<") || !strings.HasSuffix(trimmed, ">") {
		return false
	}
	return strings.Contains(trimmed, "</") || strings.Contains(trimmed, "/>")
}

var reXMLEntityDecl = regexp.MustCompile(`<!ENTITY\s+(?:%\s+)?([A-Za-z_][A-Za-z0-9._:-]*)\s+`)

func sanitizeXMLBody(body string, stepIdx int, params *paramRegistry) sanitizedBodyResult {
	dec := xml.NewDecoder(strings.NewReader(body))
	dec.Strict = true
	dec.Entity = map[string]string{}
	// Pre-populate any DTD-declared entity names so legitimate XXE PoC payloads
	// parse strictly while still catching malformed XML.
	for _, m := range reXMLEntityDecl.FindAllStringSubmatch(body, 64) {
		if len(m) == 2 {
			// encoding/xml treats empty-string values in Entity as missing.
			dec.Entity[m[1]] = "x"
		}
	}

	type spanRepl struct {
		start, end int
		repl       string
	}
	var repls []spanRepl
	var stack []string
	var sensitiveAncestors []string
	paramHit := false

	for {
		prevOff := int(dec.InputOffset())
		tok, err := dec.RawToken()
		afterOff := int(dec.InputOffset())
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return sanitizedBodyResult{withheldReason: "xml_parse_failed"}
		}
		if prevOff < 0 || afterOff > len(body) || prevOff > afterOff {
			return sanitizedBodyResult{withheldReason: "xml_parse_failed"}
		}

		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			if isSensitiveFieldName(t.Name.Local) {
				sensitiveAncestors = append(sensitiveAncestors, t.Name.Local)
			}
			if len(t.Attr) > 0 {
				seg := body[prevOff:afterOff]
				updatedSeg := seg
				segChanged := false
				for _, attr := range t.Attr {
					if attr.Value == "" {
						continue
					}
					if isSensitiveFieldName(attr.Name.Local) || looksLikeSecretValue(attr.Value) {
						prefix := queryParamPrefix(attr.Name.Local)
						envName := params.register(prefix, "body_field", "", attr.Name.Local, "", "xml_text", fmt.Sprintf("Secret value for XML attribute %q", attr.Name.Local), attr.Value, stepIdx)
						nextSeg, ok := replaceXMLAttrInSegment(updatedSeg, attr.Name.Local, attr.Value, "{{"+envName+"}}")
						if !ok {
							return sanitizedBodyResult{withheldReason: "xml_parse_failed"}
						}
						updatedSeg = nextSeg
						segChanged = true
						paramHit = true
					}
				}
				if segChanged {
					repls = append(repls, spanRepl{start: prevOff, end: afterOff, repl: updatedSeg})
				}
			}
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1] != t.Name.Local {
				return sanitizedBodyResult{withheldReason: "xml_parse_failed"}
			}
			popped := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if len(sensitiveAncestors) > 0 && isSensitiveFieldName(popped) && sensitiveAncestors[len(sensitiveAncestors)-1] == popped {
				sensitiveAncestors = sensitiveAncestors[:len(sensitiveAncestors)-1]
			}
		case xml.CharData:
			rawSeg := body[prevOff:afterOff]
			val := strings.TrimSpace(string(t))
			if val == "" {
				continue
			}
			curElem := ""
			if len(stack) > 0 {
				curElem = stack[len(stack)-1]
			}
			sensitiveField := ""
			if isSensitiveFieldName(curElem) {
				sensitiveField = curElem
			} else if len(sensitiveAncestors) > 0 {
				sensitiveField = sensitiveAncestors[len(sensitiveAncestors)-1]
			}
			if sensitiveField != "" || looksLikeSecretValue(val) {
				fieldForParam := sensitiveField
				if fieldForParam == "" {
					fieldForParam = curElem
				}
				prefix := queryParamPrefix(fieldForParam)
				desc := fmt.Sprintf("Secret value for XML element <%s>", fieldForParam)
				if fieldForParam == "" {
					desc = "Secret value in XML body"
				}
				envName := params.register(prefix, "body_field", "", fieldForParam, "", "xml_text", desc, val, stepIdx)
				// Preserve surrounding whitespace in rawSeg while replacing inner value.
				lead := rawSeg[:len(rawSeg)-len(strings.TrimLeft(rawSeg, " \t\r\n"))]
				trail := rawSeg[len(strings.TrimRight(rawSeg, " \t\r\n")):]
				repls = append(repls, spanRepl{start: prevOff, end: afterOff, repl: lead + "{{" + envName + "}}" + trail})
				paramHit = true
			} else {
				replaced, ch := replaceSecretTokensInText(rawSeg, stepIdx, params)
				if ch {
					repls = append(repls, spanRepl{start: prevOff, end: afterOff, repl: replaced})
					paramHit = true
				}
			}
		}
	}

	if len(stack) != 0 {
		return sanitizedBodyResult{withheldReason: "xml_parse_failed"}
	}

	out := body
	if len(repls) > 0 {
		sort.Slice(repls, func(i, j int) bool { return repls[i].start < repls[j].start })
		var sb strings.Builder
		sb.Grow(len(body))
		pos := 0
		for _, r := range repls {
			if r.start < pos || r.end > len(body) || r.start > r.end {
				return sanitizedBodyResult{withheldReason: "xml_parse_failed"}
			}
			sb.WriteString(body[pos:r.start])
			sb.WriteString(r.repl)
			pos = r.end
		}
		sb.WriteString(body[pos:])
		out = sb.String()
	}
	if hasResidualSecret(out) {
		return sanitizedBodyResult{withheldReason: "unparameterizable_secret"}
	}
	return sanitizedBodyResult{text: out, encoding: "xml", paramHit: paramHit}
}

func replaceXMLAttrInSegment(seg, localName, attrVal, placeholder string) (string, bool) {
	// Require leading XML whitespace before the optional namespace prefix and
	// complete localName so a suffix like "cookie" never matches "foocookie".
	escaped := xmlEscapeText(attrVal)
	pat := regexp.MustCompile(`([\s]+)(?:[A-Za-z_][A-Za-z0-9_.-]*:)?` + regexp.QuoteMeta(localName) + `\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	replaced := false
	out := pat.ReplaceAllStringFunc(seg, func(m string) string {
		if replaced {
			return m
		}
		sub := pat.FindStringSubmatchIndex(m)
		if len(sub) < 8 {
			return m
		}
		start, end := sub[4], sub[5]
		if start < 0 {
			start, end = sub[6], sub[7]
		}
		if start < 0 {
			return m
		}
		rawVal := m[start:end]
		if rawVal == attrVal || rawVal == escaped {
			replaced = true
			return m[:start] + placeholder + m[end:]
		}
		return m
	})
	return out, replaced
}

// inspectJSONStructure verifies whether body is a valid JSON value, reports if
// any object contains duplicate keys or trailing tokens follow the first value,
// and reports whether any decoded key or scalar token across ALL occurrences
// (including escaped keys like "pass\u0077ord" and shadowed duplicates) is sensitive.
func inspectJSONStructure(body string) (hasDupOrTrailing, hasSensitive, valid bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var walk func(depth int, parentKey string, inSensitive bool) error
	walk = func(depth int, parentKey string, inSensitive bool) error {
		if depth > 256 {
			return errors.New("too deep")
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tv := tok.(type) {
		case json.Delim:
			var seen map[string]bool
			if tv == '{' {
				seen = map[string]bool{}
			}
			for dec.More() {
				childKey := parentKey
				childSensitive := inSensitive
				if tv == '{' {
					kt, err := dec.Token()
					key, isStr := kt.(string)
					if err != nil || !isStr {
						return errors.New("invalid object key")
					}
					if isSensitiveFieldName(key) {
						hasSensitive = true
						childSensitive = true
					}
					if seen[key] {
						hasDupOrTrailing = true
					}
					seen[key] = true
					childKey = key
				}
				if err := walk(depth+1, childKey, childSensitive); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
		case string:
			if tv != "" && (inSensitive || isSensitiveFieldName(parentKey) || looksLikeSecretValue(tv)) {
				hasSensitive = true
			}
		case json.Number, bool:
			if inSensitive || isSensitiveFieldName(parentKey) {
				hasSensitive = true
			}
		}
		return nil
	}
	if err := walk(1, "", false); err != nil {
		return false, hasSensitive, false
	}
	// Inspect any trailing JSON values (e.g. NDJSON) so secrets in trailing
	// documents are also detected cleanly; fail closed if any trailing value
	// fails to parse so unread trailing bytes cannot bypass sanitization.
	for dec.More() {
		hasDupOrTrailing = true
		if err := walk(1, "", false); err != nil {
			return true, hasSensitive, false
		}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return true, hasSensitive, false
	}
	return hasDupOrTrailing, hasSensitive, true
}

func jsonContainsSensitiveData(raw string, v any) bool {
	if hasResidualSecret(raw) {
		return true
	}
	var walk func(cur any, key string, inSensitive bool) bool
	walk = func(cur any, key string, inSensitive bool) bool {
		switch tv := cur.(type) {
		case map[string]any:
			for k, val := range tv {
				childSensitive := inSensitive || isSensitiveFieldName(k)
				if isSensitiveFieldName(k) && val != nil {
					if s, ok := val.(string); !ok || s != "" {
						return true
					}
				}
				if walk(val, k, childSensitive) {
					return true
				}
			}
		case []any:
			for _, elem := range tv {
				if walk(elem, key, inSensitive) {
					return true
				}
			}
		case string:
			return tv != "" && (inSensitive || isSensitiveFieldName(key) || looksLikeSecretValue(tv))
		case json.Number, bool:
			return inSensitive || isSensitiveFieldName(key)
		}
		return false
	}
	return walk(v, "", false)
}

func looksLikeFormBody(s string) bool {
	if strings.ContainsAny(s, "\r\n<>{}[]") || !strings.Contains(s, "=") {
		return false
	}
	for part := range strings.SplitSeq(s, "&") {
		k, _, ok := strings.Cut(part, "=")
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			return false
		}
	}
	return true
}

func looksLikeJSONBody(trimmed string) bool {
	if strings.HasPrefix(trimmed, "{") {
		if strings.HasSuffix(trimmed, "}") {
			return strings.Contains(trimmed, `"`) || strings.Contains(trimmed, `\u`) || strings.Contains(trimmed, ":")
		}
		return strings.Contains(trimmed, `"`) && strings.Contains(trimmed, ":")
	}
	if strings.HasPrefix(trimmed, "[") {
		if strings.HasSuffix(trimmed, "]") {
			return strings.Contains(trimmed, `"`) || strings.Contains(trimmed, "{") || strings.Contains(trimmed, `\u`)
		}
		return (strings.Contains(trimmed, `"`) && strings.Contains(trimmed, ":")) || strings.Contains(trimmed, `\u`)
	}
	return false
}

func jsonContainsSubstring(v any, sub string) bool {
	switch tv := v.(type) {
	case map[string]any:
		for k, val := range tv {
			if strings.Contains(k, sub) || jsonContainsSubstring(val, sub) {
				return true
			}
		}
	case []any:
		for _, elem := range tv {
			if jsonContainsSubstring(elem, sub) {
				return true
			}
		}
	case string:
		return strings.Contains(tv, sub)
	}
	return false
}

func uniqueJSONSentinelPrefix(body string, decoded any) string {
	for i := 0; ; i++ {
		cand := jsonRawSentinelPrefix
		if i > 0 {
			cand = fmt.Sprintf("%s%d_", jsonRawSentinelPrefix, i)
		}
		if !strings.Contains(body, cand) && !jsonContainsSubstring(decoded, cand) {
			return cand
		}
	}
}

// replaceJSONRawSentinels rewrites all quoted typed-JSON parameter sentinels
// ("<sentinelPrefix><NAME>__") to unquoted {{<NAME>}} placeholders in a single
// linear O(N) pass.
func replaceJSONRawSentinels(encoded, sentinelPrefix string, rawPlaceholders map[string]struct{}) string {
	if len(rawPlaceholders) == 0 || sentinelPrefix == "" {
		return encoded
	}
	needle := `"` + sentinelPrefix
	if !strings.Contains(encoded, needle) {
		return encoded
	}
	var out strings.Builder
	out.Grow(len(encoded))
	pos := 0
	for {
		idx := strings.Index(encoded[pos:], needle)
		if idx < 0 {
			out.WriteString(encoded[pos:])
			break
		}
		matchStart := pos + idx
		nameStart := matchStart + len(needle)
		endRel := strings.Index(encoded[nameStart:], `__"`)
		if endRel >= 0 {
			name := encoded[nameStart : nameStart+endRel]
			if _, ok := rawPlaceholders[name]; ok {
				out.WriteString(encoded[pos:matchStart])
				out.WriteString("{{")
				out.WriteString(name)
				out.WriteString("}}")
				pos = nameStart + endRel + len(`__"`)
				continue
			}
		}
		out.WriteString(encoded[pos : matchStart+len(needle)])
		pos = matchStart + len(needle)
	}
	return out.String()
}

func resolveJSONParamField(key, sensitiveAncestor string) (prefixField, fieldName string) {
	prefixField = key
	if !isSensitiveFieldName(prefixField) && sensitiveAncestor != "" {
		prefixField = sensitiveAncestor
	}
	fieldName = key
	if fieldName == "" {
		fieldName = sensitiveAncestor
	} else if sensitiveAncestor != "" && !strings.EqualFold(fieldName, sensitiveAncestor) && !isSensitiveFieldName(fieldName) {
		fieldName = sensitiveAncestor + "." + fieldName
	}
	return prefixField, fieldName
}

func sanitizeJSONValue(v any, key, sensitiveAncestor string, stepIdx int, params *paramRegistry, sentinelPrefix string, changed *bool, rawPlaceholders map[string]struct{}) any {
	switch tv := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(tv))
		for _, k := range keys {
			childSensitive := sensitiveAncestor
			if isSensitiveFieldName(k) {
				childSensitive = k
			}
			out[k] = sanitizeJSONValue(tv[k], k, childSensitive, stepIdx, params, sentinelPrefix, changed, rawPlaceholders)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = sanitizeJSONValue(elem, key, sensitiveAncestor, stepIdx, params, sentinelPrefix, changed, rawPlaceholders)
		}
		return out
	case string:
		inSensitive := sensitiveAncestor != "" || isSensitiveFieldName(key)
		if tv != "" && (inSensitive || looksLikeSecretValue(tv)) {
			prefixField, fieldName := resolveJSONParamField(key, sensitiveAncestor)
			prefix := queryParamPrefix(prefixField)
			desc := "Secret value in JSON request body"
			if fieldName != "" {
				desc = fmt.Sprintf("Secret value for JSON field %q", fieldName)
			}
			envName := params.register(prefix, "body_field", "", fieldName, "", "json_string", desc, tv, stepIdx)
			*changed = true
			return "{{" + envName + "}}"
		}
		return tv
	case json.Number:
		if sensitiveAncestor != "" || isSensitiveFieldName(key) {
			prefixField, fieldName := resolveJSONParamField(key, sensitiveAncestor)
			prefix := queryParamPrefix(prefixField)
			desc := fmt.Sprintf("Numeric secret value for JSON field %q", fieldName)
			envName := params.register(prefix, "body_field", "", fieldName, "", "json_number", desc, tv.String(), stepIdx)
			*changed = true
			rawPlaceholders[envName] = struct{}{}
			return sentinelPrefix + envName + "__"
		}
		return tv
	case bool:
		if sensitiveAncestor != "" || isSensitiveFieldName(key) {
			prefixField, fieldName := resolveJSONParamField(key, sensitiveAncestor)
			prefix := queryParamPrefix(prefixField)
			desc := fmt.Sprintf("Boolean secret value for JSON field %q", fieldName)
			envName := params.register(prefix, "body_field", "", fieldName, "", "json_bool", desc, strconv.FormatBool(tv), stepIdx)
			*changed = true
			rawPlaceholders[envName] = struct{}{}
			return sentinelPrefix + envName + "__"
		}
		return tv
	default:
		return v
	}
}

func parseHexUint(s string) (uint32, bool) {
	if len(s) == 0 || len(s) > 6 {
		return 0, false
	}
	var v uint32
	for i := 0; i < len(s); i++ {
		c := s[i]
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		default:
			return 0, false
		}
		v = (v << 4) | d
	}
	return v, true
}

// decodeSingleUnicodeEscape decodes a \uXXXX (including UTF-16 surrogate pair)
// or braced \u{H...} escape starting at s[i] (where s[i:i+2] == `\u`). The
// closing-brace search is bounded to 7 bytes (at most 6 hex digits + '}') so
// malformed repeated `\u{` input remains strictly O(N).
func decodeSingleUnicodeEscape(s string, i int) (r rune, next int, ok bool) {
	if i+2 < len(s) && s[i+2] == '{' {
		searchEnd := min(len(s), i+3+7)
		closeRel := strings.IndexByte(s[i+3:searchEnd], '}')
		if closeRel > 0 && closeRel <= 6 {
			if v, valid := parseHexUint(s[i+3 : i+3+closeRel]); valid && v != 0 && v <= utf8.MaxRune && !(v >= 0xD800 && v <= 0xDFFF) {
				return rune(v), i + 3 + closeRel + 1, true
			}
		}
		return 0, 0, false
	}
	if i+6 <= len(s) {
		if v1, valid := parseHexUint(s[i+2 : i+6]); valid && v1 != 0 {
			r1 := rune(v1)
			if utf16.IsSurrogate(r1) {
				if r1 >= 0xD800 && r1 <= 0xDBFF && i+12 <= len(s) && s[i+6] == '\\' && s[i+7] == 'u' {
					if v2, valid2 := parseHexUint(s[i+8 : i+12]); valid2 {
						r2 := rune(v2)
						if r2 >= 0xDC00 && r2 <= 0xDFFF {
							return utf16.DecodeRune(r1, r2), i + 12, true
						}
					}
				}
				return 0, 0, false
			}
			return r1, i + 6, true
		}
	}
	return 0, 0, false
}

// decodeUnicodeEscapes decodes \uXXXX (including UTF-16 surrogate pairs) and
// braced \u{H...} escapes on a temporary copy for secret inspection. When
// strict is true, any malformed \u escape, lone surrogate, or \u0000 returns
// ("", false) so callers fail closed.
func decodeUnicodeEscapes(s string, strict bool) (string, bool) {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == '\\' {
				out.WriteString(`\\`)
				i += 2
				continue
			}
			if s[i+1] == 'u' {
				if r, next, ok := decodeSingleUnicodeEscape(s, i); ok {
					out.WriteRune(r)
					i = next
					continue
				}
				if strict {
					return "", false
				}
				out.WriteString(`\u`)
				i += 2
				continue
			}
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String(), true
}

func isGraphQLIdentStart(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func isGraphQLIdentPart(b byte) bool {
	return isGraphQLIdentStart(b) || (b >= '0' && b <= '9')
}

// sanitizeGraphQLBody inspects an application/graphql body at the token level
// and strips ignored `# ...` comments outside string literals so comment prose
// can never leak into exported bundles. It fails closed (unsafe=true) on block
// strings ("""), invalid or non-GraphQL escapes (such as \x), backslashes or
// non-GraphQL quotes outside double-quoted strings, unterminated strings, any
// identifier token matching isSensitiveFieldName, backslashes or secret patterns
// inside comments, or any secret in decoded strings or the document.
func sanitizeGraphQLBody(body string) (string, bool) {
	var decodedDoc strings.Builder
	decodedDoc.Grow(len(body))
	var out strings.Builder
	out.Grow(len(body))
	strippedComment := false
	lastIdent := ""
	afterColon := false

	for i := 0; i < len(body); {
		c := body[i]

		// GraphQL #... line comments outside string literals are ignored tokens:
		// fail closed on backslash escapes or secret patterns, and omit the
		// comment text from the sanitized body while preserving line breaks.
		if c == '#' {
			start := i
			for i < len(body) && body[i] != '\n' && body[i] != '\r' {
				i++
			}
			comment := body[start:i]
			if strings.ContainsRune(comment, '\\') || decodedTextHasSensitiveKeyOrSecret(comment) {
				return "", true
			}
			strippedComment = true
			decodedDoc.WriteByte(' ')
			continue
		}

		// Double-quoted strings ("...") and block strings (""").
		if c == '"' {
			if i+2 < len(body) && body[i+1] == '"' && body[i+2] == '"' {
				return "", true
			}
			strStart := i
			i++ // skip opening '"'
			var strVal strings.Builder
			closed := false
			for i < len(body) {
				sc := body[i]
				if sc == '"' {
					i++
					closed = true
					break
				}
				if sc == '\r' || sc == '\n' {
					return "", true
				}
				if sc == '\\' {
					if i+1 >= len(body) {
						return "", true
					}
					switch body[i+1] {
					case '"', '\\', '/':
						strVal.WriteByte(body[i+1])
						i += 2
					case 'b':
						strVal.WriteByte('\b')
						i += 2
					case 'f':
						strVal.WriteByte('\f')
						i += 2
					case 'n':
						strVal.WriteByte('\n')
						i += 2
					case 'r':
						strVal.WriteByte('\r')
						i += 2
					case 't':
						strVal.WriteByte('\t')
						i += 2
					case 'u':
						r, next, ok := decodeSingleUnicodeEscape(body, i)
						if !ok {
							return "", true
						}
						strVal.WriteRune(r)
						i = next
					default:
						return "", true
					}
					continue
				}
				strVal.WriteByte(sc)
				i++
			}
			if !closed {
				return "", true
			}
			s := strVal.String()
			if decodedTextHasSensitiveKeyOrSecret(s) {
				return "", true
			}
			decodedDoc.WriteByte('"')
			if !(afterColon && isPaginationTokenField(lastIdent)) {
				decodedDoc.WriteString(s)
			}
			decodedDoc.WriteByte('"')
			out.WriteString(body[strStart:i])
			lastIdent = ""
			afterColon = false
			continue
		}

		// Disallow backslashes or non-GraphQL quotes outside string literals.
		if c == '\\' || c == '\'' || c == '`' {
			return "", true
		}

		// GraphQL identifier tokens.
		if isGraphQLIdentStart(c) {
			start := i
			i++
			for i < len(body) && isGraphQLIdentPart(body[i]) {
				i++
			}
			ident := body[start:i]
			if isSensitiveFieldName(ident) {
				return "", true
			}
			decodedDoc.WriteString(ident)
			out.WriteString(ident)
			lastIdent = ident
			afterColon = false
			continue
		}

		if c == ':' {
			afterColon = true
		} else if c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != ',' {
			lastIdent = ""
			afterColon = false
		}
		decodedDoc.WriteByte(c)
		out.WriteByte(c)
		i++
	}

	if decodedTextHasSensitiveKeyOrSecret(decodedDoc.String()) {
		return "", true
	}
	if !strippedComment {
		return body, false
	}
	cleaned := out.String()
	if strings.HasPrefix(strings.TrimLeft(body, " \t"), "#") {
		cleaned = strings.TrimLeft(cleaned, "\r\n")
	}
	return cleaned, false
}

func decodedTextHasSensitiveKeyOrSecret(decoded string) bool {
	if hasResidualSecret(decoded) || looksLikeSecretValue(decoded) || reInlineAuthScheme.MatchString(decoded) {
		return true
	}
	for _, m := range reKeyAssign.FindAllStringSubmatch(decoded, -1) {
		if len(m) >= 2 && isSensitiveFieldName(m[1]) {
			return true
		}
	}
	return false
}

var (
	reHighConfSecret   = regexp.MustCompile(`(?i)(?:eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)`)
	reAuthBearerVal    = regexp.MustCompile(`(?i)^\s*(?:Bearer|Basic|Digest|Token|AWS4-HMAC-SHA256)\s+\S{6,}`)
	reInlineAuthScheme = regexp.MustCompile(`(?i)\b(?:Bearer|Basic|AWS4-HMAC-SHA256)\s+[A-Za-z0-9._~+/=-]{6,}`)
	reKeyAssign        = regexp.MustCompile(`([A-Za-z0-9_-]+)\s*["']?\s*[:=]`)
	reInlineAssign     = regexp.MustCompile(`(?i)\b(password|passwd|pwd|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|csrf[_-]?token|xsrf[_-]?token|session[_-]?id)\b(\s*[:=]\s*)(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s&;,<>'"\r\n]{4,512}))`)
	rePlaceholderTok   = regexp.MustCompile(`\{\{(ARTEX_POC_[A-Z0-9_]+)\}\}`)
	reValidParamEnv    = regexp.MustCompile(`^ARTEX_POC_[A-Z0-9_]+$`)
)

func looksLikeHighConfidenceSecretToken(s string) bool {
	if s == "" {
		return false
	}
	return reHighConfSecret.MatchString(s)
}

func looksLikeSecretValue(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	if reHighConfSecret.MatchString(s) || reAuthBearerVal.MatchString(s) {
		return true
	}
	return sourceintel.RedactSecrets(s) != s
}

func replaceSecretTokensInText(s string, stepIdx int, params *paramRegistry) (string, bool) {
	changed := false
	out := reHighConfSecret.ReplaceAllStringFunc(s, func(match string) string {
		envName := params.register("ARTEX_POC_TOKEN", "token", "", "", "", "literal", "Secret token in request body", match, stepIdx)
		changed = true
		return "{{" + envName + "}}"
	})
	out = reInlineAssign.ReplaceAllStringFunc(out, func(match string) string {
		sub := reInlineAssign.FindStringSubmatch(match)
		if len(sub) < 6 {
			return match
		}
		key, sep := sub[1], sub[2]
		val, quote := sub[5], ""
		switch {
		case sub[3] != "":
			val, quote = sub[3], `"`
		case sub[4] != "":
			val, quote = sub[4], `'`
		}
		if strings.HasPrefix(val, "{{ARTEX_POC_") {
			return match
		}
		prefix := queryParamPrefix(key)
		envName := params.register(prefix, "body_field", "", key, "", "literal", fmt.Sprintf("Secret value for field %q", key), val, stepIdx)
		changed = true
		return key + sep + quote + "{{" + envName + "}}" + quote
	})
	return out, changed
}

func redactURLString(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return redactText(raw)
	}
	u.User = nil
	if u.RawQuery != "" {
		parts := strings.Split(u.RawQuery, "&")
		for i, part := range parts {
			kRaw, vRaw, ok := strings.Cut(part, "=")
			if !ok || vRaw == "" {
				continue
			}
			kDec, _ := url.QueryUnescape(kRaw)
			vDec, _ := url.QueryUnescape(vRaw)
			if isSensitiveFieldName(kDec) || looksLikeSecretValue(vDec) {
				parts[i] = kRaw + "=[REDACTED]"
			}
		}
		u.RawQuery = strings.Join(parts, "&")
	}
	return redactText(u.String())
}

func redactText(s string) string {
	if s == "" {
		return ""
	}
	out := sourceintel.RedactSecrets(s)
	out = reHighConfSecret.ReplaceAllString(out, "[REDACTED]")
	out = reInlineAssign.ReplaceAllStringFunc(out, func(match string) string {
		sub := reInlineAssign.FindStringSubmatch(match)
		if len(sub) < 6 {
			return "[REDACTED]"
		}
		key, sep := sub[1], sub[2]
		if sub[3] != "" {
			return key + sep + `"[REDACTED]"`
		}
		if sub[4] != "" {
			return key + sep + `'[REDACTED]'`
		}
		return key + sep + "[REDACTED]"
	})
	return out
}

func buildProofBasis(f *db.DBFinding) string {
	var parts []string
	if f.PoELevel > 0 {
		parts = append(parts, fmt.Sprintf("POE L%d", f.PoELevel))
	}
	if st := strings.TrimSpace(f.VerificationStatus); st != "" {
		parts = append(parts, "verification="+st)
	}
	detail := strings.TrimSpace(f.ConfidenceRationale)
	if detail == "" {
		detail = strings.TrimSpace(f.Summary)
	}
	if detail != "" {
		parts = append(parts, truncateRunes(collapseSpaces(redactText(detail)), 280))
	}
	return strings.Join(parts, "; ")
}

// ---------- Deterministic response assertion extraction ----------

var (
	reEmail          = regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)
	reUUID           = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reISOTimestamp   = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?`)
	reRFCDate        = regexp.MustCompile(`\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\b`)
	reUnixEpoch      = regexp.MustCompile(`\b1[5-9]\d{8,11}\b`)
	reLongHex        = regexp.MustCompile(`\b[0-9a-fA-F]{24,}\b`)
	reLongOpaqueTok  = regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`)
	reCardLike       = regexp.MustCompile(`\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b`)
	reSSNLike        = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	reVolatileField  = regexp.MustCompile(`(?i)\b(?:request[_-]?id|trace[_-]?id|correlation[_-]?id|cf-ray|x-amzn-requestid|nonce|csrf|xsrf|timestamp|expires|expires_at|created_at|updated_at|session[_-]?id|cookie|authorization|password|secret|token|jwt|api[_-]?key|email)\b`)
	reHTMLTitle      = regexp.MustCompile(`(?is)<title[^>]*>([^<]{4,120})</title>`)
	reHTMLHeading    = regexp.MustCompile(`(?is)<h[12][^>]*>([^<]{4,120})</h[12]>`)
	reBacktickQuote  = regexp.MustCompile("`([^`\r\n]{6,80})`")
	reDoubleQuoted   = regexp.MustCompile(`"([^"\r\n]{6,80})"`)
	reHighSignalSigs = []string{
		"SQL syntax",
		"syntax error at or near",
		"SQLSTATE[",
		"Unclosed quotation mark",
		"PostgreSQL",
		"MySQL",
		"sqlite3",
		"SQLiteException",
		"PDOException",
		"ORA-0",
		"ODBC",
		"pg_query",
		"mysql_fetch",
		"root:x:0:0:",
		"[extensions]",
		"[fonts]",
		"ami-id",
		"instance-id",
		"iam/security-credentials",
		"uid=0(root)",
		"Traceback (most recent call last):",
		"Exception in thread",
		"Fatal error:",
		"Stack trace:",
		"System.NullReferenceException",
		"TemplateSyntaxError",
		"ReferenceError:",
		"SyntaxError:",
		"java.lang.",
	}
)

var volatileJSONKeys = map[string]bool{
	"timestamp": true, "time": true, "date": true, "created_at": true, "updated_at": true,
	"expires": true, "expires_at": true, "exp": true, "iat": true, "nbf": true,
	"request_id": true, "requestid": true, "req_id": true, "trace_id": true, "traceid": true,
	"correlation_id": true, "span_id": true, "nonce": true, "csrf": true, "xsrf": true,
	"csrf_token": true, "xsrf_token": true, "token": true, "access_token": true, "refresh_token": true,
	"id_token": true, "jwt": true, "cookie": true, "session": true, "session_id": true, "sid": true,
	"password": true, "passwd": true, "secret": true, "api_key": true, "apikey": true,
	"email": true, "user_email": true, "phone": true, "ssn": true, "authorization": true,
}

var prioritizedJSONKeys = map[string]bool{
	"error": true, "err": true, "message": true, "detail": true, "details": true,
	"status": true, "role": true, "admin": true, "is_admin": true, "permissions": true,
	"records": true, "users": true, "accounts": true, "items": true, "data": true,
	"sql": true, "query": true, "stack": true, "exception": true, "code": true,
	"type": true, "title": true, "flag": true, "output": true, "result": true,
}

func buildAssertion(status int, ct string, respHeaders []rawHeader, respBody []byte, respText string, respBinary bool, reqURL *url.URL, findingQuotes, baselineTexts []string) PoCAssertion {
	a := PoCAssertion{
		StatusCode:        status,
		ContentTypePrefix: ct,
	}
	if len(respBody) > 0 {
		a.BaselineBodyBytes = len(respBody)
		if len(respBody) >= 16 {
			a.MinResponseBytes = max(1, len(respBody)/2)
		} else {
			a.MinResponseBytes = 1
		}
	}

	// Capture Location prefix for 3xx redirects (e.g. Open Redirect), redacted.
	if status >= 300 && status < 400 {
		if loc := strings.TrimSpace(firstHeaderValue(respHeaders, "location")); loc != "" {
			safeLoc := sanitizeLocationAssertion(loc)
			if safeLoc != "" {
				a.LocationPrefix = safeLoc
			}
		}
	}

	if respBinary || respText == "" {
		return a
	}

	a.BodyContains = extractSafeBodyMarkers(respText, ct, reqURL, findingQuotes, baselineTexts)
	return a
}

func sanitizeLocationAssertion(loc string) string {
	// Never emit raw secrets inside Location assertions.
	if looksLikeSecretValue(loc) {
		if u, err := url.Parse(loc); err == nil && u.Scheme != "" && u.Hostname() != "" {
			u.User = nil
			u.RawQuery = ""
			u.Fragment = ""
			cand := u.String()
			if !looksLikeSecretValue(cand) {
				return cand
			}
		}
		return ""
	}
	if u, err := url.Parse(loc); err == nil {
		if u.User != nil {
			return ""
		}
		for k, vals := range u.Query() {
			if isSensitiveFieldName(k) {
				u.RawQuery = ""
				u.Fragment = ""
				return u.String()
			}
			for _, v := range vals {
				if looksLikeSecretValue(v) {
					u.RawQuery = ""
					u.Fragment = ""
					return u.String()
				}
			}
		}
	}
	return truncateRunes(loc, 160)
}

func extractSafeBodyMarkers(respText, ct string, reqURL *url.URL, findingQuotes, baselineTexts []string) []string {
	var uniqueCandidates []string
	var fallbackCandidates []string

	inBaseline := func(m string) bool {
		for _, bt := range baselineTexts {
			if strings.Contains(bt, m) {
				return true
			}
		}
		return false
	}

	seen := map[string]bool{}
	push := func(cand string) {
		cand = strings.TrimSpace(cand)
		if cand == "" || seen[cand] || !strings.Contains(respText, cand) || !isSafeAssertionMarker(cand) {
			return
		}
		seen[cand] = true
		if len(baselineTexts) > 0 && !inBaseline(cand) {
			uniqueCandidates = append(uniqueCandidates, cand)
		} else {
			fallbackCandidates = append(fallbackCandidates, cand)
		}
	}

	// Tier 1: Known high-signal vulnerability signatures present verbatim.
	for _, sig := range reHighSignalSigs {
		if strings.Contains(respText, sig) {
			push(sig)
		}
	}

	// Tier 1b: Non-secret reflected request query payloads (e.g. XSS/canary strings).
	if reqURL != nil && reqURL.RawQuery != "" {
		qKeys := make([]string, 0)
		qMap := reqURL.Query()
		for k := range qMap {
			qKeys = append(qKeys, k)
		}
		sort.Strings(qKeys)
		for _, k := range qKeys {
			if isSensitiveFieldName(k) {
				continue
			}
			for _, v := range qMap[k] {
				if utf8.RuneCountInString(v) >= pocMinMarkerRunes && utf8.RuneCountInString(v) <= pocMaxMarkerRunes {
					push(v)
				}
			}
		}
	}

	// Tier 1c: Verbatim safe quotes mentioned in the finding summary/evidence.
	for _, q := range findingQuotes {
		push(q)
	}

	// Tier 2: Structured JSON keys and diagnostic string values.
	trimmed := strings.TrimSpace(respText)
	if strings.Contains(ct, "json") || strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil && len(obj) > 0 {
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			// Prioritized diagnostic values first, then key literals.
			for _, k := range keys {
				kl := strings.ToLower(k)
				if volatileJSONKeys[kl] || isSensitiveFieldName(kl) {
					continue
				}
				if prioritizedJSONKeys[kl] {
					if sv, ok := obj[k].(string); ok {
						push(sv)
					}
				}
			}
			for _, k := range keys {
				kl := strings.ToLower(k)
				if volatileJSONKeys[kl] || isSensitiveFieldName(kl) {
					continue
				}
				keyTok := fmt.Sprintf("%q:", k)
				if strings.Contains(respText, keyTok) && prioritizedJSONKeys[kl] {
					push(keyTok)
				}
			}
			for _, k := range keys {
				kl := strings.ToLower(k)
				if volatileJSONKeys[kl] || isSensitiveFieldName(kl) {
					continue
				}
				keyTok := fmt.Sprintf("%q:", k)
				if strings.Contains(respText, keyTok) {
					push(keyTok)
				}
			}
		}
	}

	// Tier 3: HTML title and main headings.
	if strings.Contains(ct, "html") || strings.Contains(ct, "xml") {
		if m := reHTMLTitle.FindStringSubmatch(respText); len(m) == 2 {
			push(strings.TrimSpace(m[1]))
		}
		if m := reHTMLHeading.FindStringSubmatch(respText); len(m) == 2 {
			push(strings.TrimSpace(m[1]))
		}
	}

	// Tier 4: Stable short lines from plain-text or unstructured responses.
	for line := range strings.SplitSeq(respText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || isBoilerplateLine(line) {
			continue
		}
		if utf8.RuneCountInString(line) > pocMaxMarkerRunes {
			continue
		}
		push(line)
		if len(uniqueCandidates)+len(fallbackCandidates) >= pocMaxMarkers*3 {
			break
		}
	}

	// Combine unique-to-proof markers first, then fallback markers, removing
	// redundant substrings and capping at pocMaxMarkers.
	combined := append(uniqueCandidates, fallbackCandidates...)
	var selected []string
	for _, cand := range combined {
		if len(selected) >= pocMaxMarkers {
			break
		}
		redundant := false
		for _, existing := range selected {
			if strings.Contains(existing, cand) || strings.Contains(cand, existing) {
				redundant = true
				break
			}
		}
		if !redundant {
			selected = append(selected, cand)
		}
	}
	return selected
}

func extractFindingCandidateQuotes(f *db.DBFinding) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] || !isSafeAssertionMarker(s) {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, src := range []string{f.Summary, f.ConfidenceRationale, f.Evidence} {
		for _, m := range reBacktickQuote.FindAllStringSubmatch(src, 12) {
			add(m[1])
		}
		for _, m := range reDoubleQuoted.FindAllStringSubmatch(src, 12) {
			add(m[1])
		}
	}
	return out
}

func isSafeAssertionMarker(s string) bool {
	if s == "" || strings.ContainsAny(s, "\r\n\x00") {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n < pocMinMarkerRunes || n > pocMaxMarkerRunes {
		return false
	}
	// Reject control characters.
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	// Reject secrets, PII, timestamps, UUIDs, request IDs, and long opaque tokens.
	if looksLikeSecretValue(s) || redactText(s) != s {
		return false
	}
	if reEmail.MatchString(s) || reUUID.MatchString(s) || reISOTimestamp.MatchString(s) ||
		reRFCDate.MatchString(s) || reUnixEpoch.MatchString(s) || reLongHex.MatchString(s) ||
		reCardLike.MatchString(s) || reSSNLike.MatchString(s) || reVolatileField.MatchString(s) {
		return false
	}
	for _, tok := range reLongOpaqueTok.FindAllString(s, -1) {
		if hasMixedAlphaNum(tok) {
			return false
		}
	}
	return true
}

func hasMixedAlphaNum(s string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range s {
		switch {
		case unicode.IsLetter(r):
			hasLetter = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
		if hasLetter && hasDigit {
			return true
		}
	}
	return false
}

func isBoilerplateLine(line string) bool {
	lower := strings.ToLower(strings.TrimSpace(line))
	for _, prefix := range []string{"<!doctype", "<html", "</html>", "<head", "</head>", "<meta ", "<link ", "<body", "</body>", "<script", "</script>", "<style", "</style>"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func isStrongAssertion(a PoCAssertion) bool {
	if a.StatusCode <= 0 {
		return false
	}
	return len(a.BodyContains) > 0 || a.LocationPrefix != "" || (a.ContentTypePrefix != "" && a.MinResponseBytes > 0)
}

// ---------- Escaping and text sanitization helpers ----------

func sanitizeSingleLineComment(s string) string {
	s = redactText(s)
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' || r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return truncateRunes(strings.TrimSpace(b.String()), 160)
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	return string(r[:maxRunes])
}

func isValidParamEnvName(name string) bool {
	return reValidParamEnv.MatchString(name)
}

// shellSingleQuote wraps s in strict POSIX single quotes so no shell
// metacharacters, command substitutions, or variable expansions can execute.
func shellSingleQuote(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellQuoteWithPlaceholders quotes every untrusted literal segment with
// shellSingleQuote while expanding only known {{ARTEX_POC_*}} parameter tokens
// as "${VAR:?set VAR}".
func shellQuoteWithPlaceholders(s string, knownParams map[string]bool) string {
	s = strings.ReplaceAll(s, "\x00", "")
	locs := rePlaceholderTok.FindAllStringSubmatchIndex(s, -1)
	if len(locs) == 0 {
		return shellSingleQuote(s)
	}
	var b strings.Builder
	pos := 0
	for _, loc := range locs {
		if loc[0] > pos {
			b.WriteString(shellSingleQuote(s[pos:loc[0]]))
		}
		varName := s[loc[2]:loc[3]]
		if knownParams[varName] && isValidParamEnvName(varName) {
			fmt.Fprintf(&b, `"${%s:?set %s}"`, varName, varName)
		} else {
			b.WriteString(shellSingleQuote(s[loc[0]:loc[1]]))
		}
		pos = loc[1]
	}
	if pos < len(s) {
		b.WriteString(shellSingleQuote(s[pos:]))
	}
	if b.Len() == 0 {
		return "''"
	}
	return b.String()
}

// shellQuotePathWithPlaceholders quotes a URL path+query with shellSingleQuote
// while encoding any known {{ARTEX_POC_*}} placeholder via artex_urlencode.
func shellQuotePathWithPlaceholders(s string, knownParams map[string]bool) string {
	s = strings.ReplaceAll(s, "\x00", "")
	locs := rePlaceholderTok.FindAllStringSubmatchIndex(s, -1)
	if len(locs) == 0 {
		return shellSingleQuote(s)
	}
	var b strings.Builder
	pos := 0
	for _, loc := range locs {
		if loc[0] > pos {
			b.WriteString(shellSingleQuote(s[pos:loc[0]]))
		}
		varName := s[loc[2]:loc[3]]
		if knownParams[varName] && isValidParamEnvName(varName) {
			fmt.Fprintf(&b, `"$(_ARTEX_V="${%s:?set %s}" artex_urlencode)"`, varName, varName)
		} else {
			b.WriteString(shellSingleQuote(s[loc[0]:loc[1]]))
		}
		pos = loc[1]
	}
	if pos < len(s) {
		b.WriteString(shellSingleQuote(s[pos:]))
	}
	if b.Len() == 0 {
		return "''"
	}
	return b.String()
}
