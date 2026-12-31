package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http/httputil"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	browserSessionsToolName         = "browser_sessions"
	blindDecodeBodyLimit            = 1 << 20 // 1 MiB, matching traffic.identityBodyLimit
	blindOmittedEncodedBodyMarker   = "[hidden: encoded response body omitted because it could not be decoded for redaction]"
	blindOmittedTruncatedBodyMarker = "[hidden: truncated response body omitted because it could not be fully checked for redaction]"
)

// sessionVaultReader is the RAM-only browser session vault surface exposed by
// *traffic.Traffic through WireRecorderFrom(ctx).
type sessionVaultReader interface {
	SessionCredentialsForURL(label, rawURL string) ([]traffic.HARHeader, error)
	ResolveSessionCredentials(label string, rawURLs []string) (map[string][]traffic.HARHeader, func(), error)
	PinSessionSecrets(labels ...string) func()
	PinSessionCredentials(creds []traffic.HARHeader) func()
	SessionSummaries() []traffic.SessionSummary
	RedactSessionHead(raw []byte) []byte
	RedactSessionBytes(raw []byte) []byte
	RedactSessionURL(rawURL string) string
}

var _ sessionVaultReader = (*traffic.Traffic)(nil)

// resolveAuthMatrixSessionIdentity resolves a live browser session label for
// every endpoint URL in the AuthMatrix call from a single consistent snapshot
// while pinning its secret variants in activeSecrets until the returned
// release function is called.
func resolveAuthMatrixSessionIdentity(ctx context.Context, endpoints []*authMatrixRow, id authMatrixIdentity, rawSession string) (authMatrixIdentity, func(), error) {
	vault, ok := WireRecorderFrom(ctx).(sessionVaultReader)
	if !ok {
		return id, nil, errors.New("live browser sessions are not available in this run")
	}
	sessionLabel := strings.TrimSpace(rawSession)
	if sessionLabel == "" {
		return id, nil, fmt.Errorf("identity %s has an empty session label", id.label)
	}
	urls := make([]string, 0, len(endpoints))
	for _, row := range endpoints {
		urls = append(urls, row.source.URL)
	}
	credsByURL, release, err := vault.ResolveSessionCredentials(sessionLabel, urls)
	if err != nil {
		switch {
		case errors.Is(err, traffic.ErrSessionNotFound):
			return id, nil, fmt.Errorf("session %q for identity %s was not found: check browser_sessions", sessionLabel, id.label)
		case errors.Is(err, traffic.ErrSessionScopeMismatch):
			return id, nil, fmt.Errorf("session %q for identity %s does not cover the endpoint host", sessionLabel, id.label)
		case errors.Is(err, traffic.ErrSessionEmpty):
			return id, nil, fmt.Errorf("session %q for identity %s matched no cookies or tokens for these endpoints", sessionLabel, id.label)
		default:
			return id, nil, fmt.Errorf("session %q for identity %s: %w", sessionLabel, id.label, err)
		}
	}
	var combined []traffic.HARHeader
	seenURLs := make(map[string]struct{}, len(endpoints))
	seenCombined := make(map[string]struct{})
	for _, row := range endpoints {
		if _, dupURL := seenURLs[row.source.URL]; dupURL {
			continue
		}
		seenURLs[row.source.URL] = struct{}{}
		for _, h := range credsByURL[row.source.URL] {
			key := strings.ToLower(h.Name) + "\x00" + h.Value
			if _, dup := seenCombined[key]; !dup {
				seenCombined[key] = struct{}{}
				combined = append(combined, h)
			}
		}
	}
	if len(combined) == 0 {
		release()
		return id, nil, fmt.Errorf("session %q for identity %s matched no cookies or tokens for these endpoints", sessionLabel, id.label)
	}
	id.fromSession = true
	id.credsByURL = credsByURL
	id.credentials = combined
	id.principal = authMatrixPrincipalOf(combined)
	return id, release, nil
}

// forURL returns a shallow copy of id whose credentials are bound to rawURL
// when id came from a live browser session (so RFC 6265 Path cookies match per
// endpoint).
func (id authMatrixIdentity) forURL(rawURL string) authMatrixIdentity {
	if !id.fromSession {
		return id
	}
	out := id
	out.credentials = id.credsByURL[rawURL]
	return out
}

// redactAuthMatrixCell scrubs remembered vault session secrets from public
// AuthMatrix cell metadata (Location and ChangedFields) without altering
// in-memory comparison inputs.
func redactAuthMatrixCell(ctx context.Context, cell *authMatrixCell) {
	vault, ok := WireRecorderFrom(ctx).(sessionVaultReader)
	if !ok || cell == nil {
		return
	}
	if cell.Location != "" {
		cell.Location = string(vault.RedactSessionBytes([]byte(cell.Location)))
	}
	if len(cell.ChangedFields) > 0 {
		redacted := make([]string, len(cell.ChangedFields))
		for i, field := range cell.ChangedFields {
			redacted[i] = string(vault.RedactSessionBytes([]byte(field)))
		}
		cell.ChangedFields = redacted
	}
}

// recordBlindWireExchange records an exchange that used a live browser session
// after redacting all credential headers and remembered vault secret values
// from RequestHead, RequestBody, ResponseHead, ResponseBody, URL, and error
// strings. It fails closed if no session redactor is available or if an
// encoded/compressed response body cannot be cleanly decoded for redaction.
func recordBlindWireExchange(ctx context.Context, req wire.RawHTTPRequest, res wire.RawHTTPResult, failure string, policyStart ...*db.ConstraintPolicySnapshot) (string, error) {
	vault, ok := WireRecorderFrom(ctx).(sessionVaultReader)
	if !ok {
		return "", errors.New("session redactor unavailable; refusing unredacted recording")
	}
	reqHead, reqBody := res.RequestHead, res.RequestBody
	if len(reqHead) == 0 {
		h, b, _, err := req.BuildRequest()
		if err != nil {
			return "", err
		}
		reqHead, reqBody = h, b
	}

	redactedReq := req
	redactedReq.URL = redactBlindURL(vault, req.URL)
	redactedReq.Headers = nil
	redactedReq.Body = nil
	redactedReq.RawWire = nil

	redactedRes := res
	redactedRes.Body = nil
	redactedRes.RequestHead = vault.RedactSessionHead(reqHead)
	redactedRes.RequestBody = vault.RedactSessionBytes(reqBody)
	if len(redactedRes.RequestBody) != len(reqBody) {
		redactedRes.RequestHead = rewriteHeadHeaders(redactedRes.RequestHead, false, len(redactedRes.RequestBody))
	}

	redactedResp, extraSecrets, bodyOmitted := redactBlindResponse(vault, res, nil)
	redactedRes.ResponseHead = redactedResp.ResponseHead
	redactedRes.ResponseBody = redactedResp.ResponseBody
	redactedRes.StatusLine = redactedResp.StatusLine
	redactedRes.Error = redactedResp.Error
	redactedRes.FramingAnomaly = redactedResp.FramingAnomaly
	redactedFailure := string(vault.RedactSessionBytes([]byte(traffic.RedactBlindAdaptedText(failure, extraSecrets))))
	if bodyOmitted {
		redactedRes.Truncated = true
		if strings.TrimSpace(redactedRes.Error) == "" && strings.TrimSpace(redactedFailure) == "" {
			if string(redactedResp.ResponseBody) == blindOmittedTruncatedBodyMarker {
				redactedFailure = "truncated response body omitted: could not be fully checked for redaction"
			} else {
				redactedFailure = "encoded response body omitted: could not be decoded for redaction"
			}
		}
	}

	return recordWireExchange(ctx, redactedReq, redactedRes, redactedFailure, policyStart...)
}

// redactBlindURL delegates to the unified SessionVault URL redactor so blind
// wire recording and HTTP head redaction share identical multi-segment path and
// cross-delimiter query scrubbing while preserving Scheme, Host, and valid URL syntax.
func redactBlindURL(vault sessionVaultReader, rawURL string) string {
	return vault.RedactSessionURL(rawURL)
}

// redactBlindResponse decodes encoded response bodies, extracts fresh credentials issued
// in the response (Set-Cookie values, credential headers, and secret body values/JWTs),
// merges them with extraSecrets, and scrubs both that temporary secret set and remembered
// vault secrets from the response head, body, status line, error, and framing anomaly.
// Returns the redacted response, the combined temporary secret set, and whether an
// undecodable encoded body was omitted fail-closed.
func redactBlindResponse(vault sessionVaultReader, res wire.RawHTTPResult, extraSecrets []string) (redacted wire.RawHTTPResult, allExtra []string, bodyOmitted bool) {
	redacted = res
	hdrs := responseHeadersForRedaction(res)
	harHdrs := harHeaders(hdrs)
	needsDecode, hasChunked, unsupportedTE := responseEncodingState(hdrs)

	var decodedBody []byte
	var omittedMarker string
	if len(res.ResponseBody) > 0 {
		if needsDecode {
			if res.Truncated || unsupportedTE {
				bodyOmitted = true
				omittedMarker = blindOmittedEncodedBodyMarker
			} else {
				bodyForDecode := res.ResponseBody
				if hasChunked {
					if dechunked, ok := decodeChunkedStrict(res.ResponseBody, blindDecodeBodyLimit); ok {
						bodyForDecode = dechunked
					} else {
						bodyOmitted = true
						omittedMarker = blindOmittedEncodedBodyMarker
					}
				}
				if !bodyOmitted {
					// Strip Transfer-Encoding once strictly dechunked so NewAccessAnswer does
					// not re-apply accessDechunk to plaintext bytes.
					decodeHdrs := make([]traffic.HARHeader, 0, len(harHdrs))
					for _, h := range harHdrs {
						if hasChunked && strings.EqualFold(strings.TrimSpace(h.Name), "transfer-encoding") {
							continue
						}
						decodeHdrs = append(decodeHdrs, h)
					}
					ans := traffic.NewAccessAnswer(res.StatusCode, decodeHdrs, bodyForDecode, true)
					if !ans.Whole {
						bodyOmitted = true
						omittedMarker = blindOmittedEncodedBodyMarker
					} else {
						decodedBody = ans.Body
					}
				}
			}
		} else if res.Truncated {
			// A truncated plain body (for example early EOF before Content-Length or wire
			// capture truncation) cannot be parsed reliably for fresh JSON/HTML credentials.
			bodyOmitted = true
			omittedMarker = blindOmittedTruncatedBodyMarker
		} else {
			decodedBody = res.ResponseBody
		}
	}

	responseSecrets := traffic.BlindResponseSecrets(res.StatusCode, harHdrs, decodedBody)
	allExtra = traffic.MergeBlindAdaptedSecrets(extraSecrets, responseSecrets)

	head := traffic.RedactBlindAdaptedHead(res.ResponseHead, nil, allExtra)
	head = vault.RedactSessionHead(head)

	var body []byte
	if bodyOmitted {
		body = []byte(omittedMarker)
		head = rewriteHeadHeaders(head, true, len(body))
	} else if len(res.ResponseBody) > 0 {
		scrubbed := traffic.RedactBlindAdaptedBytes(decodedBody, allExtra)
		scrubbed = vault.RedactSessionBytes(scrubbed)
		if needsDecode {
			head = rewriteHeadHeaders(head, true, len(scrubbed))
		} else if len(scrubbed) != len(res.ResponseBody) {
			head = rewriteHeadHeaders(head, false, len(scrubbed))
		}
		body = scrubbed
	}

	redacted.ResponseHead = head
	redacted.ResponseBody = body
	redacted.Body = body
	redacted.Headers = responseHeadersForRedaction(wire.RawHTTPResult{ResponseHead: head})
	redacted.StatusLine = string(vault.RedactSessionBytes([]byte(traffic.RedactBlindAdaptedText(res.StatusLine, allExtra))))
	redacted.Error = string(vault.RedactSessionBytes([]byte(traffic.RedactBlindAdaptedText(res.Error, allExtra))))
	redacted.FramingAnomaly = string(vault.RedactSessionBytes([]byte(traffic.RedactBlindAdaptedText(res.FramingAnomaly, allExtra))))
	if bodyOmitted {
		redacted.Truncated = true
	}
	return redacted, allExtra, bodyOmitted
}

func decodeChunkedStrict(body []byte, limit int) ([]byte, bool) {
	cr := httputil.NewChunkedReader(bytes.NewReader(body))
	out, err := io.ReadAll(io.LimitReader(cr, int64(limit)+1))
	if err != nil || len(out) > limit {
		return nil, false
	}
	return out, true
}

func responseHeadersForRedaction(res wire.RawHTTPResult) []wire.Header {
	if len(res.Headers) > 0 {
		return res.Headers
	}
	if len(res.ResponseHead) == 0 {
		return nil
	}
	lines := strings.Split(string(res.ResponseHead), "\n")
	var hdrs []wire.Header
	for i, line := range lines {
		if i == 0 {
			continue // status line
		}
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		name, val, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(name) != "" {
			hdrs = append(hdrs, wire.Header{Name: strings.TrimSpace(name), Value: strings.TrimSpace(val)})
		}
	}
	return hdrs
}

func responseEncodingState(headers []wire.Header) (needsDecode, hasChunked, unsupportedTE bool) {
	for _, h := range headers {
		lower := strings.ToLower(strings.TrimSpace(h.Name))
		switch lower {
		case "transfer-encoding":
			for _, part := range strings.Split(h.Value, ",") {
				tok := strings.ToLower(strings.TrimSpace(part))
				switch tok {
				case "", "identity", "none":
				case "chunked":
					needsDecode = true
					hasChunked = true
				default:
					needsDecode = true
					unsupportedTE = true
				}
			}
		case "content-encoding":
			for _, part := range strings.Split(h.Value, ",") {
				tok := strings.ToLower(strings.TrimSpace(part))
				switch tok {
				case "", "identity", "none":
				default:
					needsDecode = true
				}
			}
		}
	}
	return needsDecode, hasChunked, unsupportedTE
}

func rewriteHeadHeaders(rawHead []byte, stripEncoding bool, bodyLen int) []byte {
	if len(rawHead) == 0 {
		return rawHead
	}
	s := string(rawHead)
	var out strings.Builder
	out.Grow(len(s))
	lineIdx := 0
	inHeaders := true
	for len(s) > 0 {
		nl := strings.IndexByte(s, '\n')
		var line, eol string
		if nl < 0 {
			line = s
			s = ""
		} else {
			if nl > 0 && s[nl-1] == '\r' {
				line = s[:nl-1]
				eol = "\r\n"
			} else {
				line = s[:nl]
				eol = "\n"
			}
			s = s[nl+1:]
		}
		if lineIdx == 0 || !inHeaders {
			out.WriteString(line)
			out.WriteString(eol)
			lineIdx++
			continue
		}
		if line == "" {
			inHeaders = false
			out.WriteString(eol)
			continue
		}
		name, _, ok := strings.Cut(line, ":")
		if ok {
			lower := strings.ToLower(strings.TrimSpace(name))
			if stripEncoding && (lower == "transfer-encoding" || lower == "content-encoding") {
				continue
			}
			if lower == "content-length" {
				out.WriteString(name)
				out.WriteString(": ")
				out.WriteString(strconv.Itoa(bodyLen))
				out.WriteString(eol)
				continue
			}
		}
		out.WriteString(line)
		out.WriteString(eol)
	}
	return []byte(out.String())
}

func (t *ToolSet) browserSessionsTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: browserSessionsToolName,
		Description: "List live RAM-only browser sessions synced from the ARTEX browser extension (labels, jar type normal or incognito, allowed sites, cookie counts, token header names, and updated_at). " +
			"Never returns cookie or token values. Pass a session label via AuthMatrix owner.session or identities[].session to test access control blindly without exposing live credentials.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			vault, ok := WireRecorderFrom(ctx).(sessionVaultReader)
			if !ok {
				return actool.Errorf("browser_sessions: session vault is not available"), nil
			}
			sessions := vault.SessionSummaries()
			if sessions == nil {
				sessions = []traffic.SessionSummary{}
			}
			b, err := json.Marshal(map[string]any{"sessions": sessions})
			if err != nil {
				return actool.Errorf("browser_sessions: failed to encode sessions"), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}
