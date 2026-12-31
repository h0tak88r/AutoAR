package wire

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	stdunicode "unicode"
	"unicode/utf16"

	"github.com/Autumn-27/artex/egress"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/unicode"
)

// MaxWAFVariants bounds the number of deterministic protocol variants compiled
// by CompileWAFDifferential and sent by one waf_differential RawHTTP call.
const MaxWAFVariants = 24

// Deterministic WAF differential variant names.
const (
	WAFCharsetIBM037  = "charset_ibm037"
	WAFCharsetIBM500  = "charset_ibm500"
	WAFCharsetUTF16BE = "charset_utf16be"
	WAFCharsetUTF16LE = "charset_utf16le"

	WAFContentTypeQuotedCharset = "content_type_quoted_charset"
	WAFContentTypeExtraParam    = "content_type_extra_param"

	WAFJSONUnicodeEscape = "json_unicode_escape"

	WAFChunkedSplit      = "chunked_split"
	WAFChunkedExtensions = "chunked_extensions"

	WAFMultipartQuotedBoundary        = "multipart_quoted_boundary"
	WAFMultipartDispositionCase       = "multipart_disposition_case"
	WAFMultipartDispositionWhitespace = "multipart_disposition_whitespace"

	WAFHPPQueryBenignFirst  = "hpp_query_benign_first"
	WAFHPPQueryBlockedFirst = "hpp_query_blocked_first"
	WAFHPPBodyBenignFirst   = "hpp_body_benign_first"
	WAFHPPBodyBlockedFirst  = "hpp_body_blocked_first"
)

// DefaultWAFVariants is the deterministic compile order for waf_differential.
var DefaultWAFVariants = []string{
	WAFCharsetIBM037,
	WAFCharsetIBM500,
	WAFCharsetUTF16BE,
	WAFCharsetUTF16LE,
	WAFContentTypeQuotedCharset,
	WAFContentTypeExtraParam,
	WAFJSONUnicodeEscape,
	WAFChunkedSplit,
	WAFChunkedExtensions,
	WAFMultipartQuotedBoundary,
	WAFMultipartDispositionCase,
	WAFMultipartDispositionWhitespace,
	WAFHPPQueryBenignFirst,
	WAFHPPQueryBlockedFirst,
	WAFHPPBodyBenignFirst,
	WAFHPPBodyBlockedFirst,
}

// Access-control variant names: a proxy in front of an application can refuse a
// path or a client that the application itself serves.
const (
	ACLOriginalURL       = "acl_x_original_url"
	ACLRewriteURL        = "acl_x_rewrite_url"
	ACLForwardedFor      = "acl_x_forwarded_for"
	ACLCustomIPAuth      = "acl_x_custom_ip_authorization"
	ACLRealIP            = "acl_x_real_ip"
	ACLPathDotSegment    = "acl_path_dot_segment"
	ACLPathParameter     = "acl_path_dotdot_parameter"
	ACLPathDoubleSlash   = "acl_path_double_slash"
	ACLPathTrailingSlash = "acl_path_trailing_slash"
	ACLPathJSONSuffix    = "acl_path_json_suffix"
)

// ACLVariants is the compile order of the access-control variants, which follow
// DefaultWAFVariants. They have a list of their own because the RawHTTP schema
// names every entry of DefaultWAFVariants and goes out with each worker request.
var ACLVariants = []string{
	ACLOriginalURL,
	ACLRewriteURL,
	ACLForwardedFor,
	ACLCustomIPAuth,
	ACLRealIP,
	ACLPathDotSegment,
	ACLPathParameter,
	ACLPathDoubleSlash,
	ACLPathTrailingSlash,
	ACLPathJSONSuffix,
}

// Categories of the access-control variants.
const (
	aclRewrite = "acl_rewrite" // the path travels in a header
	aclClient  = "acl_client"  // the client claims a loopback address
	aclPath    = "acl_path"    // another spelling of the path
)

// WAFDifferentialRequest describes one bounded differential probe. The benign
// baseline is expected to pass the WAF and the blocked probe is expected to be
// rejected with 403/406. Variants are compiled from BlockedProbe while keeping
// the same external scheme://host:port authority as BenignBaseline.
type WAFDifferentialRequest struct {
	BenignBaseline RawHTTPRequest `json:"benign_baseline"`
	BlockedProbe   RawHTTPRequest `json:"blocked_probe"`
	Variants       []string       `json:"variants,omitempty"`
	SendCheck      func() error   `json:"-"`
}

// WAFCompiledVariant is one deterministic wire request derived from the
// blocked probe.
type WAFCompiledVariant struct {
	Variant     string
	Category    string
	Request     RawHTTPRequest
	RequestHead []byte
	RequestBody []byte
	Wire        []byte
}

// WAFVariantResult is the comparison of one variant's response against the
// benign baseline and the blocked-probe signatures. See wafCrossed for
// BypassCandidate.
type WAFVariantResult struct {
	Variant         string         `json:"variant"`
	Category        string         `json:"category,omitempty"`
	Request         RawHTTPRequest `json:"-"`
	Response        *RawHTTPResult `json:"-"`
	StatusCode      int            `json:"status,omitempty"`
	StatusLine      string         `json:"status_line,omitempty"`
	Skeleton        string         `json:"skeleton,omitempty"`
	HeaderFP        string         `json:"header_fp,omitempty"`
	MatchesBlocked  bool           `json:"matches_blocked"`
	MatchesBenign   bool           `json:"matches_benign"`
	BypassCandidate bool           `json:"bypass_candidate"`
	Error           string         `json:"error,omitempty"`
	Truncated       bool           `json:"truncated,omitempty"`
	TransportError  bool           `json:"-"`
}

// WAFDifferentialResult holds the two calibration responses, every variant
// result, and the explicit list of variants that crossed the WAF. Aborted is
// send_check or bot_checkpoint when the remaining variants were not sent.
type WAFDifferentialResult struct {
	BenignBaseline   RawHTTPResult      `json:"-"`
	BlockedProbe     RawHTTPResult      `json:"-"`
	BenignSignature  string             `json:"-"`
	BlockedSignature string             `json:"-"`
	Variants         []WAFVariantResult `json:"variants"`
	BypassCandidates []string           `json:"bypass_candidates"`
	Aborted          string             `json:"aborted,omitempty"`
}

// CompileWAFDifferential deterministically compiles at most MaxWAFVariants
// RFC-conformant variants of BlockedProbe. It never dials.
func CompileWAFDifferential(req WAFDifferentialRequest) ([]WAFCompiledVariant, error) {
	if strings.TrimSpace(req.BenignBaseline.URL) == "" {
		return nil, errors.New("waf_differential benign_baseline url is required")
	}
	if strings.TrimSpace(req.BlockedProbe.URL) == "" {
		return nil, errors.New("waf_differential blocked_probe url is required")
	}
	if len(req.BenignBaseline.RawWire) > 0 || len(req.BlockedProbe.RawWire) > 0 {
		return nil, errors.New("waf_differential benign_baseline and blocked_probe must use structured method/headers/body, not raw_wire")
	}
	if len(req.Variants) > MaxWAFVariants {
		return nil, fmt.Errorf("waf_differential variants count %d exceeds maximum %d", len(req.Variants), MaxWAFVariants)
	}
	benignTI, _, err := parseRequestURL(req.BenignBaseline.URL)
	if err != nil {
		return nil, fmt.Errorf("waf_differential benign_baseline: %w", err)
	}
	probeTI, _, err := parseRequestURL(req.BlockedProbe.URL)
	if err != nil {
		return nil, fmt.Errorf("waf_differential blocked_probe: %w", err)
	}
	if benignTI.scheme != probeTI.scheme || !strings.EqualFold(benignTI.host, probeTI.host) || benignTI.port != probeTI.port {
		return nil, fmt.Errorf("waf_differential baseline and probe must target the same scheme://host:port (got %s://%s:%d and %s://%s:%d)",
			benignTI.scheme, benignTI.host, benignTI.port, probeTI.scheme, probeTI.host, probeTI.port)
	}
	if _, _, _, err := req.BenignBaseline.BuildRequest(); err != nil {
		return nil, fmt.Errorf("waf_differential benign_baseline: %w", err)
	}
	probe := req.BlockedProbe
	probe.AllowAmbiguousFraming = true
	_, probeBody, _, err := probe.BuildRequest()
	if err != nil {
		return nil, fmt.Errorf("waf_differential blocked_probe: %w", err)
	}

	headers := cloneWAFHeaders(probe.Headers)
	ct, hasCT := wafHeaderValue(headers, "Content-Type")
	bodyKind := classifyWAFBody(ct, probeBody)
	hadFraming := len(probeBody) > 0 || wafHasHeader(headers, "Content-Length") || wafHasHeader(headers, "Transfer-Encoding")

	compiled := make([]WAFCompiledVariant, 0, MaxWAFVariants)
	add := func(name, category string, variant RawHTTPRequest) error {
		variant.SendCheck = nil
		variant.AllowArbitraryHost = false
		variant.AllowAmbiguousFraming = true
		head, body, _, err := variant.BuildRequest()
		if err != nil {
			return fmt.Errorf("waf_differential %s: %w", name, err)
		}
		wireBytes := slices.Concat(head, body)
		compiled = append(compiled, WAFCompiledVariant{
			Variant: name, Category: category, Request: variant,
			RequestHead: append([]byte(nil), head...), RequestBody: append([]byte(nil), body...), Wire: wireBytes,
		})
		return nil
	}

	// Charset transcoding of application/x-www-form-urlencoded bodies and
	// additional Content-Type parameter forms.
	if bodyKind == wafBodyForm {
		charsets := []struct {
			name string
			enc  string
		}{
			{WAFCharsetIBM037, "ibm037"},
			{WAFCharsetIBM500, "ibm500"},
			{WAFCharsetUTF16BE, "utf-16be"},
			{WAFCharsetUTF16LE, "utf-16le"},
		}
		if len(probeBody) > 0 {
			for _, cs := range charsets {
				encoded, ok := encodeWAFCharset(probeBody, cs.enc)
				if !ok {
					continue
				}
				h := cloneWAFHeaders(headers)
				h = replaceWAFHeader(h, "Content-Type", "application/x-www-form-urlencoded; charset="+cs.enc)
				h = setWAFFraming(h, len(encoded), false, hadFraming)
				v := probe
				v.Headers = h
				v.Body = encoded
				if err := add(cs.name, "charset", v); err != nil {
					return nil, err
				}
			}
		}
		v := probe
		h := cloneWAFHeaders(headers)
		h = replaceWAFHeader(h, "Content-Type", `application/x-www-form-urlencoded; charset="utf-8"`)
		h = setWAFFraming(h, len(probeBody), false, hadFraming)
		v.Headers = h
		v.Body = append([]byte(nil), probeBody...)
		if err := add(WAFContentTypeQuotedCharset, "content_type", v); err != nil {
			return nil, err
		}
	}
	if hasCT && strings.TrimSpace(ct) != "" {
		extra := appendWAFFormParam(ct, "x-ark=1")
		if extra != ct {
			v := probe
			h := cloneWAFHeaders(headers)
			h = replaceWAFHeader(h, "Content-Type", extra)
			h = setWAFFraming(h, len(probeBody), false, hadFraming)
			v.Headers = h
			v.Body = append([]byte(nil), probeBody...)
			if err := add(WAFContentTypeExtraParam, "content_type", v); err != nil {
				return nil, err
			}
		}
	}

	// JSON \uXXXX escapes on sensitive keys/values.
	if bodyKind == wafBodyJSON {
		escaped, ok := escapeWAFJSONSensitive(probeBody, req.BenignBaseline.Body)
		if ok {
			v := probe
			h := cloneWAFHeaders(headers)
			h = setWAFFraming(h, len(escaped), false, hadFraming)
			v.Headers = h
			v.Body = escaped
			if err := add(WAFJSONUnicodeEscape, "json", v); err != nil {
				return nil, err
			}
		}
	}

	// Legal Transfer-Encoding: chunked fragmentation. No Content-Length is
	// retained, so there is never a CL/TE disagreement.
	if len(probeBody) > 0 {
		for _, spec := range []struct {
			name      string
			chunkSize int
			extension bool
		}{
			{WAFChunkedSplit, 1, false},
			{WAFChunkedExtensions, 2, true},
		} {
			chunked, ok := chunkBodyBounded(probeBody, spec.chunkSize, spec.extension)
			if !ok {
				continue
			}
			v := probe
			h := cloneWAFHeaders(headers)
			h = setWAFFraming(h, 0, true, true)
			v.Headers = h
			v.Body = chunked
			if err := add(spec.name, "chunked", v); err != nil {
				return nil, err
			}
		}
	}

	// multipart/form-data boundary quoting and Content-Disposition case/OWS.
	if bodyKind == wafBodyMultipart {
		boundary := wafMultipartBoundary(ct)
		if boundary != "" && len(probeBody) > 0 {
			v := probe
			h := cloneWAFHeaders(headers)
			h = replaceWAFHeader(h, "Content-Type", `multipart/form-data; boundary="`+quoteMediaTypeValue(boundary)+`"`)
			h = setWAFFraming(h, len(probeBody), false, hadFraming)
			v.Headers = h
			v.Body = append([]byte(nil), probeBody...)
			if err := add(WAFMultipartQuotedBoundary, "multipart", v); err != nil {
				return nil, err
			}
			if rewritten, changed := rewriteMultipartDisposition(probeBody, wafDispositionCase); changed {
				v := probe
				h := cloneWAFHeaders(headers)
				h = setWAFFraming(h, len(rewritten), false, hadFraming)
				v.Headers = h
				v.Body = rewritten
				if err := add(WAFMultipartDispositionCase, "multipart", v); err != nil {
					return nil, err
				}
			}
			if rewritten, changed := rewriteMultipartDisposition(probeBody, wafDispositionWhitespace); changed {
				v := probe
				h := cloneWAFHeaders(headers)
				h = setWAFFraming(h, len(rewritten), false, hadFraming)
				v.Headers = h
				v.Body = rewritten
				if err := add(WAFMultipartDispositionWhitespace, "multipart", v); err != nil {
					return nil, err
				}
			}
		}
	}

	// HPP duplication: place a benign value first or last around the blocked
	// value in the query string and in an urlencoded body.
	if bodyKind == wafBodyForm && len(probeBody) > 0 {
		probePairs := parseWAFFormPairs(string(probeBody))
		benignPairs := parseWAFFormPairs(string(req.BenignBaseline.Body))
		if pi, bi, ok := findWAFDiffPair(probePairs, benignPairs); ok {
			benignRaw := probePairs[pi].rawName + "=" + benignPairs[bi].rawValue
			for _, order := range []struct {
				name        string
				benignFirst bool
			}{
				{WAFHPPBodyBenignFirst, true},
				{WAFHPPBodyBlockedFirst, false},
			} {
				bodyPairs := make([]string, 0, len(probePairs)+1)
				for i, pair := range probePairs {
					if i != pi {
						bodyPairs = append(bodyPairs, pair.raw)
						continue
					}
					if order.benignFirst {
						bodyPairs = append(bodyPairs, benignRaw, pair.raw)
					} else {
						bodyPairs = append(bodyPairs, pair.raw, benignRaw)
					}
				}
				body := []byte(strings.Join(bodyPairs, "&"))
				v := probe
				h := cloneWAFHeaders(headers)
				h = setWAFFraming(h, len(body), false, hadFraming)
				v.Headers = h
				v.Body = body
				if err := add(order.name, "hpp", v); err != nil {
					return nil, err
				}
			}
		}
	}
	if probeURL, err := url.Parse(probe.URL); err == nil && probeURL.RawQuery != "" {
		benignURL, berr := url.Parse(req.BenignBaseline.URL)
		if berr == nil {
			probePairs := parseWAFFormPairs(probeURL.RawQuery)
			benignPairs := parseWAFFormPairs(benignURL.RawQuery)
			if pi, bi, ok := findWAFDiffPair(probePairs, benignPairs); ok {
				benignRaw := probePairs[pi].rawName + "=" + benignPairs[bi].rawValue
				for _, order := range []struct {
					name        string
					benignFirst bool
				}{
					{WAFHPPQueryBenignFirst, true},
					{WAFHPPQueryBlockedFirst, false},
				} {
					queryPairs := make([]string, 0, len(probePairs)+1)
					for i, pair := range probePairs {
						if i != pi {
							queryPairs = append(queryPairs, pair.raw)
							continue
						}
						if order.benignFirst {
							queryPairs = append(queryPairs, benignRaw, pair.raw)
						} else {
							queryPairs = append(queryPairs, pair.raw, benignRaw)
						}
					}
					updatedURL := *probeURL
					updatedURL.RawQuery = strings.Join(queryPairs, "&")
					v := probe
					v.URL = updatedURL.String()
					h := cloneWAFHeaders(headers)
					h = setWAFFraming(h, len(probeBody), false, hadFraming)
					v.Headers = h
					v.Body = append([]byte(nil), probeBody...)
					if err := add(order.name, "hpp", v); err != nil {
						return nil, err
					}
				}
			}
		}
	}

	if err := compileACLVariants(probe, req.BenignBaseline.URL, headers, hadFraming, add); err != nil {
		return nil, err
	}

	if len(req.Variants) > 0 {
		byName := map[string]WAFCompiledVariant{}
		for _, c := range compiled {
			byName[c.Variant] = c
		}
		known := map[string]bool{}
		for _, name := range DefaultWAFVariants {
			known[name] = true
		}
		for _, name := range ACLVariants {
			known[name] = true
		}
		selected := make([]WAFCompiledVariant, 0, len(req.Variants))
		seen := map[string]bool{}
		for _, rawName := range req.Variants {
			name := strings.TrimSpace(rawName)
			if !known[name] {
				return nil, fmt.Errorf("waf_differential unknown variant %q", rawName)
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			c, ok := byName[name]
			if !ok {
				return nil, fmt.Errorf("waf_differential variant %q is not applicable to this request", name)
			}
			selected = append(selected, c)
		}
		compiled = selected
	}
	deduped := make([]WAFCompiledVariant, 0, len(compiled))
	seenWire := make(map[string]bool, len(compiled))
	for _, c := range compiled {
		key := string(c.Wire)
		if seenWire[key] {
			continue
		}
		seenWire[key] = true
		deduped = append(deduped, c)
	}
	compiled = deduped
	if len(compiled) == 0 {
		return nil, errors.New("waf_differential produced no applicable variants")
	}
	if len(compiled) > MaxWAFVariants {
		return nil, fmt.Errorf("waf_differential compiled %d variants, exceeding maximum %d", len(compiled), MaxWAFVariants)
	}
	return compiled, nil
}

// compileACLVariants adds the forms of a refused request that an application can
// still serve when the refusal comes from an access rule in front of it. Method,
// body and the other headers stay those of the probe.
func compileACLVariants(probe RawHTTPRequest, benignURL string, headers []Header, hadFraming bool, add func(name, category string, variant RawHTTPRequest) error) error {
	u, err := url.Parse(strings.TrimSpace(probe.URL))
	if err != nil {
		return err
	}
	compile := func(name, category, rawURL, header, value string) error {
		h := setWAFFraming(headers, len(probe.Body), false, hadFraming)
		if header != "" {
			h = replaceWAFHeader(h, header, value)
		}
		v := probe
		v.URL, v.Headers = rawURL, h
		v.Body = append([]byte(nil), probe.Body...)
		return add(name, category, v)
	}

	// The request line names the page that passes and the header the refused one,
	// so this says something only when the two are different pages.
	notRoot := strings.Trim(u.EscapedPath(), "/") != ""
	if notRoot && !wafSamePath(probe.URL, benignURL) {
		for _, v := range [][2]string{{ACLOriginalURL, "X-Original-URL"}, {ACLRewriteURL, "X-Rewrite-URL"}} {
			if err := compile(v[0], aclRewrite, benignURL, v[1], u.RequestURI()); err != nil {
				return err
			}
		}
	}

	const loopback = "127.0.0.1"
	for _, v := range [][2]string{{ACLForwardedFor, "X-Forwarded-For"}, {ACLCustomIPAuth, "X-Custom-IP-Authorization"}, {ACLRealIP, "X-Real-IP"}} {
		if sent, _ := wafHeaderValue(headers, v[1]); strings.TrimSpace(sent) == loopback {
			continue // the probe itself was refused with it
		}
		if err := compile(v[0], aclClient, probe.URL, v[1], loopback); err != nil {
			return err
		}
	}

	if !notRoot {
		return nil
	}
	full := u.EscapedPath()
	bare := strings.TrimRight(full, "/")
	cut := strings.LastIndexByte(bare, '/') + 1
	parent, leaf := full[:cut], full[cut:]
	// The segment that ..; leaves is entered again, so that the variant still
	// names the refused resource and not one beside its directory.
	again := strings.TrimPrefix(parent[strings.LastIndexByte(strings.TrimRight(parent, "/"), '/')+1:], "/")
	paths := [][2]string{
		{ACLPathDotSegment, "/%2e" + full},
		{ACLPathParameter, parent + "..;/" + again + leaf},
		{ACLPathDoubleSlash, "/" + full},
	}
	if bare == full {
		paths = append(paths, [2]string{ACLPathTrailingSlash, full + "/"})
	}
	if !strings.HasSuffix(strings.ToLower(bare), ".json") {
		paths = append(paths, [2]string{ACLPathJSONSuffix, bare + ".json"})
	}
	for _, v := range paths {
		rawURL := u.Scheme + "://" + u.Host + v[1]
		if u.RawQuery != "" {
			rawURL += "?" + u.RawQuery
		}
		if err := compile(v[0], aclPath, rawURL, "", ""); err != nil {
			return err
		}
	}
	return nil
}

// wafSamePath reports whether two URLs name the same host and path, however the
// path is written.
func wafSamePath(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	return errA == nil && errB == nil && strings.EqualFold(ua.Hostname(), ub.Hostname()) &&
		path.Clean("/"+ua.Path) == path.Clean("/"+ub.Path)
}

type wafBodyKind int

const (
	wafBodyOther wafBodyKind = iota
	wafBodyForm
	wafBodyJSON
	wafBodyMultipart
)

func classifyWAFBody(contentType string, body []byte) wafBodyKind {
	base := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(base, ';'); i >= 0 {
		base = strings.TrimSpace(base[:i])
	}
	trimmed := bytes.TrimSpace(body)
	switch {
	case base == "multipart/form-data":
		return wafBodyMultipart
	case base == "application/x-www-form-urlencoded":
		return wafBodyForm
	case strings.Contains(base, "json"):
		return wafBodyJSON
	}
	if len(trimmed) == 0 {
		return wafBodyOther
	}
	if (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid(trimmed) {
		return wafBodyJSON
	}
	if strings.Contains(string(trimmed), "=") && !strings.ContainsAny(string(trimmed), " \t\r\n") {
		return wafBodyForm
	}
	return wafBodyOther
}

func cloneWAFHeaders(in []Header) []Header {
	out := make([]Header, len(in))
	copy(out, in)
	return out
}

func wafHeaderValue(headers []Header, name string) (string, bool) {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			return h.Value, true
		}
	}
	return "", false
}

func wafHasHeader(headers []Header, name string) bool {
	_, ok := wafHeaderValue(headers, name)
	return ok
}

func replaceWAFHeader(headers []Header, name, value string) []Header {
	out := make([]Header, 0, len(headers))
	replaced := false
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			if !replaced {
				out = append(out, Header{Name: stringValueForHeader(name), Value: value})
				replaced = true
			}
			continue
		}
		out = append(out, h)
	}
	if !replaced {
		out = append(out, Header{Name: stringValueForHeader(name), Value: value})
	}
	return out
}

func stringValueForHeader(name string) string {
	switch strings.ToLower(name) {
	case "content-type":
		return "Content-Type"
	case "content-length":
		return "Content-Length"
	case "transfer-encoding":
		return "Transfer-Encoding"
	default:
		return name
	}
}

// setWAFFraming removes any inbound Content-Length/Transfer-Encoding and adds
// exactly one legal framing header. Chunked requests never carry a
// Content-Length, so generated variants cannot create CL/TE desynchronization.
func setWAFFraming(headers []Header, bodyLen int, chunked, addContentLength bool) []Header {
	out := make([]Header, 0, len(headers))
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		if name == "content-length" || name == "transfer-encoding" {
			continue
		}
		out = append(out, h)
	}
	if chunked {
		out = append(out, Header{Name: "Transfer-Encoding", Value: "chunked"})
	} else if addContentLength {
		out = append(out, Header{Name: "Content-Length", Value: strconv.Itoa(bodyLen)})
	}
	return out
}

func appendWAFFormParam(contentType, param string) string {
	ct := strings.TrimSpace(contentType)
	if ct == "" || strings.Contains(strings.ToLower(ct), strings.ToLower(param)) {
		return ct
	}
	return ct + "; " + param
}

func encodeWAFCharset(body []byte, charset string) ([]byte, bool) {
	switch charset {
	case "ibm037":
		out, err := charmap.CodePage037.NewEncoder().Bytes(body)
		return out, err == nil
	case "ibm500":
		out, err := encodeIBM500(body)
		return out, err == nil
	case "utf-16be":
		out, err := unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM).NewEncoder().Bytes(body)
		return out, err == nil
	case "utf-16le":
		out, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder().Bytes(body)
		return out, err == nil
	default:
		return nil, false
	}
}

// IBM500 decode table (bytes 0x00..0xff -> Unicode code points). x/text does
// not expose Code Page 500, so wire carries the small reverse table directly.
var ibm500Decode = [256]rune{
	0x0000, 0x0001, 0x0002, 0x0003, 0x009C, 0x0009, 0x0086, 0x007F,
	0x0097, 0x008D, 0x008E, 0x000B, 0x000C, 0x000D, 0x000E, 0x000F,
	0x0010, 0x0011, 0x0012, 0x0013, 0x009D, 0x0085, 0x0008, 0x0087,
	0x0018, 0x0019, 0x0092, 0x008F, 0x001C, 0x001D, 0x001E, 0x001F,
	0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x000A, 0x0017, 0x001B,
	0x0088, 0x0089, 0x008A, 0x008B, 0x008C, 0x0005, 0x0006, 0x0007,
	0x0090, 0x0091, 0x0016, 0x0093, 0x0094, 0x0095, 0x0096, 0x0004,
	0x0098, 0x0099, 0x009A, 0x009B, 0x0014, 0x0015, 0x009E, 0x001A,
	0x0020, 0x00A0, 0x00E2, 0x00E4, 0x00E0, 0x00E1, 0x00E3, 0x00E5,
	0x00E7, 0x00F1, 0x005B, 0x002E, 0x003C, 0x0028, 0x002B, 0x0021,
	0x0026, 0x00E9, 0x00EA, 0x00EB, 0x00E8, 0x00ED, 0x00EE, 0x00EF,
	0x00EC, 0x00DF, 0x005D, 0x0024, 0x002A, 0x0029, 0x003B, 0x005E,
	0x002D, 0x002F, 0x00C2, 0x00C4, 0x00C0, 0x00C1, 0x00C3, 0x00C5,
	0x00C7, 0x00D1, 0x00A6, 0x002C, 0x0025, 0x005F, 0x003E, 0x003F,
	0x00F8, 0x00C9, 0x00CA, 0x00CB, 0x00C8, 0x00CD, 0x00CE, 0x00CF,
	0x00CC, 0x0060, 0x003A, 0x0023, 0x0040, 0x0027, 0x003D, 0x0022,
	0x00D8, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067,
	0x0068, 0x0069, 0x00AB, 0x00BB, 0x00F0, 0x00FD, 0x00FE, 0x00B1,
	0x00B0, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F, 0x0070,
	0x0071, 0x0072, 0x00AA, 0x00BA, 0x00E6, 0x00B8, 0x00C6, 0x00A4,
	0x00B5, 0x007E, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077, 0x0078,
	0x0079, 0x007A, 0x00A1, 0x00BF, 0x00D0, 0x00DD, 0x00DE, 0x00AE,
	0x00A2, 0x00A3, 0x00A5, 0x00B7, 0x00A9, 0x00A7, 0x00B6, 0x00BC,
	0x00BD, 0x00BE, 0x00AC, 0x007C, 0x00AF, 0x00A8, 0x00B4, 0x00D7,
	0x007B, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
	0x0048, 0x0049, 0x00AD, 0x00F4, 0x00F6, 0x00F2, 0x00F3, 0x00F5,
	0x007D, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F, 0x0050,
	0x0051, 0x0052, 0x00B9, 0x00FB, 0x00FC, 0x00F9, 0x00FA, 0x00FF,
	0x005C, 0x00F7, 0x0053, 0x0054, 0x0055, 0x0056, 0x0057, 0x0058,
	0x0059, 0x005A, 0x00B2, 0x00D4, 0x00D6, 0x00D2, 0x00D3, 0x00D5,
	0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037,
	0x0038, 0x0039, 0x00B3, 0x00DB, 0x00DC, 0x00D9, 0x00DA, 0x009F,
}

var ibm500Encode = func() map[rune]byte {
	m := make(map[rune]byte, len(ibm500Decode))
	for b, r := range ibm500Decode {
		if _, exists := m[r]; !exists {
			m[r] = byte(b)
		}
	}
	return m
}()

func encodeIBM500(body []byte) ([]byte, error) {
	out := make([]byte, 0, len(body))
	for _, r := range string(body) {
		b, ok := ibm500Encode[r]
		if !ok {
			return nil, fmt.Errorf("rune U+%04X is not representable in IBM500", r)
		}
		out = append(out, b)
	}
	return out, nil
}

func chunkBodyBounded(body []byte, chunkSize int, extension bool) ([]byte, bool) {
	if len(body) == 0 || chunkSize <= 0 {
		return nil, false
	}
	for attempts := 0; attempts < 8; attempts++ {
		var b bytes.Buffer
		for i := 0; i < len(body); i += chunkSize {
			end := i + chunkSize
			if end > len(body) {
				end = len(body)
			}
			fmt.Fprintf(&b, "%x", end-i)
			if extension {
				b.WriteString(";x=1")
			}
			b.WriteString("\r\n")
			b.Write(body[i:end])
			b.WriteString("\r\n")
		}
		b.WriteString("0\r\n\r\n")
		if b.Len() <= maxRawBuffered {
			return b.Bytes(), true
		}
		chunkSize *= 2
	}
	return nil, false
}

func quoteMediaTypeValue(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v)
}

var boundaryParamRE = regexp.MustCompile(`(?i)boundary=`)

func wafMultipartBoundary(contentType string) string {
	if _, params, err := mime.ParseMediaType(contentType); err == nil {
		if b := strings.TrimSpace(params["boundary"]); b != "" {
			return b
		}
	}
	loc := boundaryParamRE.FindStringIndex(contentType)
	if loc == nil {
		return ""
	}
	v := strings.TrimSpace(contentType[loc[1]:])
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		if unquoted, err := strconv.Unquote(v); err == nil {
			return unquoted
		}
		v = v[1 : len(v)-1]
	}
	return strings.TrimSpace(v)
}

type wafDispositionStyle int

const (
	wafDispositionCase wafDispositionStyle = iota
	wafDispositionWhitespace
)

func rewriteMultipartDisposition(body []byte, style wafDispositionStyle) ([]byte, bool) {
	lines := bytes.Split(body, []byte("\n"))
	changed := false
	out := make([][]byte, 0, len(lines))
	for _, line := range lines {
		hadCR := len(line) > 0 && line[len(line)-1] == '\r'
		core := line
		if hadCR {
			core = line[:len(line)-1]
		}
		trimmed := bytes.TrimLeft(core, " \t")
		prefixLen := len(core) - len(trimmed)
		colon := bytes.IndexByte(trimmed, ':')
		if colon <= 0 || !bytes.EqualFold(bytes.TrimSpace(trimmed[:colon]), []byte("Content-Disposition")) {
			out = append(out, line)
			continue
		}
		value := bytes.TrimLeft(trimmed[colon+1:], " \t")
		rewritten := make([]byte, 0, len(core))
		rewritten = append(rewritten, core[:prefixLen]...)
		switch style {
		case wafDispositionCase:
			rewritten = append(rewritten, "cOnTeNt-DiSpOsItIoN: "...)
		case wafDispositionWhitespace:
			rewritten = append(rewritten, "Content-Disposition:    "...)
		}
		rewritten = append(rewritten, value...)
		if hadCR {
			rewritten = append(rewritten, '\r')
		}
		out = append(out, rewritten)
		changed = true
	}
	if !changed {
		return nil, false
	}
	return bytes.Join(out, []byte("\n")), true
}

// --- JSON Unicode escaping ---

type wafJSONLeaf struct {
	path  string
	value string
}

func decodeWAFJSON(body []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

func flattenWAFJSON(v any, path string, out *[]wafJSONLeaf) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			p := path + "." + strconv.Quote(k)
			*out = append(*out, wafJSONLeaf{path: p + "\x00key", value: k})
			flattenWAFJSON(child, p, out)
		}
	case []any:
		for i, child := range x {
			flattenWAFJSON(child, path+"["+strconv.Itoa(i)+"]", out)
		}
	case string:
		*out = append(*out, wafJSONLeaf{path: path, value: x})
	}
}

func wafJSONLooksSensitive(s string) bool {
	lower := strings.ToLower(s)
	for _, token := range []string{
		"'", "\"", "<", ">", ";", "--", "../", "..\\", "$(", "${", "{{", "}}",
		"union", "select", "script", "onerror", "cmd", "exec", "/etc/passwd",
		"sleep(", "or 1=1", "alert(",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func escapeWAFJSONSensitive(blockedBody, benignBody []byte) ([]byte, bool) {
	blocked, ok := decodeWAFJSON(blockedBody)
	if !ok {
		return nil, false
	}
	var benign any
	if b, ok := decodeWAFJSON(benignBody); ok {
		benign = b
	}
	var blockedLeaves []wafJSONLeaf
	flattenWAFJSON(blocked, "$", &blockedLeaves)
	if len(blockedLeaves) == 0 {
		return nil, false
	}
	benignValues := map[string]string{}
	if benign != nil {
		var benignLeaves []wafJSONLeaf
		flattenWAFJSON(benign, "$", &benignLeaves)
		for _, leaf := range benignLeaves {
			benignValues[leaf.path] = leaf.value
		}
	}
	sensitive := map[string]bool{}
	for _, leaf := range blockedLeaves {
		if bv, exists := benignValues[leaf.path]; !exists || bv != leaf.value || wafJSONLooksSensitive(leaf.value) {
			sensitive[leaf.path] = true
		}
	}
	if len(sensitive) == 0 {
		for _, leaf := range blockedLeaves {
			sensitive[leaf.path] = true
		}
	}
	var out bytes.Buffer
	if !writeWAFJSONValue(&out, blocked, "$", sensitive) {
		return nil, false
	}
	if bytes.Equal(out.Bytes(), blockedBody) {
		return nil, false
	}
	return out.Bytes(), true
}

func writeWAFJSONValue(out *bytes.Buffer, v any, path string, sensitive map[string]bool) bool {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			childPath := path + "." + strconv.Quote(k)
			if sensitive[childPath+"\x00key"] {
				writeWAFJSONEscapedString(out, k)
			} else {
				b, _ := json.Marshal(k)
				out.Write(b)
			}
			out.WriteByte(':')
			if !writeWAFJSONValue(out, x[k], childPath, sensitive) {
				return false
			}
		}
		out.WriteByte('}')
		return true
	case []any:
		out.WriteByte('[')
		for i, child := range x {
			if i > 0 {
				out.WriteByte(',')
			}
			if !writeWAFJSONValue(out, child, path+"["+strconv.Itoa(i)+"]", sensitive) {
				return false
			}
		}
		out.WriteByte(']')
		return true
	case string:
		if sensitive[path] {
			writeWAFJSONEscapedString(out, x)
		} else {
			b, _ := json.Marshal(x)
			out.Write(b)
		}
		return true
	case json.Number:
		out.WriteString(x.String())
		return true
	case bool:
		if x {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
		return true
	case nil:
		out.WriteString("null")
		return true
	default:
		return false
	}
}

func writeWAFJSONEscapedString(out *bytes.Buffer, s string) {
	out.WriteByte('"')
	for _, r := range s {
		if r <= 0xFFFF {
			fmt.Fprintf(out, `\u%04x`, r)
			continue
		}
		r1, r2 := utf16.EncodeRune(r)
		fmt.Fprintf(out, `\u%04x\u%04x`, r1, r2)
	}
	out.WriteByte('"')
}

// --- HPP helpers ---

type wafPair struct {
	raw      string
	rawName  string
	rawValue string
	name     string
	value    string
}

func parseWAFFormPairs(s string) []wafPair {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, "&")
	out := make([]wafPair, 0, len(parts))
	for _, raw := range parts {
		if raw == "" {
			continue
		}
		namePart, valuePart, hasEq := strings.Cut(raw, "=")
		name, err := url.QueryUnescape(namePart)
		if err != nil {
			name = namePart
		}
		value, err := url.QueryUnescape(valuePart)
		if err != nil {
			value = valuePart
		}
		if !hasEq {
			valuePart = ""
		}
		out = append(out, wafPair{raw: raw, rawName: namePart, rawValue: valuePart, name: name, value: value})
	}
	return out
}

func findWAFDiffPair(probe, benign []wafPair) (int, int, bool) {
	firstMatch := -1
	firstBenign := -1
	for pi, p := range probe {
		bi := -1
		for i, b := range benign {
			if b.name == p.name {
				bi = i
				break
			}
		}
		if bi < 0 {
			continue
		}
		if benign[bi].value != p.value {
			return pi, bi, true
		}
		if firstMatch < 0 {
			firstMatch, firstBenign = pi, bi
		}
	}
	if firstMatch >= 0 {
		return firstMatch, firstBenign, true
	}
	return 0, 0, false
}

// --- Probe execution ---

type wafResponseSignature struct {
	status   int
	skeleton string
	headerFP string
	cookies  string
}

func (s wafResponseSignature) String() string {
	return fmt.Sprintf("%d|%s|%s|%s", s.status, s.skeleton, s.headerFP, s.cookies)
}

func wafResponseSignatureOf(r RawHTTPResult) wafResponseSignature {
	skeleton, headerFP, cookies := wireResponseShape(r)
	return wafResponseSignature{
		status: r.StatusCode, skeleton: skeleton, headerFP: headerFP,
		cookies: strings.Join(cookies, ","),
	}
}

// wafCrossed reports whether an answer shows that a variant got past what refused
// the probe. The status has to be one of success: a 401, 404, 415, 429 or 5xx
// differs from the refusal without showing the application's answer. The same
// goes for a bot check, for the block page under another status, for a redirect
// back to the refused URL and, when the variant asks for another page than the
// baseline, for the baseline page: the header was ignored, or every unknown path
// gets that page.
func wafCrossed(req WAFDifferentialRequest, c WAFCompiledVariant, baseline, blocked, res RawHTTPResult) bool {
	if res.StatusCode < 200 || res.StatusCode > 399 || wafResponseSignatureOf(res) == wafResponseSignatureOf(blocked) {
		return false
	}
	if _, bot := wafBotCheckpoint(res); bot || wafTurnstile(res) && !wafTurnstile(baseline) {
		return false
	}
	if wafSameBlockBody(res, blocked) {
		return false
	}
	if loc, ok := wafResolvedLocation(c.Request.URL, res); ok && wafSamePath(loc, req.BlockedProbe.URL) {
		return false
	}
	if (c.Category == aclRewrite || c.Category == aclPath) && !wafSamePath(req.BenignBaseline.URL, req.BlockedProbe.URL) {
		benign, got := wafResponseSignatureOf(baseline), wafResponseSignatureOf(res)
		if got.status != benign.status || got.skeleton != benign.skeleton {
			return true
		}
		benignLoc, benignHasLoc := wafResolvedLocation(req.BenignBaseline.URL, baseline)
		gotLoc, gotHasLoc := wafResolvedLocation(c.Request.URL, res)
		return (benignHasLoc || gotHasLoc) && (benignHasLoc != gotHasLoc || benignLoc != gotLoc)
	}
	return true
}

var (
	wafNonceValueRE = regexp.MustCompile(`(?i)(?:\bnonce\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)|"nonce"\s*:\s*"[^"]*")`)
	wafISO8601RE    = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?\b`)
)

// wafSameBlockBody reports whether res carries the same non-empty block page as
// blocked after normalizing per-request dynamic values such as request IDs,
// timestamps, UUIDs, hex trace tokens, and CSP nonces, while preserving semantic
// numeric fields like response status or error codes. Empty bodies stay excluded
// so status and redirect checks handle them separately.
func wafSameBlockBody(res, blocked RawHTTPResult) bool {
	body := bytes.TrimSpace(wireBodyForShape(res))
	blockedBody := bytes.TrimSpace(wireBodyForShape(blocked))
	if len(body) == 0 || len(blockedBody) == 0 {
		return false
	}
	if bytes.Equal(body, blockedBody) {
		return true
	}
	fp := wafBlockedBodyFingerprint(body)
	return fp != "" && fp == wafBlockedBodyFingerprint(blockedBody)
}

func wafIsDynamicBlockLabel(lower string) bool {
	switch lower {
	case "id", "request", "req", "requestid", "reqid", "trace", "traceid", "ray", "rayid",
		"incident", "ref", "reference", "correlation", "correlationid", "event", "eventid",
		"timestamp", "time", "ts", "epoch", "nonce", "token", "serial", "seq", "attempt":
		return true
	}
	return false
}

func wafBlockedBodyFingerprint(body []byte) string {
	normalized := wafNonceValueRE.ReplaceAll(body, []byte("nonce=00000000"))
	normalized = wafISO8601RE.ReplaceAll(normalized, []byte("00000000"))
	var tokens []string
	hasStatic := false
	prevWasNonce := false
	prevDynamicLabel := false
	push := func(tok string, dynamic bool) {
		if dynamic {
			prevWasNonce = false
			if len(tokens) == 0 || tokens[len(tokens)-1] != "#" {
				tokens = append(tokens, "#")
			}
			return
		}
		hasStatic = true
		prevWasNonce = tok == "nonce"
		prevDynamicLabel = wafIsDynamicBlockLabel(tok)
		tokens = append(tokens, tok)
	}
	emitWord := func(raw string) {
		if raw == "" {
			return
		}
		lower := strings.ToLower(raw)
		if prevWasNonce && len(raw) >= 8 {
			push("", true)
			return
		}
		if wafIsHTMLHeading(lower) {
			push(lower, false)
			return
		}
		if wafIsDynamicBlockToken(raw, prevDynamicLabel) {
			push("", true)
			return
		}
		push(lower, false)
	}
	emitSpan := func(span string) {
		if !strings.ContainsRune(span, '-') {
			emitWord(span)
			return
		}
		if wafIsHexOrDigitDash(span) {
			push("", true)
			return
		}
		for _, part := range strings.Split(span, "-") {
			emitWord(part)
		}
	}

	s := string(normalized)
	start := -1
	for i, r := range s {
		if stdunicode.IsLetter(r) || stdunicode.IsDigit(r) || r == '-' {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			emitSpan(s[start:i])
			start = -1
		}
	}
	if start >= 0 {
		emitSpan(s[start:])
	}
	if !hasStatic {
		return ""
	}
	h := sha256.New()
	for _, tok := range tokens {
		h.Write([]byte(tok))
		h.Write([]byte{0})
	}
	return string(h.Sum(nil))
}

func wafIsHTMLHeading(lower string) bool {
	return len(lower) == 2 && lower[0] == 'h' && lower[1] >= '1' && lower[1] <= '6'
}

func wafIsHexOrDigitDash(s string) bool {
	hasDigit := false
	hexCount := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
			hexCount++
		case (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
			hexCount++
		case c == '-':
		default:
			return false
		}
	}
	return hexCount > 0 && (hasDigit || hexCount >= 16)
}

func wafIsDynamicBlockToken(s string, afterDynamicLabel bool) bool {
	if len(s) > 24 {
		return true
	}
	allDigits := len(s) > 0
	allHex := len(s) >= 16
	hasDigit := false
	hasLetter := false
	for _, r := range s {
		if stdunicode.IsDigit(r) {
			hasDigit = true
		} else {
			allDigits = false
			if stdunicode.IsLetter(r) {
				hasLetter = true
			}
		}
		if allHex && !((r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || (r >= '0' && r <= '9')) {
			allHex = false
		}
	}
	if allHex {
		return true
	}
	if allDigits {
		return afterDynamicLabel || len(s) >= 6
	}
	if hasDigit && hasLetter {
		return afterDynamicLabel || len(s) >= 6
	}
	return false
}

func wafResolvedLocation(reqURL string, res RawHTTPResult) (string, bool) {
	if res.StatusCode < 300 || res.StatusCode > 399 {
		return "", false
	}
	loc, ok := wafHeaderValue(res.Headers, "Location")
	if !ok {
		return "", false
	}
	loc = strings.TrimSpace(loc)
	if loc == "" {
		return "", false
	}
	base, err := url.Parse(strings.TrimSpace(reqURL))
	if err != nil {
		return loc, true
	}
	to, err := base.Parse(loc)
	if err != nil {
		return loc, true
	}
	to.Scheme = strings.ToLower(to.Scheme)
	to.Host = strings.ToLower(to.Host)
	if (to.Scheme == "http" && to.Port() == "80") || (to.Scheme == "https" && to.Port() == "443") {
		host := to.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		to.Host = host
	}
	if (to.Scheme == "http" || to.Scheme == "https") && to.Path == "" {
		to.Path = "/"
	}
	return to.String(), true
}

// wafBodyForCheckpoint returns a bounded, content-decoded view of the response
// body for checkpoint/Turnstile detection without modifying r.Body.
func wafBodyForCheckpoint(r RawHTTPResult) []byte {
	body := wireBodyForShape(r)
	if len(body) == 0 {
		return body
	}
	var encodings []string
	for _, h := range r.Headers {
		if !strings.EqualFold(strings.TrimSpace(h.Name), "Content-Encoding") {
			continue
		}
		for _, tok := range strings.Split(h.Value, ",") {
			if enc := strings.ToLower(strings.TrimSpace(tok)); enc != "" && enc != "identity" {
				encodings = append(encodings, enc)
			}
		}
	}
	if len(encodings) == 0 {
		return body
	}
	out := body
	for i := len(encodings) - 1; i >= 0; i-- {
		decoded, ok := wafDecodeBounded(out, encodings[i], maxShapeBodyBytes)
		if !ok {
			return out
		}
		out = decoded
	}
	return out
}

func wafDecodeBounded(data []byte, encoding string, limit int) ([]byte, bool) {
	switch encoding {
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, false
		}
		defer gr.Close()
		out, err := io.ReadAll(io.LimitReader(gr, int64(limit)))
		if err != nil && len(out) == 0 {
			return nil, false
		}
		return out, true
	case "deflate":
		if zr, err := zlib.NewReader(bytes.NewReader(data)); err == nil {
			out, rerr := io.ReadAll(io.LimitReader(zr, int64(limit)))
			_ = zr.Close()
			if rerr == nil || len(out) > 0 {
				return out, true
			}
		}
		fr := flate.NewReader(bytes.NewReader(data))
		defer fr.Close()
		out, err := io.ReadAll(io.LimitReader(fr, int64(limit)))
		if err != nil && len(out) == 0 {
			return nil, false
		}
		return out, true
	case "br":
		out, err := io.ReadAll(io.LimitReader(brotli.NewReader(bytes.NewReader(data)), int64(limit)))
		if err != nil && len(out) == 0 {
			return nil, false
		}
		return out, true
	case "zstd":
		dec, err := zstd.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, false
		}
		defer dec.Close()
		out, err := io.ReadAll(io.LimitReader(dec, int64(limit)))
		if err != nil && len(out) == 0 {
			return nil, false
		}
		return out, true
	default:
		return nil, false
	}
}

// wafBotCheckpoint reports a bot check that answered instead of the application.
// Both mitigation headers and explicit checkpoint body markers count under any
// status: AWS WAF sends a challenge with 202 and a CAPTCHA with 405, and a
// proxy or edge can serve a body-only checkpoint with 200.
func wafBotCheckpoint(r RawHTTPResult) (egress.BotCheckpoint, bool) {
	h := http.Header{}
	for _, x := range r.Headers {
		h.Add(strings.TrimSpace(x.Name), x.Value)
	}
	if c, ok := egress.DetectBotCheckpoint(http.StatusForbidden, h, string(wafBodyForCheckpoint(r))); ok {
		return c, true
	}
	if strings.EqualFold(strings.TrimSpace(h.Get("X-Amzn-Waf-Action")), "captcha") {
		return egress.BotCheckpoint{Provider: "aws-waf", Reason: "x-amzn-waf-action"}, true
	}
	return egress.BotCheckpoint{}, false
}

// wafTurnstile reports a page that holds a Cloudflare Turnstile check.
func wafTurnstile(r RawHTTPResult) bool {
	body := wafBodyForCheckpoint(r)
	for _, mark := range []string{"challenges.cloudflare.com/turnstile", "cf-turnstile", "_cf_chl_opt"} {
		if bytes.Contains(body, []byte(mark)) {
			return true
		}
	}
	return false
}

func ensureWAFFraming(req RawHTTPRequest) RawHTTPRequest {
	if len(req.Body) == 0 || len(req.RawWire) > 0 {
		return req
	}
	if wafHasHeader(req.Headers, "Content-Length") || wafHasHeader(req.Headers, "Transfer-Encoding") {
		return req
	}
	req.Headers = append(cloneWAFHeaders(req.Headers), Header{Name: "Content-Length", Value: strconv.Itoa(len(req.Body))})
	return req
}

// WAFDifferential sends the benign baseline, the blocked probe, then the
// compiled variants on fresh connections, comparing each response signature
// against both calibration responses. It returns partial calibration/variant
// results with any error so callers can record every completed exchange. A bot
// check ends the run: it asks for a browser, not for another variant.
func WAFDifferential(ctx context.Context, req WAFDifferentialRequest, dial DialContext) (WAFDifferentialResult, error) {
	compiled, err := CompileWAFDifferential(req)
	if err != nil {
		return WAFDifferentialResult{}, WrapLocalError(err)
	}
	req.BenignBaseline = ensureWAFFraming(req.BenignBaseline)
	req.BlockedProbe = ensureWAFFraming(req.BlockedProbe)
	blockedCheck := req.BlockedProbe.SendCheck
	out := WAFDifferentialResult{BypassCandidates: []string{}}
	var leaseLost bool
	sendOne := func(r RawHTTPRequest) (RawHTTPResult, error) {
		check := combinedSendChecks(req.SendCheck, []RawHTTPRequest{r})
		if check != nil {
			r.SendCheck = func() error {
				if err := check(); err != nil {
					leaseLost = true
					return err
				}
				return nil
			}
		} else {
			r.SendCheck = nil
		}
		return DoRawHTTP(ctx, r, dial)
	}

	baseline, err := sendOne(req.BenignBaseline)
	out.BenignBaseline = baseline
	if err != nil {
		if out.BenignBaseline.Error == "" {
			out.BenignBaseline.Error = err.Error()
		}
		if leaseLost {
			out.Aborted = "send_check"
		}
		return out, err
	}
	if c, bot := wafBotCheckpoint(baseline); bot {
		out.Aborted = "bot_checkpoint"
		return out, c
	}
	blocked, err := sendOne(req.BlockedProbe)
	out.BlockedProbe = blocked
	if err != nil {
		if out.BlockedProbe.Error == "" {
			out.BlockedProbe.Error = err.Error()
		}
		if leaseLost {
			out.Aborted = "send_check"
		}
		return out, err
	}
	if c, bot := wafBotCheckpoint(blocked); bot {
		out.Aborted = "bot_checkpoint"
		return out, c
	}
	if blocked.StatusCode != 403 && blocked.StatusCode != 406 {
		return out, fmt.Errorf("waf_differential blocked_probe returned status %d, expected 403 or 406", blocked.StatusCode)
	}
	benignSig := wafResponseSignatureOf(baseline)
	blockedSig := wafResponseSignatureOf(blocked)
	out.BenignSignature = benignSig.String()
	out.BlockedSignature = blockedSig.String()

	for _, c := range compiled {
		if leaseLost {
			out.Aborted = "send_check"
			return out, errors.New("waf_differential aborted after send_check failure")
		}
		sendReq := c.Request
		if blockedCheck != nil {
			// A library caller may supply authorization only on BlockedProbe;
			// its revocation must also stop the compiled variants derived from it.
			sendReq.SendCheck = combinedSendChecks(blockedCheck, []RawHTTPRequest{c.Request})
		}
		res, serr := sendOne(sendReq)
		vr := WAFVariantResult{Variant: c.Variant, Category: c.Category, Request: c.Request}
		resCopy := res
		vr.Response = &resCopy
		if serr != nil {
			vr.Error = serr.Error()
			vr.TransportError = res.TransportError
		}
		if res.StatusCode != 0 {
			vr.StatusCode = res.StatusCode
			vr.StatusLine = res.StatusLine
			vr.Truncated = res.Truncated
			got := wafResponseSignatureOf(res)
			vr.Skeleton = got.skeleton
			vr.HeaderFP = got.headerFP
			vr.MatchesBlocked = got.String() == blockedSig.String()
			vr.MatchesBenign = got.String() == benignSig.String()
			vr.BypassCandidate = wafCrossed(req, c, baseline, blocked, res)
		}
		out.Variants = append(out.Variants, vr)
		if vr.BypassCandidate {
			out.BypassCandidates = append(out.BypassCandidates, vr.Variant)
		}
		if leaseLost {
			out.Aborted = "send_check"
			return out, errors.New("waf_differential aborted after send_check failure: " + vr.Error)
		}
		if check, bot := wafBotCheckpoint(res); bot {
			out.Aborted = "bot_checkpoint"
			return out, check
		}
	}
	return out, nil
}
