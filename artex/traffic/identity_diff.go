package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/andybalholm/brotli"
)

const (
	identityBodyLimit      = 1 << 20
	identityFieldLimit     = 20
	identityMaxDiffDepth   = 6
	identityMaxArraySample = 16
)

// IdentityDiff describes captured evidence, not an authorization verdict. Different
// credentials do not establish different users, resource ownership or permissions.
type IdentityDiff struct {
	BaselineID        string   `json:"baseline_id"`
	ComparisonID      string   `json:"comparison_id"`
	BaselineStatus    int      `json:"baseline_status"`
	ComparisonStatus  int      `json:"comparison_status"`
	RequestMatches    bool     `json:"request_matches"`
	Credentials       string   `json:"credentials"`
	BodyEqual         *bool    `json:"body_equal,omitempty"`
	ChangedJSONFields []string `json:"changed_json_fields,omitempty"`
	FieldsTruncated   bool     `json:"fields_truncated,omitempty"`
	Limitations       []string `json:"limitations,omitempty"`
}

type identityCapture struct {
	method, url string
	headers     []string
	request     []byte
	credentials []string
	body        []byte
	status      int
	limitations []string
}

// DiffIdentity compares two stored exchanges without making network requests or
// changing findings. ReadEvidence supplies complete inline, spilled or legacy
// bodies under the recorder's deletion lock; body reads and output are bounded.
func (t *Traffic) DiffIdentity(ctx context.Context, baselineID, comparisonID string) (IdentityDiff, error) {
	baselineID, comparisonID = strings.TrimSpace(baselineID), strings.TrimSpace(comparisonID)
	if baselineID == "" || comparisonID == "" || baselineID == comparisonID {
		return IdentityDiff{}, errors.New("baseline_id and comparison_id must name two different exchanges")
	}
	var captures []identityCapture
	err := t.ReadEvidence(ctx, []string{baselineID, comparisonID}, func(e EvidenceExchange) error {
		c := identityCapture{method: e.Method, url: e.URL, status: e.Status}
		_, reqHeaders := parseStoredRequestHead(e.ReqHead)
		for _, header := range reqHeaders {
			switch strings.ToLower(header.Name) {
			case "authorization", "cookie", "x-api-key":
				if header.Value != "" {
					c.credentials = append(c.credentials, strings.ToLower(header.Name)+":"+header.Value)
				}
			default:
				c.headers = append(c.headers, strings.ToLower(header.Name)+":"+header.Value)
			}
		}
		slices.Sort(c.credentials)
		slices.Sort(c.headers)
		var err error
		c.request, err = io.ReadAll(io.LimitReader(e.Request, identityBodyLimit+1))
		if err != nil {
			return err
		}
		if len(c.request) > identityBodyLimit {
			c.limitations = append(c.limitations, "request body exceeds the 1 MiB comparison limit")
		}
		_, _, respHeaders := parseStoredResponseHead(e.RespHead)
		c.body, err = identityResponseBody(e.Response, contentEncodingHeader(respHeaders))
		if err != nil {
			c.limitations = append(c.limitations, err.Error())
		}
		if e.Status == 101 || strings.Contains(strings.ToLower(e.ContentType), "text/event-stream") {
			c.limitations = append(c.limitations, "stream handshakes do not represent the full response")
		}
		rewritten, _, err := t.RewriteInfo(e.ID)
		if err != nil {
			return err
		}
		if rewritten {
			c.limitations = append(c.limitations, "proxy rewrites changed this exchange; stored originals may not reflect what the target received")
		}
		captures = append(captures, c)
		return nil
	})
	if err != nil {
		return IdentityDiff{}, err
	}
	a, b := captures[0], captures[1]
	result := IdentityDiff{
		BaselineID: baselineID, ComparisonID: comparisonID,
		BaselineStatus: a.status, ComparisonStatus: b.status,
		RequestMatches: a.method == b.method && a.url == b.url && slices.Equal(a.headers, b.headers) &&
			len(a.request) <= identityBodyLimit && len(b.request) <= identityBodyLimit && bytes.Equal(a.request, b.request),
		Credentials: "different",
	}
	if slices.Equal(a.credentials, b.credentials) {
		result.Credentials = "same"
		if len(a.credentials) == 0 {
			result.Credentials = "not_observed"
		}
	}
	for i, capture := range captures {
		for _, limitation := range capture.limitations {
			result.Limitations = append(result.Limitations, fmt.Sprintf("%s: %s", []string{baselineID, comparisonID}[i], limitation))
		}
	}
	if !result.RequestMatches {
		result.Limitations = append(result.Limitations, "method, URL, non-credential headers or request body differs or is incomplete; these may be different operations or resources")
	}
	if a.status == 401 || b.status == 401 {
		result.Limitations = append(result.Limitations, "a 401 response may indicate an expired or missing session")
	}
	if len(a.limitations) > 0 || len(b.limitations) > 0 {
		return result, nil
	}

	left, leftOK := identityJSON(a.body)
	right, rightOK := identityJSON(b.body)
	equal := bytes.Equal(a.body, b.body)
	if leftOK && rightOK {
		equal = reflect.DeepEqual(left, right)
		if !equal {
			paths, truncated := diffJSONPaths(left, right)
			result.ChangedJSONFields = paths
			result.FieldsTruncated = truncated
		}
	}
	result.BodyEqual = &equal
	return result, nil
}

// diffJSONPaths collects sorted, bounded dotted JSON paths whose values differ
// between left and right (including nested object keys and array length/element
// changes). Only structural paths are emitted; no body values are returned.
func diffJSONPaths(left, right any) ([]string, bool) {
	var paths []string
	truncated := false
	var walk func(prefix string, l, r any, depth int)
	walk = func(prefix string, l, r any, depth int) {
		if reflect.DeepEqual(l, r) {
			return
		}
		if depth >= identityMaxDiffDepth {
			if prefix != "" {
				paths = append(paths, prefix)
			}
			truncated = true
			return
		}
		lm, lok := l.(map[string]any)
		rm, rok := r.(map[string]any)
		if lok && rok {
			keys := make([]string, 0, len(lm)+len(rm))
			seen := make(map[string]bool, len(lm)+len(rm))
			for k := range lm {
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
			for k := range rm {
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
			slices.Sort(keys)
			for _, k := range keys {
				lv, lp := lm[k]
				rv, rp := rm[k]
				next := k
				if prefix != "" {
					next = prefix + "." + k
				}
				if lp != rp {
					paths = append(paths, next)
					continue
				}
				if !reflect.DeepEqual(lv, rv) {
					walk(next, lv, rv, depth+1)
				}
			}
			return
		}
		la, laok := l.([]any)
		ra, raok := r.([]any)
		if laok && raok {
			if len(la) != len(ra) {
				if prefix != "" {
					paths = append(paths, prefix+".length")
				} else {
					paths = append(paths, "length")
				}
			}
			common := min(len(la), len(ra))
			limit := common
			if limit > identityMaxArraySample {
				limit = identityMaxArraySample
				truncated = true
			}
			for i := range limit {
				if !reflect.DeepEqual(la[i], ra[i]) {
					next := fmt.Sprintf("[%d]", i)
					if prefix != "" {
						next = fmt.Sprintf("%s[%d]", prefix, i)
					}
					walk(next, la[i], ra[i], depth+1)
				}
			}
			return
		}
		if prefix != "" {
			paths = append(paths, prefix)
		}
	}
	walk("", left, right, 0)
	slices.Sort(paths)
	if len(paths) > identityFieldLimit {
		paths = paths[:identityFieldLimit]
		truncated = true
	}
	for i, field := range paths {
		if len(field) > 128 {
			paths[i] = truncateUTF8([]byte(field), 128)
			truncated = true
		}
	}
	return paths, truncated
}

// Unlike the recorder's preview decoder, comparison requires a complete stream:
// corrupt, unsupported or oversized bodies must never be reported as equal.
func identityResponseBody(r io.Reader, encoding string) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, identityBodyLimit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > identityBodyLimit {
		return nil, errors.New("response body exceeds the 1 MiB comparison limit")
	}
	enc := ""
	for part := range strings.SplitSeq(encoding, ",") {
		switch v := strings.ToLower(strings.TrimSpace(part)); v {
		case "", "identity", "none":
		default:
			if enc != "" {
				return nil, errors.New("unsupported or stacked response Content-Encoding")
			}
			enc = v
		}
	}
	if enc == "" {
		return body, nil
	}
	var decoded io.Reader
	switch enc {
	case "gzip", "x-gzip":
		decoded, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		decoded, err = newDeflateReader(bytes.NewReader(body))
	case "br":
		decoded = brotli.NewReader(bytes.NewReader(body))
	case "zstd":
		decoded, err = newZstdReader(bytes.NewReader(body))
	default:
		return nil, errors.New("unsupported or stacked response Content-Encoding")
	}
	if err != nil {
		return nil, errors.New("response Content-Encoding could not be decoded completely")
	}
	if closer, ok := decoded.(io.Closer); ok {
		defer closer.Close()
	}
	body, err = io.ReadAll(io.LimitReader(decoded, identityBodyLimit+1))
	if err != nil {
		return nil, errors.New("response Content-Encoding could not be decoded completely")
	}
	if len(body) > identityBodyLimit {
		return nil, errors.New("decoded response exceeds the 1 MiB comparison limit")
	}
	return body, nil
}

func identityJSON(body []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber() // Preserve large object IDs instead of rounding to float64.
	var value any
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, false
	}
	return value, true
}

func (t *Traffic) identityDiffTool(scope TaskScope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "diff_identity",
		Description: "Compare two already-recorded HTTP exchanges from authorization tests using different sessions. " +
			"Returns status codes, whether method/URL/non-credential headers/request body match, observed credential differences (Authorization, Cookie, X-API-Key), " +
			"response equality and changed JSON field paths (including nested objects and array lengths). JSON key order and whitespace are ignored. " +
			"Read-only: sends no requests, returns no credential or body values, and never verifies a finding. " +
			"Different credentials do not prove different users. Establish resource ownership and expected permissions, then inspect and bind the traffic IDs as evidence; " +
			"matching 200 responses alone do not prove BOLA/IDOR. Body comparison is omitted when evidence is incomplete or rewritten.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"baseline_id":   map[string]any{"type": "string", "description": "traffic ID captured with the baseline session"},
				"comparison_id": map[string]any{"type": "string", "description": "traffic ID captured with the comparison session"},
			},
			"required": []any{"baseline_id", "comparison_id"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				BaselineID   string `json:"baseline_id"`
				ComparisonID string `json:"comparison_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			args.BaselineID = strings.TrimSpace(args.BaselineID)
			args.ComparisonID = strings.TrimSpace(args.ComparisonID)
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := t.checkExchangeIDsTasks(ctx, []string{args.BaselineID, args.ComparisonID}, taskIDs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result, err := t.DiffIdentity(ctx, args.BaselineID, args.ComparisonID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.Marshal(result)
			return actool.Text(string(raw)), nil
		},
	})
}

// contentEncodingHeader joins every Content-Encoding header value in order so
// callers do not drop repeated lines via findHeaderValue.
func contentEncodingHeader(headers []HARHeader) string {
	var values []string
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Content-Encoding") {
			values = append(values, h.Value)
		}
	}
	return strings.Join(values, ", ")
}
