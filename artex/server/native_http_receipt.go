package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
)

// nativeHTTPObserver belongs to one tool invocation. Each call of its concrete
// transport is one native send, including egress retries. Cached or coalesced
// responses bypass it. It neither changes the request nor consumes the body.
type nativeHTTPObserver struct {
	base     *http.Transport
	origin   *url.URL
	receipts []nativeHTTPReceipt
}

// These fields describe the native client's observation. An intermediary may
// have issued or rewritten the response header. Only an independent receiver
// log can corroborate the ID at that receiver.
type nativeHTTPReceipt struct {
	RequestIDSHA256 string    `json:"request_id_sha256"`
	Method          string    `json:"method"`
	Origin          string    `json:"origin"`
	TargetSHA256    string    `json:"target_sha256"`
	ObservedAt      time.Time `json:"observed_at"`
}

func (o *nativeHTTPObserver) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := o.base.RoundTrip(req)
	if err == nil && (resp.StatusCode < 300 || resp.StatusCode >= 400) {
		if id := nativeResponseID(req, resp, o.origin); id != "" {
			o.receipts = append(o.receipts, nativeHTTPReceipt{
				RequestIDSHA256: receiptDigest(id),
				Method:          req.Method,
				Origin:          req.URL.Scheme + "://" + req.URL.Host,
				TargetSHA256:    receiptDigest(req.URL.RequestURI()),
				ObservedAt:      time.Now().UTC(),
			})
		}
	}
	return resp, err
}

func receiptDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

var publicResponseID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+/=-]{0,127}$`)
var privateResponseID = regexp.MustCompile(`(?i)^(authorization|proxy-authorization|cookie|set-cookie|bearer|basic|(x[-_])?api[-_]?key|(access|refresh|id|session)[-_]?token|token|password|secret|session)[:=]`)

func nativeResponseID(req *http.Request, resp *http.Response, origin *url.URL) string {
	if req.Method == http.MethodConnect || req.Header.Get("Upgrade") != "" || resp.StatusCode == http.StatusSwitchingProtocols {
		return ""
	}
	for _, key := range []string{"Age", "Cache-Status", "X-Cache", "X-Cache-Hits", "X-Cache-Status", "CF-Cache-Status", "X-Proxy-Cache"} {
		if len(resp.Header.Values(key)) > 0 {
			return ""
		}
	}
	values := resp.Header.Values("X-Request-ID")
	if len(values) != 1 {
		return ""
	}
	id := values[0]
	if !publicResponseID.MatchString(id) || privateResponseID.MatchString(id) || strings.Contains(id, "://") || strings.Contains(id, "...") {
		return ""
	}
	switch strings.ToLower(id) {
	case "unknown", "null", "n/a", "missing", "unavailable", "redacted", "truncated", "masked":
		return ""
	}
	// Follow net/http's redirect chain. A return to the initial origin cannot
	// undo a cross-origin hop or a caller-supplied ID earlier in the chain.
	for hop := req; ; hop = hop.Response.Request {
		if hop == nil || hop.URL == nil || hop.URL.User != nil || !config.SameAssessmentOrigin(origin, hop.URL) ||
			len(hop.Header.Values("X-Request-ID")) != 0 {
			return ""
		}
		if hop.Response == nil {
			return id
		}
	}
}
