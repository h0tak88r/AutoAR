package traffic

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/http/httpguts"
)

const (
	// HARVersion is the HAR specification version produced and accepted.
	HARVersion = "1.2"

	// DefaultHARMaxImportEntries caps how many entries a single HAR import accepts.
	DefaultHARMaxImportEntries = 2000
	// DefaultHARMaxImportBytes caps total decoded request+response body bytes
	// imported in a single HAR document.
	DefaultHARMaxImportBytes int64 = 32 << 20

	// DefaultHARMaxExportEntries caps how many exchanges a single HAR export emits.
	DefaultHARMaxExportEntries = 1000
	// DefaultHARMaxExportBytes caps total raw header + body bytes emitted in a
	// single HAR export. At 20 MiB raw, even pure binary payloads expand via
	// base64 (4/3x ≈ 26.7 MiB) plus HAR JSON overhead safely below the 32 MiB
	// HTTP import limit.
	DefaultHARMaxExportBytes int64 = 20 << 20
	// DefaultHARMaxExportJSONBytes backstops the marshaled JSON size of an export
	// (31 MiB, leaving 1 MiB margin below the 32 MiB import HTTP body cap) so
	// even pathological JSON-escaped control-character payloads cannot exceed
	// the import limit.
	DefaultHARMaxExportJSONBytes int64 = 31 << 20

	maxHARImportErrors = 50
	maxArtexIDLen      = 128
)

// ErrInvalidHAR marks a malformed or unsupported HAR document (mapped to HTTP 400).
var ErrInvalidHAR = errors.New("invalid HAR")

// HAR is a HAR 1.2 envelope. Required HAR 1.2 fields that the traffic store
// does not record use explicit unknown placeholders (time: 0, cache: {},
// timings: {send:-1, wait:-1, receive:-1}, cookies: [], queryString: [],
// headersSize: -1, redirectURL: "") rather than fabricated measurements.
type HAR struct {
	Log *HARLog `json:"log"`
}

type HARLog struct {
	Version         string     `json:"version"`
	Creator         HARCreator `json:"creator"`
	Entries         []HAREntry `json:"entries"`
	Truncated       bool       `json:"_truncated,omitempty"`
	TruncatedReason string     `json:"_truncatedReason,omitempty"`
	TotalMatched    int        `json:"_totalMatched,omitempty"`
}

type HARCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type HARCache struct{}

type HARTimings struct {
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

type HAREntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         HARRequest  `json:"request"`
	Response        HARResponse `json:"response"`
	Cache           HARCache    `json:"cache"`
	Timings         HARTimings  `json:"timings"`
	ArtexExchangeID string      `json:"_artexExchangeId,omitempty"`
	// A string, as nanoseconds do not fit a JavaScript number. Anything else is
	// ignored and does not make the file invalid.
	ArtexOrdinal any `json:"_artexOrdinal,omitempty"`
	// true if the ordinal comes from an upgrade, see ordinal.go.
	ArtexOrdinalBackfilled any `json:"_artexOrdinalBackfilled,omitempty"`
}

type HARRequest struct {
	Method      string       `json:"method"`
	URL         string       `json:"url"`
	HTTPVersion string       `json:"httpVersion"`
	Cookies     []HARCookie  `json:"cookies"`
	Headers     []HARHeader  `json:"headers"`
	QueryString []HARParam   `json:"queryString"`
	PostData    *HARPostData `json:"postData,omitempty"`
	HeadersSize int          `json:"headersSize"`
	BodySize    int          `json:"bodySize"`
	Comment     string       `json:"comment,omitempty"`
}

type HARPostData struct {
	MimeType string     `json:"mimeType,omitempty"`
	Params   []HARParam `json:"params,omitempty"`
	Text     string     `json:"text,omitempty"`
	Encoding string     `json:"encoding,omitempty"`
}

type HARParam struct {
	Name        string `json:"name"`
	Value       string `json:"value"`
	FileName    string `json:"fileName,omitempty"`
	ContentType string `json:"contentType,omitempty"`
}

type HARCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Path     string `json:"path,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Expires  string `json:"expires,omitempty"`
	HTTPOnly bool   `json:"httpOnly,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
}

type HARResponse struct {
	Status      int         `json:"status"`
	StatusText  string      `json:"statusText"`
	HTTPVersion string      `json:"httpVersion"`
	Cookies     []HARCookie `json:"cookies"`
	Headers     []HARHeader `json:"headers"`
	Content     HARContent  `json:"content"`
	RedirectURL string      `json:"redirectURL"`
	HeadersSize int         `json:"headersSize"`
	BodySize    int         `json:"bodySize"`
	Comment     string      `json:"comment,omitempty"`
}

type HARContent struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type HARHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HARImportOptions configures safety caps for ImportHAR. Zero values use the
// package defaults.
type HARImportOptions struct {
	MaxEntries    int
	MaxTotalBytes int64
}

// HARImportError describes one entry that could not be imported.
type HARImportError struct {
	Index  int    `json:"index"`
	URL    string `json:"url,omitempty"`
	Reason string `json:"reason"`
}

// HARImportResult summarizes one ImportHAR run.
type HARImportResult struct {
	Imported  int              `json:"imported"`
	Skipped   int              `json:"skipped"`
	Failed    int              `json:"failed"`
	Truncated bool             `json:"truncated,omitempty"`
	Errors    []HARImportError `json:"errors,omitempty"`
}

// HARExportOptions configures ExportHAR. Zero caps use package defaults.
type HARExportOptions struct {
	CreatorVersion string
	MaxEntries     int
	MaxTotalBytes  int64 // raw header + body bytes cap
	MaxJSONBytes   int64 // marshaled JSON cap (defaults to DefaultHARMaxExportJSONBytes)
	// Body, when set, changes each body and its head before they are written (autoar_bodies.go).
	Body func(head string, body []byte) (string, []byte, error)
}

// HARExportMeta reports export counts and whether a cap stopped the export.
type HARExportMeta struct {
	Exported        int
	TotalMatched    int
	TotalBytes      int64 // total raw header + body bytes exported
	Truncated       bool
	TruncatedReason string // "" | "max_entries" | "max_bytes"
}

// ImportHAR parses a HAR 1.2 JSON document and inserts valid entries into the
// traffic store. ARTEX-exported entries carrying a valid _artexExchangeId
// preserve that ID so distinct exchanges within the same second round-trip
// cleanly; external HAR entries receive a deterministic content-based har- ID
// so re-importing the same HAR is idempotent and skips existing rows. URL
// userinfo is stripped before storing, indexing, or reporting errors. Imported
// traffic never passes through capture rewrite rules and never gains
// exchange_rewrites rows.
func (t *Traffic) ImportHAR(raw []byte, opts HARImportOptions) (HARImportResult, error) {
	if t == nil {
		return HARImportResult{}, errors.New("traffic store is not available")
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultHARMaxImportEntries
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = DefaultHARMaxImportBytes
	}

	doc, err := decodeHARDocument(raw)
	if err != nil {
		return HARImportResult{}, err
	}
	if len(doc.Log.Entries) > opts.MaxEntries {
		return HARImportResult{}, fmt.Errorf("%w: HAR contains %d entries, exceeding limit of %d", ErrInvalidHAR, len(doc.Log.Entries), opts.MaxEntries)
	}

	var res HARImportResult
	addErr := func(idx int, rawURL, reason string) {
		if len(res.Errors) < maxHARImportErrors {
			res.Errors = append(res.Errors, HARImportError{
				Index:  idx,
				URL:    redactURLUserinfo(rawURL),
				Reason: reason,
			})
		}
	}

	ordinals, backfilled, err := t.harOrdinals(doc.Log.Entries)
	if err != nil {
		return HARImportResult{}, err
	}
	var totalBytes int64
	for i, entry := range doc.Log.Entries {
		parsed, err := parseHAREntry(entry)
		if err != nil {
			res.Failed++
			addErr(i, entry.Request.URL, err.Error())
			continue
		}
		entryBytes := int64(len(parsed.reqBody) + len(parsed.respBody))
		if totalBytes+entryBytes > opts.MaxTotalBytes {
			remaining := len(doc.Log.Entries) - i
			res.Truncated = true
			res.Skipped += remaining
			addErr(i, entry.Request.URL, fmt.Sprintf("decoded body byte cap (%d bytes) reached; %d remaining entries skipped", opts.MaxTotalBytes, remaining))
			break
		}

		parsed.ordinal, parsed.backfilled = ordinals[parsed.id], backfilled[parsed.id]
		inserted, err := t.insertHARExchange(parsed)
		if err != nil {
			res.Failed++
			addErr(i, entry.Request.URL, err.Error())
			continue
		}
		if !inserted {
			res.Skipped++
			continue
		}
		totalBytes += entryBytes
		res.Imported++
	}
	return res, nil
}

func decodeHARDocument(raw []byte) (HAR, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return HAR{}, fmt.Errorf("%w: empty HAR document", ErrInvalidHAR)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // a number too large for a float64 must not fail in HAREntry.ArtexOrdinal
	var doc HAR
	if err := dec.Decode(&doc); err != nil {
		return HAR{}, fmt.Errorf("%w: malformed JSON: %v", ErrInvalidHAR, err)
	}
	// Reject trailing non-whitespace tokens after the root object.
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return HAR{}, fmt.Errorf("%w: malformed JSON: trailing content after HAR object", ErrInvalidHAR)
	}
	if doc.Log == nil {
		return HAR{}, fmt.Errorf("%w: missing log object", ErrInvalidHAR)
	}
	if strings.TrimSpace(doc.Log.Version) != HARVersion {
		return HAR{}, fmt.Errorf("%w: unsupported HAR version %q (expected %s)", ErrInvalidHAR, doc.Log.Version, HARVersion)
	}
	if doc.Log.Entries == nil {
		return HAR{}, fmt.Errorf("%w: missing log.entries", ErrInvalidHAR)
	}
	return doc, nil
}

type parsedHARExchange struct {
	id          string
	ts          int64
	ordinal     int64
	backfilled  bool
	host        string
	method      string
	urlTemplate string
	rawURL      string
	status      int
	reqCT       string
	respCT      string
	reqHead     string
	reqBody     []byte
	respHead    string
	respBody    []byte
}

func parseHAREntry(entry HAREntry) (parsedHARExchange, error) {
	tsStr := strings.TrimSpace(entry.StartedDateTime)
	if tsStr == "" {
		return parsedHARExchange{}, errors.New("missing startedDateTime")
	}
	parsedTS, err := time.Parse(time.RFC3339Nano, tsStr)
	if err != nil {
		return parsedHARExchange{}, fmt.Errorf("invalid startedDateTime %q", entry.StartedDateTime)
	}
	ts := parsedTS.UTC().Unix()

	rawURL := strings.TrimSpace(entry.Request.URL)
	u, err := url.Parse(rawURL)
	// The recorder stores a WebSocket handshake under ws:// or wss://, and an
	// export keeps that URL.
	if err != nil || u.Hostname() == "" || !slices.Contains([]string{"http", "https", "ws", "wss"}, u.Scheme) {
		return parsedHARExchange{}, fmt.Errorf("invalid request url %q", redactURLUserinfo(entry.Request.URL))
	}
	// Strip URL userinfo (user:pass@) before storing, indexing, or exporting,
	// matching the asset store.
	u.User = nil

	method := strings.ToUpper(strings.TrimSpace(entry.Request.Method))
	if method == "" || !httpguts.ValidHeaderFieldName(method) {
		return parsedHARExchange{}, fmt.Errorf("invalid request method %q", entry.Request.Method)
	}
	if entry.Response.Status < 0 || entry.Response.Status > 999 {
		return parsedHARExchange{}, fmt.Errorf("invalid response status %d", entry.Response.Status)
	}

	reqHeaderText, reqCT, hasReqCookie, err := formatHARHeaders(entry.Request.Headers, "Cookie")
	if err != nil {
		return parsedHARExchange{}, fmt.Errorf("invalid request headers: %w", err)
	}
	if !hasReqCookie && len(entry.Request.Cookies) > 0 {
		cookieHeader, err := formatHARRequestCookies(entry.Request.Cookies)
		if err != nil {
			return parsedHARExchange{}, fmt.Errorf("invalid request cookies: %w", err)
		}
		reqHeaderText += cookieHeader
	}

	respHeaderText, respHeaderCT, hasRespSetCookie, err := formatHARHeaders(entry.Response.Headers, "Set-Cookie")
	if err != nil {
		return parsedHARExchange{}, fmt.Errorf("invalid response headers: %w", err)
	}
	if !hasRespSetCookie && len(entry.Response.Cookies) > 0 {
		setCookies, err := formatHARResponseCookies(entry.Response.Cookies)
		if err != nil {
			return parsedHARExchange{}, fmt.Errorf("invalid response cookies: %w", err)
		}
		respHeaderText += setCookies
	}

	var reqBody []byte
	if entry.Request.PostData != nil {
		if entry.Request.PostData.Text != "" || len(entry.Request.PostData.Params) == 0 {
			reqBody, err = decodeHARBody(entry.Request.PostData.Text, entry.Request.PostData.Encoding)
			if err != nil {
				return parsedHARExchange{}, fmt.Errorf("invalid request postData: %w", err)
			}
			if reqCT == "" {
				reqCT = strings.TrimSpace(entry.Request.PostData.MimeType)
			}
		} else {
			reqBody = encodeHARFormParams(entry.Request.PostData.Params)
			if reqCT == "" {
				reqCT = strings.TrimSpace(entry.Request.PostData.MimeType)
				if reqCT == "" {
					reqCT = "application/x-www-form-urlencoded"
				}
			}
		}
	}
	respBody, err := decodeHARBody(entry.Response.Content.Text, entry.Response.Content.Encoding)
	if err != nil {
		return parsedHARExchange{}, fmt.Errorf("invalid response content: %w", err)
	}

	respCT := strings.TrimSpace(entry.Response.Content.MimeType)
	if respCT == "" {
		respCT = respHeaderCT
	}

	reqProto := sanitizeHARProto(entry.Request.HTTPVersion)
	respProto := sanitizeHARProto(entry.Response.HTTPVersion)
	reqHead := fmt.Sprintf("%s %s %s\n%s", method, u.RequestURI(), reqProto, reqHeaderText)

	statusText := strings.TrimSpace(entry.Response.StatusText)
	if strings.ContainsAny(statusText, "\r\n\x00") {
		return parsedHARExchange{}, errors.New("response statusText contains control characters")
	}
	respHead := fmt.Sprintf("%s %d\n%s", respProto, entry.Response.Status, respHeaderText)
	if statusText != "" {
		respHead = fmt.Sprintf("%s %d %s\n%s", respProto, entry.Response.Status, statusText, respHeaderText)
	}

	canonicalURL := u.String()
	id := harExchangeID(ts, method, canonicalURL, entry.Response.Status, reqBody, respBody)
	if preserved := strings.TrimSpace(entry.ArtexExchangeID); validArtexExchangeID(preserved) {
		id = preserved
	}
	return parsedHARExchange{
		id:          id,
		ts:          ts,
		host:        u.Hostname(),
		method:      method,
		urlTemplate: db.TemplatePath(u.EscapedPath()),
		rawURL:      canonicalURL,
		status:      entry.Response.Status,
		reqCT:       reqCT,
		respCT:      respCT,
		reqHead:     reqHead,
		reqBody:     reqBody,
		respHead:    respHead,
		respBody:    respBody,
	}, nil
}

// harExchangeID derives a deterministic ID from the exchange's timestamp (Unix
// seconds), method, canonical URL, status code, and SHA-256 digests of both
// bodies. Using Unix seconds matches exchanges.ts so export -> re-import
// produces the exact same ID for external HARs.
func harExchangeID(ts int64, method, rawURL string, status int, reqBody, respBody []byte) string {
	reqSum := sha256.Sum256(reqBody)
	respSum := sha256.Sum256(respBody)
	h := sha256.New()
	fmt.Fprintf(h, "%d\x00%s\x00%s\x00%d\x00%x\x00%x", ts, method, rawURL, status, reqSum, respSum)
	return "har-" + hex.EncodeToString(h.Sum(nil))
}

// harOrdinals returns the ordinals of the exchanges in a HAR file by id, and which
// of them are marked as the ones of an upgrade, see ordinal.go. An ARTEX
// export brings them along. Any other entry gets one from its start time (see
// harStartOffsets) or, as many tools write whole seconds only, from its place among
// the exchanges of that second. That depends on the file alone, so importing it
// again after a purge puts each exchange back where it was. Only next to rows from
// before the upgrade is that not enough, see returnToLegacyPlaces.
//
// ImportHAR parses the entries once more. That takes little time, and it avoids
// keeping all decoded bodies in memory.
func (t *Traffic) harOrdinals(entries []HAREntry) (map[string]int64, map[string]bool, error) {
	ordinals, backfilled := map[string]int64{}, map[string]bool{}
	inFile := map[string]int64{}    // the ordinals that the file brings along
	positions := map[int64]int64{}  // exchanges so far in each second
	seconds := map[int64][]string{} // ids of the exchanges in each second
	offsets := harStartOffsets(entries)
	for i, entry := range entries {
		ex, err := parseHAREntry(entry)
		if err != nil || ordinals[ex.id] > 0 {
			continue // not stored: invalid, or the same exchange again
		}
		positions[ex.ts]++
		text, _ := entry.ArtexOrdinal.(string)
		if v, err := strconv.ParseInt(text, 10, 64); err == nil && storedOrdinal(v) {
			inFile[ex.id], backfilled[ex.id] = v, entry.ArtexOrdinalBackfilled == true
		}
		seconds[ex.ts] = append(seconds[ex.ts], ex.id)
		ordinals[ex.id] = legacyOrdinal(ex.id, ex.ts, positions[ex.ts])
		if offsets[i] > 0 {
			ordinals[ex.id] = ordinalAt(ex.ts, offsets[i])
		}
	}
	marksInFile := maps.Clone(backfilled)
	err := t.returnToLegacyPlaces(seconds, inFile, ordinals, backfilled)
	maps.Copy(ordinals, inFile)
	maps.Copy(backfilled, marksInFile)
	return ordinals, backfilled, err
}

// returnToLegacyPlaces changes ordinals in the seconds where the index has rows of
// the same file from before the upgrade. An older build did not store the fraction
// of a start, so these rows are in the order of the index. The exchanges that are
// missing go back to them in the order of the file: right behind the rows before
// or, at the beginning, in front of the first one. Rows that are not in this file,
// such as those left out of a filtered copy, do not count. The rows keep their
// ordinals, as archives and exports may already carry them.
//
// The mark in the index tells which rows are from before the upgrade, not their
// ordinals: a start in the first millisecond gives a similar one. An entry with a
// marked ordinal counts as such a row, whether the index has it or not. Exchanges
// that go back get the mark too.
func (t *Traffic) returnToLegacyPlaces(seconds map[int64][]string, inFile, ordinals map[string]int64, backfilled map[string]bool) error {
	raw, err := json.Marshal(slices.Collect(maps.Keys(ordinals)))
	if err != nil {
		return err
	}
	second := map[string]int64{}
	for ts, ids := range seconds {
		for _, id := range ids {
			second[id] = ts
		}
	}
	rows, err := t.db.Query(`SELECT id,COALESCE(ts,0),ordinal,ordinal_backfilled FROM exchanges WHERE id IN (SELECT value FROM json_each(?))`, string(raw))
	if err != nil {
		return fmt.Errorf("reading index: %w", err)
	}
	defer rows.Close()
	stored := maps.Clone(inFile)
	for rows.Next() {
		var id string
		var ts, ordinal int64
		var mark bool
		if err := rows.Scan(&id, &ts, &ordinal, &mark); err != nil {
			return fmt.Errorf("reading index: %w", err)
		}
		if ts == second[id] { // or else the start in the file was changed
			stored[id], backfilled[id] = ordinal, mark
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading index: %w", err)
	}

	for ts, ids := range seconds {
		start, end := ordinalAt(ts, legacyOrdinalStart), ordinalAt(ts, legacyOrdinalSlot)
		for _, id := range ids {
			// A row from after the upgrade can be in front of the older ones, because it
			// starts there or went back there. Then the search begins at the first ordinal
			// of the second. Without the mark, an ordinal up to the number of entries does
			// not count, as it can be a position. A file can also bring a mark with an
			// ordinal of another second, which does not count either.
			begin, v := ordinalAt(ts, 0), stored[id]
			if (backfilled[id] || v > begin+int64(len(ids))) && v >= begin && v <= start && recordedOrdinal(id, ts) == 0 {
				start = begin
			}
		}
		first, legacy := end, false
		var known, old []string // the exchanges with an ordinal, and the marked ones of them
		for _, id := range ids {
			// A recorded exchange has the same place without the mark, unless the file has
			// another start for it.
			legacy = legacy || backfilled[id] && ordinals[id] != recordedOrdinal(id, ts)
			if v := stored[id]; v > start && recordedOrdinal(id, ts) == 0 {
				first = min(first, v)
				known = append(known, id)
				if backfilled[id] {
					old = append(old, id)
				}
			}
		}
		if !legacy {
			continue
		}
		inOrder := longestRising(old, stored)

		// The imported rows of all files in this second.
		var list string
		if err := t.db.QueryRow(`SELECT json_group_array(ordinal ORDER BY ordinal) FROM exchanges WHERE ts=? AND ordinal>? AND ordinal<?`,
			ts, start, end).Scan(&list); err != nil {
			return fmt.Errorf("reading index: %w", err)
		}
		var used []int64
		if err := json.Unmarshal([]byte(list), &used); err != nil {
			return fmt.Errorf("reading index: %w", err)
		}
		used = slices.Concat([]int64{start}, used, []int64{end})
		for _, id := range known {
			used = append(used, stored[id]) // not in the index if it is from the file
		}
		slices.Sort(used)
		used = slices.Compact(used)

		i, _ := slices.BinarySearch(used, first)
		lowest, last := start, used[i-1] // the ordinals of the row before, in this file and in all
		var missing []string
		putBack := func() {
			if last < end { // later on their start time decides
				next := end // the next row of this file
				for _, id := range known {
					if stored[id] > last {
						next = min(next, stored[id])
					}
				}
				count := int64(len(missing))
				// Rows of other files can be in between, so this looks for the first gap with
				// enough room.
				var low, high int64
				for _, from := range []int64{last, lowest} {
					i, _ := slices.BinarySearch(used, from+1)
					for ; high == 0 && used[i-1] < next; i++ {
						if used[i]-used[i-1] > count {
							low, high = used[i-1], used[i]
						}
					}
				}
				// A later import can bring more exchanges between these, so they are spread
				// evenly. Behind the last row of the file more can only follow at the end.
				step := (high - low) / (count + 1)
				if step < legacyOrdinalStep && next == end {
					step = max(step/16, 1)
				}
				for n, id := range missing {
					backfilled[id] = true
					ordinals[id] = low + min(step, legacyOrdinalStep)*int64(n+1)
				}
				if high == 0 { // no such gap, so they take the free ordinals one by one
					free, v := lowest, lowest+1
					for _, id := range missing {
						for ; v < next; v++ {
							if _, taken := slices.BinarySearch(used, v); !taken {
								free = v
								v++
								break
							}
						}
						ordinals[id] = free // the last ones share one if there are too few
					}
				}
			}
			missing = nil
		}
		// Rows can be in another order than the file, for example after a purge and an
		// import with the older build. An exchange goes behind all rows that come before
		// it in the file, if that is in front of all others. Or else inOrder decides.
		lowestAfter := make([]int64, len(ids)+1)
		lowestAfter[len(ids)] = math.MaxInt64
		for i := len(ids) - 1; i >= 0; i-- {
			lowestAfter[i] = lowestAfter[i+1]
			if v := stored[ids[i]]; v > start && recordedOrdinal(ids[i], ts) == 0 {
				lowestAfter[i] = min(lowestAfter[i], v)
			}
		}
		var highestBefore, latest int64
		for i, id := range ids {
			if v := recordedOrdinal(id, ts); v > 0 {
				ordinals[id], backfilled[id] = v, true
				continue
			}
			v := stored[id]
			if inFile[id] > 0 && !backfilled[id] { // no older row, does not move the others
				latest = max(latest, v)
				if v < end { // but the entries behind it do not pass it
					highestBefore = max(highestBefore, v)
				}
				continue
			}
			if v == 0 && latest > 0 && ordinals[id] > max(latest, highestBefore) && ordinals[id] < lowestAfter[i] {
				continue // the start time is right behind such an entry
			}
			if v == 0 {
				if highestBefore > last && highestBefore < lowestAfter[i] {
					putBack()
					lowest, last = highestBefore, highestBefore
				}
				missing = append(missing, id)
				continue
			}
			ordinals[id] = v // also if a purge removes the row before the insert
			highestBefore = max(highestBefore, v)
			if len(inOrder) > 0 && id == inOrder[0] {
				inOrder = inOrder[1:]
			} else if len(inOrder) > 0 || v < end {
				continue
			}
			putBack()
			lowest, last = v, v
		}
		putBack()
	}
	return nil
}

// longestRising returns the largest part of ids whose ordinals rise, the first one
// if there are several.
func longestRising(ids []string, ordinals map[string]int64) []string {
	values := make([]int64, len(ids))
	length, next := make([]int, len(ids)), make([]int, len(ids)) // of the part that begins here
	first := 0
	for i := len(ids) - 1; i >= 0; i-- {
		values[i], length[i], next[i] = ordinals[ids[i]], 1, len(ids)
		for j := i + 1; j < len(ids); j++ {
			if values[j] > values[i] && length[j] >= length[i] {
				length[i], next[i] = length[j]+1, j
			}
		}
		if length[i] >= length[first] {
			first = i
		}
	}
	var part []string
	for i := first; i < len(ids); i = next[i] {
		part = append(part, ids[i])
	}
	return part
}

// harStartOffsets returns the nanoseconds into its second for each entry whose
// start time has a fraction, by index. Entries with the same start follow each
// other in the order of the file, so an offset can be a little later than the
// start, or earlier at the very end of a second.
func harStartOffsets(entries []HAREntry) map[int]int64 {
	type start struct {
		index      int
		ts, offset int64
	}
	var starts []start
	perSecond := map[int64]int64{}
	for i, entry := range entries {
		at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(entry.StartedDateTime))
		if err != nil {
			continue // parseHAREntry reports it
		}
		perSecond[at.Unix()]++
		if at.Nanosecond() > 0 {
			starts = append(starts, start{i, at.Unix(), int64(at.Nanosecond())})
		}
	}
	slices.SortStableFunc(starts, func(a, b start) int {
		return cmp.Or(cmp.Compare(a.ts, b.ts), cmp.Compare(a.offset, b.offset))
	})
	for i := range starts {
		// Entries without a fraction use their position, so the others start behind.
		last := perSecond[starts[i].ts]
		if i > 0 && starts[i-1].ts == starts[i].ts {
			last = starts[i-1].offset
		}
		starts[i].offset = max(starts[i].offset, last+1)
	}
	offsets := make(map[int]int64, len(starts))
	for i := len(starts) - 1; i >= 0; i-- {
		next := ordinalSecond
		if i+1 < len(starts) && starts[i+1].ts == starts[i].ts {
			next = starts[i+1].offset
		}
		starts[i].offset = min(starts[i].offset, next-1)
		offsets[starts[i].index] = starts[i].offset
	}
	return offsets
}

func validArtexExchangeID(id string) bool {
	if id == "" || len(id) > maxArtexIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}

// redactURLUserinfo strips user:pass@ from both parseable and malformed URLs so
// credentials never leak into stored URLs or import error details.
func redactURLUserinfo(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil {
		// A URL that parses carries its userinfo in u.User, or none at all. Only
		// a URL the parser rejects reaches the text fallback below, which cannot
		// tell a credential from a path or a port.
		if u.User == nil {
			return s
		}
		u.User = nil
		return u.String()
	}
	schemeEnd := strings.Index(s, "://")
	if schemeEnd < 0 {
		return s
	}
	rest := s[schemeEnd+3:]
	authEnd := strings.IndexAny(rest, "/?#")
	auth := rest
	tail := ""
	if authEnd >= 0 {
		auth = rest[:authEnd]
		tail = rest[authEnd:]
	}
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		return s[:schemeEnd+3] + auth[at+1:] + tail
	}
	// A password that carries an unencoded slash or question mark stops the cut
	// above before the '@', which leaves the credential in place. The credential
	// ends at the first '@' of the authority, and it is one only when the colon
	// before it is not a port: a colon followed by digits and then '/', '?' or
	// '@' belongs to the host.
	if at := strings.IndexByte(rest, '@'); at >= 0 {
		prefix := rest[:at]
		if colon := strings.IndexByte(prefix, ':'); colon >= 0 &&
			!strings.ContainsAny(prefix[:colon], "/?#[") &&
			!isPortColon(prefix[colon+1:]) {
			return s[:schemeEnd+3] + stripUserinfo(rest[at+1:])
		}
	}
	return s
}

func formatHARHeaders(headers []HARHeader, checkHeader string) (formatted string, contentType string, hasChecked bool, err error) {
	var b strings.Builder
	for _, h := range headers {
		name := strings.TrimSpace(h.Name)
		if name == "" {
			return "", "", false, errors.New("empty header name")
		}
		// Skip HTTP/2 pseudo-headers (:method, :authority, :scheme, :path, :status)
		// emitted by browser DevTools HAR exports; their semantics live in the
		// request/status line.
		if strings.HasPrefix(name, ":") {
			continue
		}
		if !httpguts.ValidHeaderFieldName(name) {
			return "", "", false, fmt.Errorf("invalid header name %q", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return "", "", false, fmt.Errorf("header %s contains a line break or NUL byte", name)
		}
		if contentType == "" && strings.EqualFold(name, "Content-Type") {
			contentType = strings.TrimSpace(h.Value)
		}
		if checkHeader != "" && strings.EqualFold(name, checkHeader) {
			hasChecked = true
		}
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteByte('\n')
	}
	return b.String(), contentType, hasChecked, nil
}

func formatHARRequestCookies(cookies []HARCookie) (string, error) {
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			return "", errors.New("empty cookie name")
		}
		if strings.ContainsAny(name, " \t;=\r\n\x00") || strings.ContainsAny(c.Value, "\r\n\x00") {
			return "", fmt.Errorf("invalid cookie %q", name)
		}
		parts = append(parts, name+"="+c.Value)
	}
	if len(parts) == 0 {
		return "", nil
	}
	return "Cookie: " + strings.Join(parts, "; ") + "\n", nil
}

func formatHARResponseCookies(cookies []HARCookie) (string, error) {
	var b strings.Builder
	for _, c := range cookies {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			return "", errors.New("empty cookie name")
		}
		if strings.ContainsAny(name, " \t;=\r\n\x00") ||
			strings.ContainsAny(c.Value, "\r\n\x00") ||
			strings.ContainsAny(c.Path, ";\r\n\x00") ||
			strings.ContainsAny(c.Domain, ";\r\n\x00") ||
			strings.ContainsAny(c.Expires, ";\r\n\x00") {
			return "", fmt.Errorf("invalid response cookie %q", name)
		}
		b.WriteString("Set-Cookie: ")
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(c.Value)
		if c.Path != "" {
			b.WriteString("; Path=")
			b.WriteString(c.Path)
		}
		if c.Domain != "" {
			b.WriteString("; Domain=")
			b.WriteString(c.Domain)
		}
		if c.Expires != "" {
			b.WriteString("; Expires=")
			b.WriteString(c.Expires)
		}
		if c.Secure {
			b.WriteString("; Secure")
		}
		if c.HTTPOnly {
			b.WriteString("; HttpOnly")
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func encodeHARFormParams(params []HARParam) []byte {
	parts := make([]string, 0, len(params))
	for _, p := range params {
		parts = append(parts, url.QueryEscape(p.Name)+"="+url.QueryEscape(p.Value))
	}
	return []byte(strings.Join(parts, "&"))
}

func decodeHARBody(text, encoding string) ([]byte, error) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	switch enc {
	case "":
		if text == "" {
			return nil, nil
		}
		return []byte(text), nil
	case "base64":
		if text == "" {
			return nil, nil
		}
		decoded, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 body: %w", err)
		}
		return decoded, nil
	default:
		return nil, fmt.Errorf("unsupported body encoding %q", encoding)
	}
}

func sanitizeHARProto(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, " \t\r\n\x00") || !strings.HasPrefix(strings.ToUpper(v), "HTTP/") {
		return "HTTP/1.1"
	}
	return v
}

// indexHARBody is indexBody for an imported body of the given MIME type.
// Browsers export the decoded text next to the original Content-Encoding
// header, so a body that is already text is decoded only when all of it is one
// deflate stream of text.
func indexHARBody(headers []HARHeader, contentType string, body []byte) (text string, ok bool) {
	header := harHeadersToHTTP(headers)
	header.Set("Content-Type", contentType)
	if _, enc := encodeHARBody(body); enc != "" {
		return indexBody(header, body)
	}
	if enc, single := singleContentEncoding(header); !single || enc != "deflate" || isBinaryBody(contentType, nil) {
		return "", false
	}
	return inflateWholeText(body)
}

// inflateWholeText inflates body when it is exactly one complete stream that
// holds text.
func inflateWholeText(body []byte) (text string, ok bool) {
	br := bufio.NewReader(bytes.NewReader(body))
	zr, err := newDeflateReader(br)
	if err != nil {
		return "", false
	}
	out, err := io.ReadAll(io.LimitReader(zr, maxIndexBody+1))
	if err != nil || len(out) == 0 || len(out) > maxIndexBody {
		return "", false
	}
	if _, err := br.Peek(1); err != io.EOF {
		return "", false
	}
	text, enc := encodeHARBody(out)
	return text, enc == ""
}

// insertHARExchange inserts one HAR exchange idempotently (INSERT OR IGNORE)
// through the same spill/blob_refs/FTS path as the recorder and ImportArchive.
// It never writes to exchange_rewrites.
func (t *Traffic) insertHARExchange(ex parsedHARExchange) (bool, error) {
	_, reqHeaders := parseStoredRequestHead(ex.reqHead)
	_, _, respHeaders := parseStoredResponseHead(ex.respHead)
	reqIdx, reqDecoded := indexHARBody(reqHeaders, ex.reqCT, ex.reqBody)
	respIdx, respDecoded := indexHARBody(respHeaders, ex.respCT, ex.respBody)

	t.wmu.Lock()
	defer t.wmu.Unlock()

	var exists int
	if err := t.db.QueryRow(`SELECT 1 FROM exchanges WHERE id=?`, ex.id).Scan(&exists); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	reqB := t.spill(ex.reqBody, ex.reqCT)
	respB := t.spill(ex.respBody, ex.respCT)
	if reqDecoded {
		reqB.index = reqIdx
	}
	if respDecoded {
		respB.index = respIdx
	}

	tx, err := t.db.Begin()
	if err != nil {
		return false, fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	res, err := tx.Exec(`INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,ordinal,ordinal_backfilled)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?)`,
		ex.id, ex.ts, ex.host, ex.method, ex.urlTemplate, ex.rawURL, ex.status, ex.respCT, len(ex.reqBody), len(ex.respBody), ex.ordinal, ex.backfilled)
	if err != nil {
		return false, fmt.Errorf("writing index: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, nil
	}
	var rowid int64
	if err := tx.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, ex.id).Scan(&rowid); err != nil {
		return false, fmt.Errorf("fetching rowid: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
		ex.id, ex.reqHead, reqB.inline, nullIfEmpty(reqB.hash), ex.respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
		return false, fmt.Errorf("writing body: %w", err)
	}
	for _, h := range []string{reqB.hash, respB.hash} {
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, ex.id); err != nil {
			return false, fmt.Errorf("registering blob reference: %w", err)
		}
	}
	if t.fts {
		idx := strings.Join([]string{ex.rawURL, ex.reqHead, reqB.index, ex.respHead, respB.index}, "\n")
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
			return false, fmt.Errorf("writing full-text index: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("committing: %w", err)
	}
	return true, nil
}

// ExportHAR exports exchanges matching f as a valid HAR 1.2 document in stable
// chronological order (ts ASC, ordinal ASC, id ASC), capped by opts.MaxEntries,
// opts.MaxTotalBytes (raw headers + bodies), and opts.MaxJSONBytes (marshaled
// JSON size). Truncation is reported in both HARExportMeta and the HAR 1.2
// custom fields _truncated / _truncatedReason / _totalMatched.
func (t *Traffic) ExportHAR(f PageQuery, opts HARExportOptions) (HAR, HARExportMeta, error) {
	if t == nil {
		return HAR{}, HARExportMeta{}, errors.New("traffic store is not available")
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultHARMaxExportEntries
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = DefaultHARMaxExportBytes
	}
	if opts.MaxJSONBytes <= 0 {
		opts.MaxJSONBytes = DefaultHARMaxExportJSONBytes
	}
	creatorVer := strings.TrimSpace(opts.CreatorVersion)
	if creatorVer == "" {
		creatorVer = "dev"
	}

	where, args, err := t.shownWhere(f)
	if err != nil {
		return HAR{}, HARExportMeta{}, err
	}
	var totalMatched int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&totalMatched); err != nil {
		return HAR{}, HARExportMeta{}, err
	}

	type exRow struct {
		id          string
		ts          int64
		ordinal     int64
		backfilled  bool
		host        string
		method      string
		rawURL      string
		status      int
		contentType string
		legacyPath  string
	}

	// Fetch at most MaxEntries+1 rows so we know whether the entry cap fired.
	// The order is the one of the list sorted by time, see Page.
	sel := `SELECT id,ts,ordinal,ordinal_backfilled,host,method,url,status,content_type,path FROM exchanges` +
		where + ` ORDER BY ts ASC, ordinal ASC, id ASC LIMIT ?`
	qargs := append(append([]any{}, args...), opts.MaxEntries+1)
	rows, err := t.db.Query(sel, qargs...)
	if err != nil {
		return HAR{}, HARExportMeta{}, err
	}
	var matched []exRow
	for rows.Next() {
		var r exRow
		if err := rows.Scan(&r.id, &r.ts, &r.ordinal, &r.backfilled, &r.host, &r.method, &r.rawURL, &r.status, &r.contentType, &r.legacyPath); err != nil {
			rows.Close()
			return HAR{}, HARExportMeta{}, err
		}
		matched = append(matched, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return HAR{}, HARExportMeta{}, err
	}
	rows.Close()

	meta := HARExportMeta{TotalMatched: totalMatched}
	hitEntryCap := len(matched) > opts.MaxEntries
	if hitEntryCap {
		matched = matched[:opts.MaxEntries]
	}

	// Reserve envelope overhead (~512 bytes) for the outer log object + metadata.
	const harEnvelopeMargin int64 = 512
	var encodedJSONBytes int64 = harEnvelopeMargin

	entries := make([]HAREntry, 0, len(matched))
	for _, r := range matched {
		remaining := opts.MaxTotalBytes - meta.TotalBytes
		reqHead, reqBytes, respHead, respBytes, tooLarge, err := t.loadFullExchangeWithin(r.id, r.legacyPath, remaining)
		if err != nil {
			return HAR{}, HARExportMeta{}, err
		}
		if tooLarge {
			meta.Truncated = true
			meta.TruncatedReason = "max_bytes"
			break
		}
		reqHead, reqBytes, reqNote := opts.shown(reqHead, reqBytes)
		respHead, respBytes, respNote := opts.shown(respHead, respBytes)
		entryRawBytes := int64(len(reqHead) + len(reqBytes) + len(respHead) + len(respBytes))
		if entryRawBytes > remaining {
			meta.Truncated = true
			meta.TruncatedReason = "max_bytes"
			break
		}

		reqProto, reqHeaders := parseStoredRequestHead(reqHead)
		respProto, respStatusText, respHeaders := parseStoredResponseHead(respHead)

		harReq := HARRequest{
			Method:      r.method,
			URL:         redactURLUserinfo(r.rawURL),
			HTTPVersion: reqProto,
			Cookies:     []HARCookie{},
			Headers:     reqHeaders,
			QueryString: []HARParam{},
			HeadersSize: -1,
			BodySize:    len(reqBytes),
			Comment:     reqNote,
		}
		if len(reqBytes) > 0 {
			text, enc := encodeHARBody(reqBytes)
			harReq.PostData = &HARPostData{
				MimeType: findHeaderValue(reqHeaders, "Content-Type"),
				Text:     text,
				Encoding: enc,
			}
		}

		harContent := HARContent{
			Size:     len(respBytes),
			MimeType: r.contentType,
		}
		if len(respBytes) > 0 {
			harContent.Text, harContent.Encoding = encodeHARBody(respBytes)
		}

		harResp := HARResponse{
			Status:      r.status,
			StatusText:  respStatusText,
			HTTPVersion: respProto,
			Cookies:     []HARCookie{},
			Headers:     respHeaders,
			Content:     harContent,
			RedirectURL: "",
			HeadersSize: -1,
			BodySize:    len(respBytes),
			Comment:     respNote,
		}

		entry := HAREntry{
			StartedDateTime: time.Unix(r.ts, 0).UTC().Format(time.RFC3339),
			Time:            0,
			Request:         harReq,
			Response:        harResp,
			Cache:           HARCache{},
			Timings:         HARTimings{Send: -1, Wait: -1, Receive: -1},
			ArtexExchangeID: r.id,
			ArtexOrdinal:    strconv.FormatInt(r.ordinal, 10),
		}
		if r.backfilled {
			entry.ArtexOrdinalBackfilled = true
		}

		entryJSON, err := json.Marshal(entry)
		if err != nil {
			return HAR{}, HARExportMeta{}, err
		}
		// +1 for the separating comma inside the JSON array.
		if encodedJSONBytes+int64(len(entryJSON))+1 > opts.MaxJSONBytes {
			meta.Truncated = true
			meta.TruncatedReason = "max_bytes"
			break
		}
		encodedJSONBytes += int64(len(entryJSON)) + 1
		meta.TotalBytes += entryRawBytes
		entries = append(entries, entry)
	}

	if !meta.Truncated && hitEntryCap {
		meta.Truncated = true
		meta.TruncatedReason = "max_entries"
	}
	meta.Exported = len(entries)

	doc := HAR{
		Log: &HARLog{
			Version:         HARVersion,
			Creator:         HARCreator{Name: "ARTEX", Version: creatorVer},
			Entries:         entries,
			Truncated:       meta.Truncated,
			TruncatedReason: meta.TruncatedReason,
		},
	}
	if meta.Truncated {
		doc.Log.TotalMatched = meta.TotalMatched
	}
	return doc, meta, nil
}

func (t *Traffic) loadFullExchange(id, legacyPath string) (reqHead string, reqBody []byte, respHead string, respBody []byte, err error) {
	reqHead, reqBody, respHead, respBody, _, err = t.loadFullExchangeWithin(id, legacyPath, -1)
	return reqHead, reqBody, respHead, respBody, err
}

func fileSizeIfPresent(path string) (int64, error) {
	fi, err := os.Stat(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

func exceedsLimit(limit, a, b int64) bool {
	return limit < 0 || a > limit || b > limit-a
}

func addCapOverflowSafe(a, b int64) int64 {
	if a < 0 {
		return -1
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// readFileBounded reads at most maxBytes bytes (using a maxBytes+1 sentinel when
// below math.MaxInt64) so a file growing after os.Stat cannot exceed the budget.
func readFileBounded(path string, maxBytes int64) ([]byte, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if maxBytes < 0 {
		data, err := io.ReadAll(f)
		return data, false, err
	}
	limit := maxBytes
	if maxBytes < math.MaxInt64 {
		limit = maxBytes + 1
	}
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, false, err
	}
	if maxBytes < math.MaxInt64 && int64(len(data)) > maxBytes {
		return nil, true, nil
	}
	return data, false, nil
}

// loadFullExchangeWithin checks inline lengths, blob sizes, and legacy file
// sizes before loading bodies when maxBytes >= 0, and caps every file read at
// the remaining budget so files growing after os.Stat cannot over-allocate.
func (t *Traffic) loadFullExchangeWithin(id, legacyPath string, maxBytes int64) (reqHead string, reqBody []byte, respHead string, respBody []byte, tooLarge bool, err error) {
	tx, err := t.db.Begin()
	if err != nil {
		return "", nil, "", nil, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var reqBlob, respBlob sql.NullString
	var reqInlineLen, respInlineLen int64
	err = tx.QueryRow(`SELECT req_head,COALESCE(LENGTH(req_body),0),req_blob,resp_head,COALESCE(LENGTH(resp_body),0),resp_blob
FROM exchange_bodies WHERE id=?`, id).Scan(&reqHead, &reqInlineLen, &reqBlob, &respHead, &respInlineLen, &respBlob)
	if errors.Is(err, sql.ErrNoRows) && strings.TrimSpace(legacyPath) != "" {
		const legacyFrameAllowance = int64(8)
		const singleLegacyFrame = int64(4)
		reqPath := filepath.Join(t.dir, legacyPath, "request.http")
		respPath := filepath.Join(t.dir, legacyPath, "response.http")
		legacyCap := maxBytes
		if maxBytes >= 0 {
			reqSize, statErr := fileSizeIfPresent(reqPath)
			if statErr != nil {
				return "", nil, "", nil, false, statErr
			}
			respSize, statErr := fileSizeIfPresent(respPath)
			if statErr != nil {
				return "", nil, "", nil, false, statErr
			}
			legacyCap = addCapOverflowSafe(maxBytes, legacyFrameAllowance)
			if maxBytes < math.MaxInt64-legacyFrameAllowance && exceedsLimit(legacyCap, reqSize, respSize) {
				return "", nil, "", nil, true, nil
			}
		}
		reqCap := maxBytes
		if maxBytes >= 0 {
			reqCap = addCapOverflowSafe(maxBytes, singleLegacyFrame)
		}
		rb, over, readErr := readFileBounded(reqPath, reqCap)
		if readErr != nil && !os.IsNotExist(readErr) {
			return "", nil, "", nil, false, readErr
		}
		if over {
			return "", nil, "", nil, true, nil
		}
		reqHead, reqBody = splitLegacyHTTP(rb)
		respCap := maxBytes
		if maxBytes >= 0 {
			rem := maxBytes - int64(len(reqHead)) - int64(len(reqBody))
			if rem < 0 {
				return "", nil, "", nil, true, nil
			}
			respCap = addCapOverflowSafe(rem, singleLegacyFrame)
		}
		pb, over, readErr := readFileBounded(respPath, respCap)
		if readErr != nil && !os.IsNotExist(readErr) {
			return "", nil, "", nil, false, readErr
		}
		if over {
			return "", nil, "", nil, true, nil
		}
		respHead, respBody = splitLegacyHTTP(pb)
		if maxBytes >= 0 && exceedsLimit(maxBytes-int64(len(reqHead))-int64(len(reqBody)), int64(len(respHead)), int64(len(respBody))) {
			return "", nil, "", nil, true, nil
		}
		return reqHead, reqBody, respHead, respBody, false, nil
	}
	if err != nil {
		return "", nil, "", nil, false, err
	}
	var reqPath, respPath string
	reqSize, respSize := reqInlineLen, respInlineLen
	if reqBlob.Valid && reqBlob.String != "" {
		reqPath, err = t.blobPath(reqBlob.String)
		if err != nil {
			return "", nil, "", nil, false, err
		}
		if maxBytes >= 0 {
			fi, statErr := os.Stat(reqPath)
			if statErr != nil {
				return "", nil, "", nil, false, statErr
			}
			reqSize = fi.Size()
		}
	}
	if respBlob.Valid && respBlob.String != "" {
		respPath, err = t.blobPath(respBlob.String)
		if err != nil {
			return "", nil, "", nil, false, err
		}
		if maxBytes >= 0 {
			fi, statErr := os.Stat(respPath)
			if statErr != nil {
				return "", nil, "", nil, false, statErr
			}
			respSize = fi.Size()
		}
	}
	bodyBudget := int64(-1)
	if maxBytes >= 0 {
		bodyBudget = maxBytes - int64(len(reqHead)) - int64(len(respHead))
		if exceedsLimit(bodyBudget, reqSize, respSize) {
			return "", nil, "", nil, true, nil
		}
	}
	if reqPath != "" {
		var over bool
		reqBody, over, err = readFileBounded(reqPath, bodyBudget)
		if err != nil {
			return "", nil, "", nil, false, err
		}
		if over {
			return "", nil, "", nil, true, nil
		}
	} else if reqInlineLen > 0 {
		if err = tx.QueryRow(`SELECT req_body FROM exchange_bodies WHERE id=?`, id).Scan(&reqBody); err != nil {
			return "", nil, "", nil, false, err
		}
	}
	respBudget := bodyBudget
	if maxBytes >= 0 {
		respBudget = bodyBudget - int64(len(reqBody))
		if respBudget < 0 {
			return "", nil, "", nil, true, nil
		}
	}
	if respPath != "" {
		var over bool
		respBody, over, err = readFileBounded(respPath, respBudget)
		if err != nil {
			return "", nil, "", nil, false, err
		}
		if over {
			return "", nil, "", nil, true, nil
		}
	} else if respInlineLen > 0 {
		if maxBytes >= 0 && respInlineLen > respBudget {
			return "", nil, "", nil, true, nil
		}
		if err = tx.QueryRow(`SELECT resp_body FROM exchange_bodies WHERE id=?`, id).Scan(&respBody); err != nil {
			return "", nil, "", nil, false, err
		}
	}
	return reqHead, reqBody, respHead, respBody, false, nil
}

func splitLegacyHTTP(raw []byte) (string, []byte) {
	if before, after, ok := bytes.Cut(raw, []byte("\r\n\r\n")); ok {
		return string(before), after
	}
	if before, after, ok := bytes.Cut(raw, []byte("\n\n")); ok {
		return string(before), after
	}
	return string(raw), nil
}

// encodeHARBody returns plain text for valid NUL-free UTF-8 bodies, and base64
// otherwise so binary payloads survive export and re-import bit-for-bit.
func encodeHARBody(body []byte) (text, encoding string) {
	if utf8.Valid(body) && bytes.IndexByte(body, 0) < 0 {
		return string(body), ""
	}
	return base64.StdEncoding.EncodeToString(body), "base64"
}

func parseStoredRequestHead(raw string) (httpVersion string, headers []HARHeader) {
	headers = []HARHeader{}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return "", headers
	}
	first := strings.TrimSpace(lines[0])
	if parts := strings.SplitN(first, " ", 3); len(parts) == 3 && strings.HasPrefix(strings.ToUpper(parts[2]), "HTTP/") {
		httpVersion = strings.TrimSpace(parts[2])
	}
	headers = appendParsedHeaders(headers, lines[1:])
	return httpVersion, headers
}

func parseStoredResponseHead(raw string) (httpVersion, statusText string, headers []HARHeader) {
	headers = []HARHeader{}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return "", "", headers
	}
	first := strings.TrimSpace(lines[0])
	if parts := strings.SplitN(first, " ", 3); len(parts) >= 2 && strings.HasPrefix(strings.ToUpper(parts[0]), "HTTP") {
		if strings.HasPrefix(strings.ToUpper(parts[0]), "HTTP/") {
			httpVersion = strings.TrimSpace(parts[0])
		}
		if len(parts) == 3 {
			statusText = strings.TrimSpace(parts[2])
		}
	}
	headers = appendParsedHeaders(headers, lines[1:])
	return httpVersion, statusText, headers
}

func appendParsedHeaders(dst []HARHeader, lines []string) []HARHeader {
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if name == "" || !httpguts.ValidHeaderFieldName(name) {
			continue
		}
		val := strings.TrimSpace(line[colon+1:])
		dst = append(dst, HARHeader{Name: name, Value: val})
	}
	return dst
}

func findHeaderValue(headers []HARHeader, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// stripUserinfo drops every "user:password@" run that still sits in the
// authority, so a password that itself held an '@' cannot survive the cut. The
// authority ends at the first '/', '?' or '#', and an '@' after it is a path
// character.
func stripUserinfo(rest string) string {
	for {
		end := strings.IndexAny(rest, "/?#")
		auth := rest
		tail := ""
		if end >= 0 {
			auth, tail = rest[:end], rest[end:]
		}
		at := strings.LastIndexByte(auth, '@')
		if at < 0 {
			return rest
		}
		rest = auth[at+1:] + tail
	}
}

// isPortColon reports whether the text after a colon in an authority is a port:
// digits only up to the next '/', '?' or '@' (or the end of the authority).
func isPortColon(rest string) bool {
	end := strings.IndexAny(rest, "/?#@")
	if end >= 0 {
		rest = rest[:end]
	}
	if rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}
