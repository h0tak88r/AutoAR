package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

func parseTrafficTime(q url.Values, name string) (*int64, error) {
	if q.Get(name) == "" {
		return nil, nil
	}
	ts, err := time.Parse(time.RFC3339, q.Get(name))
	if err != nil {
		return nil, fmt.Errorf("%s must be an RFC 3339 timestamp with a timezone", name)
	}
	seconds := ts.Unix()
	return &seconds, nil
}

// parseTrafficPageQuery reads the list filters. A filter the caller typed is
// either applied or refused: an unrecognized status, rewritten, sort or order
// token, or a resp_min/resp_max/page/task_id that is not a non-negative integer,
// used to be dropped without a word, so the caller read an unfiltered list as a
// filtered one. A pentest conclusion drawn from "no 5xx in this list" is only
// sound if the filter that asked for 5xx was actually applied.
func parseTrafficPageQuery(q url.Values) (traffic.PageQuery, error) {
	since, err := parseTrafficTime(q, "since")
	if err != nil {
		return traffic.PageQuery{}, err
	}
	until, err := parseTrafficTime(q, "until")
	if err != nil {
		return traffic.PageQuery{}, err
	}
	status, err := parseTrafficStatus(q.Get("status"))
	if err != nil {
		return traffic.PageQuery{}, err
	}
	rewritten, err := parseTrafficRewritten(q.Get("rewritten"))
	if err != nil {
		return traffic.PageQuery{}, err
	}
	sortCol, err := parseTrafficSort(q.Get("sort"))
	if err != nil {
		return traffic.PageQuery{}, err
	}
	order, err := parseTrafficOrder(q.Get("order"))
	if err != nil {
		return traffic.PageQuery{}, err
	}
	respMin, err := parseTrafficCount(q, "resp_min")
	if err != nil {
		return traffic.PageQuery{}, err
	}
	respMax, err := parseTrafficCount(q, "resp_max")
	if err != nil {
		return traffic.PageQuery{}, err
	}
	taskID, err := parseTrafficCount(q, "task_id")
	if err != nil {
		return traffic.PageQuery{}, err
	}
	taskIDFilter := ""
	if taskID >= 0 {
		taskIDFilter = strconv.FormatInt(taskID, 10)
	}
	return traffic.PageQuery{
		Host:      q.Get("host"),
		Method:    q.Get("method"),
		Query:     q.Get("q"),
		Body:      q.Get("body"),
		Path:      q.Get("path"),
		Status:    status,
		TaskID:    taskIDFilter,
		Rewritten: rewritten,
		RespMin:   respMin,
		RespMax:   respMax,
		Since:     since,
		Until:     until,
		Sort:      sortCol,
		Order:     order,
	}, nil
}

// parseTrafficStatus accepts an empty filter, an exact code ("404") or a class
// ("4xx"), and refuses anything else instead of letting it through as no filter.
func parseTrafficStatus(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case s == "":
		return "", nil
	case len(s) == 3 && s[1] == 'x' && s[2] == 'x' && s[0] >= '1' && s[0] <= '5':
		return s, nil
	}
	if n, err := strconv.Atoi(s); err == nil && n >= 100 && n <= 999 {
		return s, nil
	}
	return "", fmt.Errorf(`status must be an exact code such as "404" or a class such as "4xx", not %q`, raw)
}

// parseTrafficRewritten accepts the rewritten filter's tokens and refuses the rest.
func parseTrafficRewritten(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", traffic.RewriteFilterAll, traffic.RewriteFilterRewritten, traffic.RewriteFilterOriginal, "true", "false", "1", "0":
		return strings.ToLower(strings.TrimSpace(raw)), nil
	}
	return "", fmt.Errorf(`rewritten must be "all", "rewritten" or "original", not %q`, raw)
}

// parseTrafficSort accepts the columns the list can order by and refuses the rest,
// rather than falling back to the default order under a sort the caller asked for.
func parseTrafficSort(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "ts", "status", "resp_len":
		return s, nil
	}
	return "", fmt.Errorf(`sort must be "ts", "status" or "resp_len", not %q`, raw)
}

// parseTrafficOrder accepts the two directions and refuses the rest.
func parseTrafficOrder(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "asc", "desc":
		return s, nil
	}
	return "", fmt.Errorf(`order must be "asc" or "desc", not %q`, raw)
}

// parseTrafficCount reads a non-negative integer filter, or -1 when it is absent.
// A value that is not one is refused: silently reading "abc" as "no filter" made
// the list look filtered when it was not.
func parseTrafficCount(q url.Values, name string) (int64, error) {
	raw := strings.TrimSpace(q.Get(name))
	if raw == "" {
		return -1, nil
	}
	n, err := strconv.ParseInt(raw, 10, strconv.IntSize)
	if err != nil || n < 0 {
		return -1, fmt.Errorf("%s must be a non-negative integer, not %q", name, raw)
	}
	return n, nil
}

// parseTrafficPaging reads the page and size of a traffic list request. An
// absent value takes its default; a value the store cannot serve is refused
// rather than replaced, because the response reports the page and size it was
// given, and a silent replacement makes that metadata disagree with the rows and
// the offset stride actually used. A page whose offset would overflow is refused
// for the same reason: the offset wraps negative, SQLite reads a negative OFFSET
// as zero, and the client is handed the first page as if it asked for it.
func parseTrafficPaging(q url.Values) (page, size int, err error) {
	p, err := parseTrafficCount(q, "page")
	if err != nil {
		return 0, 0, err
	}
	if p < 0 {
		p = 0 // absent: the first page, and the response says so
	}
	s := int64(traffic.DefaultPageSize)
	raw, err := parseTrafficCount(q, "size")
	if err != nil {
		return 0, 0, err
	}
	if raw >= 0 {
		if raw == 0 || raw > traffic.MaxPageSize {
			return 0, 0, fmt.Errorf("size must be between 1 and %d, not %q", traffic.MaxPageSize, q.Get("size"))
		}
		s = raw
	}
	if p > int64(math.MaxInt)/s {
		return 0, 0, fmt.Errorf("page is out of range, not %q", q.Get("page"))
	}
	return int(p), int(s), nil
}

// importTrafficHAR accepts a raw HAR 1.2 JSON document (capped at decodeMaxBytes,
// 32 MiB) and imports valid entries into the traffic store with deterministic
// IDs. Imported traffic never passes through capture rewrite rules.
func (s *Server) importTrafficHAR(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	body := r.Body
	if _, already := body.(*limitedBody); !already {
		body = http.MaxBytesReader(w, body, decodeMaxBytes)
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "HAR payload exceeds 32 MiB limit")
			return
		}
		writeErr(w, http.StatusBadRequest, "failed to read HAR body: "+err.Error())
		return
	}
	res, err := tr.ImportHAR(raw, traffic.HARImportOptions{})
	if err != nil {
		if errors.Is(err, traffic.ErrInvalidHAR) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// exportTrafficHAR exports recorded traffic matching the query filters as an
// application/json HAR 1.2 document in stable chronological order. Entry and
// total-byte caps are enforced and reported via both X-ARTEX-HAR-* headers and
// HAR 1.2 custom fields (_truncated, _truncatedReason, _totalMatched).
func (s *Server) exportTrafficHAR(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	q := r.URL.Query()
	hosts, err := s.companyHosts(int64(atoiDefault(q.Get("company"), 0)))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	pq, err := parseTrafficPageQuery(q)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pq.Hosts = hosts
	pq.MatchNone = q.Get("company") != "" && len(hosts) == 0
	opts := traffic.HARExportOptions{CreatorVersion: BuildVersion}
	if m := s.secretMasker(r, ""); m != nil {
		start := time.Now()
		pq.Hidden, opts.Body = hiddenBy(m), func(head string, body []byte) (string, []byte, error) { return m.body(head, body, decodeMax(start)) }
	}
	doc, meta, err := tr.ExportHAR(pq, opts)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if m := s.secretMasker(r, ""); m != nil {
		payload = m.json(payload)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="artex-traffic.har"`)
	w.Header().Set("X-ARTEX-HAR-Truncated", strconv.FormatBool(meta.Truncated))
	w.Header().Set("X-ARTEX-HAR-Exported", strconv.Itoa(meta.Exported))
	w.Header().Set("X-ARTEX-HAR-Matched", strconv.Itoa(meta.TotalMatched))
	if meta.Truncated {
		w.Header().Set("X-ARTEX-HAR-Truncated-Reason", meta.TruncatedReason)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}
