package traffic

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxReplayRows bounds each paginated scan page in ReplayCaptured.
const maxReplayRows = 5000

// ReplayCaptured reports whether a complete exchange attributed to owner with
// the method, scheme, host, effective port, and path of rawURL was recorded
// since the given time. Unattributed panel/conversation exchanges and other
// tasks' or retests' exchanges never count.
func (t *Traffic) ReplayCaptured(ctx context.Context, method, rawURL, owner string, since time.Time) (bool, error) {
	if t == nil || t.db == nil {
		return false, errors.New("traffic recording store unavailable")
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return false, errors.New("replay lookup requires a retest owner")
	}
	want, err := url.Parse(rawURL)
	if err != nil || want.Host == "" || want.Scheme == "" {
		return false, errors.New("the exchange has no usable URL")
	}
	lastTS := since.Unix()
	lastID := ""
	firstPage := true
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		var (
			query string
			args  []any
		)
		if firstPage {
			query = `SELECT ts, id, url FROM exchanges WHERE task_id=? AND ts>=? AND method=? COLLATE NOCASE AND incomplete=0 ORDER BY ts, id LIMIT ?`
			args = []any{owner, lastTS, method, maxReplayRows}
			firstPage = false
		} else {
			query = `SELECT ts, id, url FROM exchanges WHERE task_id=? AND method=? COLLATE NOCASE AND incomplete=0 AND (ts>? OR (ts=? AND id>?)) ORDER BY ts, id LIMIT ?`
			args = []any{owner, method, lastTS, lastTS, lastID, maxReplayRows}
		}
		rows, err := t.db.QueryContext(ctx, query, args...)
		if err != nil {
			return false, err
		}
		count := 0
		matched := false
		for rows.Next() {
			var (
				ts  int64
				id  string
				raw string
			)
			if err := rows.Scan(&ts, &id, &raw); err != nil {
				rows.Close()
				return false, err
			}
			count++
			lastTS, lastID = ts, id
			got, err := url.Parse(raw)
			if err == nil && replayOriginMatches(got, want) && replayPath(got) == replayPath(want) {
				matched = true
				break
			}
		}
		rowErr := rows.Err()
		rows.Close()
		if matched {
			return true, nil
		}
		if rowErr != nil {
			return false, rowErr
		}
		if count < maxReplayRows {
			return false, nil
		}
	}
}

func replayOriginMatches(got, want *url.URL) bool {
	gotScheme, wantScheme := strings.ToLower(got.Scheme), strings.ToLower(want.Scheme)
	if gotScheme == "" || gotScheme != wantScheme {
		return false
	}
	gotHost := strings.TrimSuffix(strings.ToLower(got.Hostname()), ".")
	wantHost := strings.TrimSuffix(strings.ToLower(want.Hostname()), ".")
	if gotHost == "" || gotHost != wantHost {
		return false
	}
	return effectivePort(gotScheme, got.Port()) == effectivePort(wantScheme, want.Port())
}

func effectivePort(scheme, port string) string {
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil && n > 0 {
			port = strconv.Itoa(n)
		}
	}
	if port == "" {
		switch scheme {
		case "http":
			return "80"
		case "https":
			return "443"
		}
	}
	return port
}

func replayPath(u *url.URL) string {
	if u.Path == "" {
		return "/"
	}
	return u.Path
}
