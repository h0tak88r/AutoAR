package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// decoyWindowAfter is how many later exchanges are read along with an exchange
// that is older than the usual scan window.
const (
	decoyWindowAfter       = signalScanLimit / 2
	decoyBaselineMaxRows   = signalScanLimit * 2
	decoyBaselinePerPath   = 5 // earliest 5 + latest 5 per canonical path
	decoyBaselineIDChunk   = 200
	decoyRealServerMaxRows = 200
)

// SuspectedDecoys returns, for the exchanges of the task that sit on a suspected
// decoy route or on a suspected honeypot host, why. An exchange that is not in
// the result is not suspected. Exchanges owned by another task are left out;
// exchanges missing from the store return an error wrapping
// db.ErrTrafficExchangeNotFound so callers fail closed.
func (t *DecoyCheck) SuspectedDecoys(ctx context.Context, taskID int64, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if t == nil || t.db == nil {
		return nil, errors.New("traffic store is not initialized")
	}
	wantOwner := strconv.FormatInt(taskID, 10)
	for _, id := range ids {
		var rec deceptionRecord
		var rowID int64
		var owner string
		err := t.db.QueryRowContext(ctx, `SELECT rowid, COALESCE(task_id, ''), host, url FROM exchanges WHERE id = ?`, id).Scan(&rowID, &owner, &rec.Host, &rec.URL)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("traffic exchange %s: %w", id, db.ErrTrafficExchangeNotFound)
		}
		if err != nil {
			return nil, err
		}
		if owner != wantOwner {
			continue
		}
		authority := deceptionRecordAuthority(rec)
		opts := SignalOptions{Host: authority, Limit: 1}
		scan, err := t.exchangeMarks(ctx, opts, taskID)
		if err != nil {
			return nil, err
		}
		reason, scanned := scan.marks[id]
		hasBaseline := scan.baselineHosts[authority]
		if reason == "" && (!scanned || (scan.truncated && !hasBaseline)) {
			opts.maxRowID = rowID + decoyWindowAfter
			if scan, err = t.exchangeMarks(ctx, opts, taskID); err != nil {
				return nil, err
			}
			reason = scan.marks[id]
			hasBaseline = scan.baselineHosts[authority]
		}
		if reason == "" && scan.truncated && !hasBaseline {
			opts.maxRowID = rowID
			if scan, err = t.exchangeMarks(ctx, opts, taskID); err != nil {
				return nil, err
			}
			reason = scan.marks[id]
			hasBaseline = scan.baselineHosts[authority]
		}
		if reason == "" && scan.truncated && !hasBaseline {
			reason, err = t.guessedDecoyWithBaseline(ctx, taskID, authority, id, rowID)
			if err != nil {
				return nil, err
			}
		} else if reason == guessedDecoyReason && scan.truncated {
			// What shows that the path is real can lie outside of a cut scan.
			if reason, err = t.guessInWholeTask(ctx, taskID, id, scan); err != nil {
				return nil, err
			}
		}
		if reason != "" {
			out[id] = reason
		}
	}
	return out, nil
}

// exchangeMarks holds every exchange that the scan read, with "" for the ones
// that nothing speaks against.
func (t *Traffic) exchangeMarks(ctx context.Context, opts SignalOptions, taskID int64) (decoyScan, error) {
	_, scan, err := t.scanSignals(ctx, opts, []int64{taskID}, false)
	if err == nil && scan.marks == nil {
		err = ctx.Err()
		if err == nil {
			err = errors.New("the traffic scan did not finish")
		}
	}
	return scan, err
}

// guessedDecoyWithBaseline reconstructs the application's confirmed-route graph
// and header baseline across the task's captures for authority when the bounded
// 1000-row scan windows were truncated without seeing the baseline. It performs
// a BFS over captured 2xx/3xx resources starting at "/" so intermediate linked
// resources (such as an app.js bundle captured in a middle gap between "/" and
// the target exchange) preserve confirmed-route exemptions, and loads distinct
// non-block error/status headers so real upstreams stay recognized.
func (t *Traffic) guessedDecoyWithBaseline(ctx context.Context, taskID int64, authority, targetID string, rowID int64, look ...func([]deceptionRecord, []string, [][]RouteHint, bool)) (string, error) {
	hostName, port, _, err := t.reportHost(authority, 1, signalDefaultLimit, signalMaxLimit)
	if err != nil {
		return "", err
	}
	baseWhere, baseArgs := buildSignalWhere(hostName, port, false)
	if cond, taskArgs := taskFilterSQL("e.task_id", []int64{taskID}); cond != "" {
		baseWhere += cond
		baseArgs = append(baseArgs, taskArgs...)
	}

	displayHost := hostName
	if port != "" {
		displayHost = net.JoinHostPort(hostName, port)
	}

	seen := map[string]bool{}
	var records []deceptionRecord
	var recordPaths []string
	var hintsByRecord [][]RouteHint

	scanRows := func(rows *sql.Rows, decodeBody bool) ([]int, error) {
		var added []int
		for rows.Next() {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var id, rowTask, rowHost, method, tmpl, rawURL, ctype, respHead, respBlob string
			var status int
			var respBody []byte
			if decodeBody {
				if err := rows.Scan(&id, &rowTask, &rowHost, &method, &tmpl, &rawURL, &status, &ctype, &respHead, &respBody, &respBlob); err != nil {
					return nil, err
				}
			} else {
				if err := rows.Scan(&id, &rowTask, &rowHost, &method, &tmpl, &rawURL, &status, &respHead); err != nil {
					return nil, err
				}
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			sigHost := rowHost
			if sigHost == "" {
				sigHost = displayHost
			}
			if port != "" && !strings.Contains(sigHost, ":") {
				sigHost = net.JoinHostPort(sigHost, port)
			}
			var respHeaders []HARHeader
			if respHead != "" {
				_, _, respHeaders = parseStoredResponseHead(respHead)
			}
			var decodedResp []byte
			if decodeBody {
				var respEncoding, respCT string
				for _, h := range respHeaders {
					switch strings.ToLower(strings.TrimSpace(h.Name)) {
					case "content-encoding":
						respEncoding = strings.TrimSpace(h.Value)
					case "content-type":
						respCT = strings.ToLower(strings.TrimSpace(h.Value))
					}
				}
				if respCT == "" {
					respCT = strings.ToLower(strings.TrimSpace(ctype))
				}
				mime := shortContentType(respCT)
				if !isBinarySignalMIME(mime) {
					blobRead := false
					if respBlob != "" {
						decodedResp, blobRead = t.signalBlobPrefix(respBlob, respEncoding, signalMaxBodyParse)
						if !blobRead {
							return nil, errors.New("the traffic scan did not finish")
						}
					}
					if (!blobRead || len(decodedResp) == 0) && len(respBody) > 0 {
						decodedResp = decodeSignalBodyPrefix(respBody, respEncoding, signalMaxBodyParse)
					}
				}
			}
			rec := deceptionRecord{
				ID: id, TaskID: rowTask, Host: sigHost, Method: canonicalMethod(method),
				Template: templateOrPath(tmpl, rawURL), URL: rawURL, Status: status,
				RespHeader: harHeadersToHTTP(respHeaders), RespBody: decodedResp,
			}
			idx := len(records)
			records = append(records, rec)
			recordPaths = append(recordPaths, deceptionRecordPath(rec))
			if decodeBody {
				hintsByRecord = append(hintsByRecord, ExtractDeceptionRouteHintsAt(rec.RespBody, rec.RespHeader, rec.URL))
			} else {
				hintsByRecord = append(hintsByRecord, nil)
			}
			added = append(added, idx)
		}
		return added, rows.Err()
	}

	loadByIDs := func(ids []string) ([]int, error) {
		var allAdded []int
		for len(ids) > 0 {
			n := min(len(ids), decoyBaselineIDChunk)
			chunk := ids[:n]
			ids = ids[n:]
			marks := make([]string, len(chunk))
			args := make([]any, 0, 1+len(chunk))
			args = append(args, signalMaxBodyParse)
			for i, id := range chunk {
				marks[i] = "?"
				args = append(args, id)
			}
			q := `SELECT e.id, COALESCE(e.task_id, ''), lower(e.host), e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?), COALESCE(b.resp_blob, '')
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE e.id IN (` + strings.Join(marks, ", ") + `)`
			rows, err := t.db.QueryContext(ctx, q, args...)
			if err != nil {
				return nil, err
			}
			added, serr := scanRows(rows, true)
			rows.Close()
			if serr != nil {
				return nil, serr
			}
			allAdded = append(allAdded, added...)
		}
		return allAdded, nil
	}

	// 1. Load targetID's immediate neighborhood (up to decoyWindowAfter rows
	// ending at rowID) so targetID and its nearby exchanges are always present.
	{
		q := `SELECT e.id, COALESCE(e.task_id, ''), lower(e.host), e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?), COALESCE(b.resp_blob, '')
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE ` + baseWhere + ` AND e.rowid <= ? ORDER BY e.ts DESC, e.rowid DESC LIMIT ?`
		args := make([]any, 0, 1+len(baseArgs)+2)
		args = append(args, signalMaxBodyParse)
		args = append(args, baseArgs...)
		args = append(args, rowID, decoyWindowAfter)
		rows, err := t.db.QueryContext(ctx, q, args...)
		if err != nil {
			return "", err
		}
		_, serr := scanRows(rows, true)
		rows.Close()
		if serr != nil {
			return "", serr
		}
	}

	if !seen[targetID] {
		if _, err := loadByIDs([]string{targetID}); err != nil {
			return "", err
		}
	}

	targetPath := ""
	for i, rec := range records {
		if rec.ID == targetID {
			targetPath = recordPaths[i]
			break
		}
	}
	if targetPath == "" {
		return "", nil
	}

	// 2. Index 2xx/3xx captures for this host+task by canonical path (keeping
	// earliest and latest bounded samples per path) without reading bodies.
	type pathSamples struct {
		first []string
		last  []string
	}
	byPath := map[string]*pathSamples{}
	{
		q := `SELECT e.id, COALESCE(e.url_template, ''), e.url
FROM exchanges e
WHERE ` + baseWhere + ` AND e.status >= 200 AND e.status < 400
ORDER BY e.ts ASC, e.rowid ASC`
		rows, err := t.db.QueryContext(ctx, q, baseArgs...)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			if ctx.Err() != nil {
				rows.Close()
				return "", ctx.Err()
			}
			var id, tmpl, rawURL string
			if err := rows.Scan(&id, &tmpl, &rawURL); err != nil {
				rows.Close()
				return "", err
			}
			cp := deceptionRecordPath(deceptionRecord{Template: templateOrPath(tmpl, rawURL), URL: rawURL})
			if cp == "" {
				continue
			}
			ps := byPath[cp]
			if ps == nil {
				ps = &pathSamples{}
				byPath[cp] = ps
			}
			if len(ps.first) < decoyBaselinePerPath {
				ps.first = append(ps.first, id)
			} else {
				if len(ps.last) == decoyBaselinePerPath {
					copy(ps.last, ps.last[1:])
					ps.last[decoyBaselinePerPath-1] = id
				} else {
					ps.last = append(ps.last, id)
				}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return "", err
		}
		rows.Close()
	}

	collectUnseen := func(cp string) []string {
		ps := byPath[cp]
		if ps == nil {
			return nil
		}
		var ids []string
		for _, id := range ps.first {
			if !seen[id] {
				ids = append(ids, id)
			}
		}
		for _, id := range ps.last {
			if !seen[id] {
				ids = append(ids, id)
			}
		}
		return ids
	}

	// Also load earlier 2xx/3xx captures of targetPath itself so a real
	// application response recorded earlier on the same route is not missed.
	if targetIDs := collectUnseen(targetPath); len(targetIDs) > 0 {
		if _, err := loadByIDs(targetIDs); err != nil {
			return "", err
		}
	}

	// 3. BFS from "/" over captured 2xx/3xx resources so every linked page or
	// script (even in a middle gap between "/" and targetID) is loaded to
	// rebuild the full confirmedRoutes graph and baseline.
	visited := map[string]bool{"/": true}
	frontier := []string{"/"}
	bfsLoaded := 0
	graphTruncated := false

	enqueueHints := func(idxs []int) {
		for _, i := range idxs {
			for _, h := range hintsByRecord[i] {
				if h.Provenance == RouteProvenanceActive && deceptionHintLocal(h.host, authority) && h.identity != "" && !visited[h.identity] {
					visited[h.identity] = true
					frontier = append(frontier, h.identity)
				}
			}
		}
	}
	// Seed frontier with active local hints from any "/" already loaded in step 1.
	for i, p := range recordPaths {
		if p == "/" {
			enqueueHints([]int{i})
		}
	}

	for len(frontier) > 0 {
		batchPaths := frontier
		frontier = nil
		var toLoad []string
		for _, p := range batchPaths {
			// Include hints from records of p already loaded in step 1.
			for i, rp := range recordPaths {
				if rp == p {
					enqueueHints([]int{i})
				}
			}
			for _, id := range collectUnseen(p) {
				if bfsLoaded+len(toLoad) >= decoyBaselineMaxRows {
					graphTruncated = true
					break
				}
				toLoad = append(toLoad, id)
			}
			if graphTruncated {
				break
			}
		}
		if len(toLoad) == 0 {
			if graphTruncated {
				break
			}
			continue
		}
		added, err := loadByIDs(toLoad)
		if err != nil {
			return "", err
		}
		bfsLoaded += len(added)
		enqueueHints(added)
		if graphTruncated {
			break
		}
	}

	// 4. Preserve realServers from non-block non-200 responses across the task
	// (one header-only row per distinct resp_head, no body reads required).
	{
		q := `SELECT e.id, COALESCE(e.task_id, ''), lower(e.host), e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(b.resp_head, '')
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE ` + baseWhere + ` AND e.status > 200 AND e.status NOT IN (403, 406, 429, 503)
GROUP BY COALESCE(b.resp_head, '')
LIMIT ?`
		args := make([]any, 0, len(baseArgs)+1)
		args = append(args, baseArgs...)
		args = append(args, decoyRealServerMaxRows)
		rows, err := t.db.QueryContext(ctx, q, args...)
		if err != nil {
			return "", err
		}
		_, serr := scanRows(rows, false)
		rows.Close()
		if serr != nil {
			return "", serr
		}
	}

	for _, f := range look {
		f(records, recordPaths, hintsByRecord, graphTruncated)
	}
	decoys, _ := guessedDecoys(records, recordPaths, hintsByRecord, authority)
	if _, ok := decoys[targetPath]; ok {
		// If the confirmed-route BFS hit its row cap before exhausting the
		// graph, an unvisited linked resource could still confirm targetPath;
		// stay unmarked rather than falsely flagging a real route.
		if graphTruncated {
			return "", nil
		}
		return guessedDecoyReason, nil
	}
	return "", nil
}

// markExchanges says for each exchange of a group why it is suspected.
func markExchanges(marks map[string]string, records []deceptionRecord, paths []string, decoys map[string][]string, honeypot *PassiveSignal) {
	for i, rec := range records {
		reason := ""
		if _, ok := decoys[paths[i]]; ok {
			reason = guessedDecoyReason
		} else if honeypot != nil {
			families, _, _ := strings.Cut(strings.TrimPrefix(honeypot.Detail, "corroborated="), " ")
			reason = "suspected_llm_honeypot: the host shows " + families
		}
		marks[rec.ID] = reason
	}
}
