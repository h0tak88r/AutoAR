package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// HoneypotReason starts the reason for an exchange that is only suspected because of its host.
const HoneypotReason = "suspected_llm_honeypot: "

// scriptHoleRe finds the place for a number in a route that a script names: `/api/orders/${id}`.
var scriptHoleRe = regexp.MustCompile(`\$\{[^{}]*\}`)

// DecoyCheck judges exchanges of a task one after the other. What it reads of a host serves
// for all of them: a busy host takes seconds to read, and each request that a running hunt
// makes ends the use of the scan that Traffic keeps.
type DecoyCheck struct {
	*Traffic
	scans map[string]decoyScan
	apps  map[string]*application
}

func (t *Traffic) DecoyCheck() *DecoyCheck {
	return &DecoyCheck{Traffic: t, scans: map[string]decoyScan{}, apps: map[string]*application{}}
}

// SuspectedDecoys is DecoyCheck.SuspectedDecoys (decoy_evidence.go) for one question.
func (t *Traffic) SuspectedDecoys(ctx context.Context, taskID int64, ids []string) (map[string]string, error) {
	if t == nil {
		return nil, errors.New("traffic store is not initialized")
	}
	return t.DecoyCheck().SuspectedDecoys(ctx, taskID, ids)
}

func decoyScanKey(taskID int64, authority string, maxRowID int64) string {
	return fmt.Sprint(taskID, "|", authority, "|", maxRowID)
}

func (c *DecoyCheck) exchangeMarks(ctx context.Context, opts SignalOptions, taskID int64) (decoyScan, error) {
	key := decoyScanKey(taskID, opts.Host, opts.maxRowID)
	if scan, ok := c.scans[key]; ok {
		return scan, nil
	}
	scan, err := c.Traffic.exchangeMarks(ctx, opts, taskID)
	if err == nil {
		c.scans[key] = scan
	}
	return scan, err
}

// HostDecoys returns the signals about decoys on one host of the task, named as in a scan
// of the whole domain.
func (c *DecoyCheck) HostDecoys(ctx context.Context, taskID int64, authority string) ([]PassiveSignal, error) {
	rep, scan, err := c.scanSignals(ctx, SignalOptions{Host: authority, Limit: signalMaxLimit}, []int64{taskID}, false)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if scan.marks != nil {
		c.scans[decoyScanKey(taskID, authority, 0)] = scan
	}
	var out []PassiveSignal
	for _, sig := range rep.Signals {
		if sig.Kind == "SUSPECTED_DECOY_TRAP" || sig.Kind == "SUSPECTED_LLM_HONEYPOT" {
			sig.Host, _ = deceptionAuthorityParts(sig.Host)
			sig.Key = strings.Join([]string{sig.Kind, sig.Host, sig.Method, sig.Template, sig.Param, sig.Context}, "|")
			out = append(out, sig)
		}
	}
	return out, nil
}

// answeredBy is upstreamSignature, with the top folder of the path when the answer names no server:
// a filter that hands out /.env says "bad request" without a name, too, and such an answer speaks
// for its own folder only.
func answeredBy(hdr map[string][]string, p string) string {
	sig := upstreamSignature(hdr)
	if sig == upstreamSignature(nil) {
		sig += " " + topFolder(p)
	}
	return sig
}

func topFolder(p string) string {
	top, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	return top
}

// otherAnswer is what shows that a server is more than bait: it answers a linked page, or says
// something else than 200.
type otherAnswer struct {
	server, folder string // upstreamSignature, topFolder
	refused        bool   // as a filter in front of the application does, too
}

// application is what all the traffic of a task tells about who answers on a host.
type application struct {
	routes  map[string]bool // its pages link to them
	answers map[otherAnswer]bool
	cut     bool // it has more linked pages than were read
}

func (a *application) heard(hdr map[string][]string, p string, status int) {
	a.answers[otherAnswer{upstreamSignature(hdr), topFolder(p), blockLikeStatus(status)}] = true
}

// readApplication follows the links from "/", with those of the pages that were read shortly
// before the exchange id with the given rowid.
func (c *DecoyCheck) readApplication(ctx context.Context, taskID int64, authority, id string, rowID int64) (*application, error) {
	app := &application{answers: map[otherAnswer]bool{}}
	_, err := c.guessedDecoyWithBaseline(ctx, taskID, authority, id, rowID, func(records []deceptionRecord, paths []string, hints [][]RouteHint, cut bool) {
		app.routes, app.cut = confirmedRoutes(paths, hints, authority), cut
		for i, rec := range records {
			if app.routes[paths[i]] {
				app.heard(loweredHTTPHeaders(rec.RespHeader), paths[i], rec.Status)
			}
		}
	})
	return app, err
}

// application reads a host once; id is any exchange of the task there.
func (c *DecoyCheck) application(ctx context.Context, taskID int64, authority, id string) (*application, error) {
	key := decoyScanKey(taskID, authority, 0)
	if app := c.apps[key]; app != nil {
		return app, nil
	}
	app, err := c.readApplication(ctx, taskID, authority, id, 0)
	if err != nil {
		return nil, err
	}
	// guessedDecoyWithBaseline reads only some of these heads, and each has another date.
	hostName, port, _, err := c.reportHost(authority, 1, signalDefaultLimit, signalMaxLimit)
	if err != nil {
		return nil, err
	}
	where, args := buildSignalWhere(hostName, port, false)
	cond, taskArgs := taskFilterSQL("e.task_id", []int64{taskID})
	rows, err := c.db.QueryContext(ctx, `SELECT e.status, COALESCE(e.url_template, ''), e.url, COALESCE(b.resp_head, '') FROM exchanges e LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE `+where+cond+` AND e.status > 200`, append(args, taskArgs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var rec deceptionRecord
		var head string
		if err := rows.Scan(&rec.Status, &rec.Template, &rec.URL, &head); err != nil {
			return nil, err
		}
		app.heard(storedHeaders(head), deceptionRecordPath(rec), rec.Status)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	c.apps[key] = app
	return app, nil
}

func storedHeaders(respHead string) map[string][]string {
	_, _, headers := parseStoredResponseHead(respHead)
	return loweredHTTPHeaders(harHeadersToHTTP(headers))
}

// decoyOrigin is what speaks for the application as the sender of an answer.
type decoyOrigin struct {
	authority, path string
	rowID           int64
	linked          bool // a page links to the path
	server          bool // the one that gave it also answers linked pages, or says "not found"
	named           bool // and it is known by name
	sure            bool // both, or it did so in the top folder of the path
	near            bool // it did so there, or refused something there
	file            bool // the answer has the date of a file on disk
	cut             bool
}

func (c *DecoyCheck) origin(ctx context.Context, taskID int64, id string) (o decoyOrigin, err error) {
	var rec deceptionRecord
	var head string
	if err = c.db.QueryRowContext(ctx, `SELECT e.rowid, e.host, COALESCE(e.url_template, ''), e.url, COALESCE(b.resp_head, '') FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id WHERE e.id = ? AND e.task_id = ?`, id, strconv.FormatInt(taskID, 10)).Scan(&o.rowID, &rec.Host, &rec.Template, &rec.URL, &head); err != nil {
		return o, err
	}
	rec.Template = templateOrPath(rec.Template, rec.URL)
	o.authority, o.path = deceptionRecordAuthority(rec), deceptionRecordPath(rec)
	app, err := c.application(ctx, taskID, o.authority, id)
	if err != nil {
		return o, err
	}
	hdr := storedHeaders(head)
	sig := upstreamSignature(hdr)
	o.linked, o.named, o.file, o.cut = app.routes[o.path], sig != upstreamSignature(nil), len(hdr["last-modified"]) > 0, app.cut
	for a := range app.answers {
		if a.server == sig {
			here := a.folder == topFolder(o.path)
			o.near = o.near || here
			o.server = o.server || !a.refused
			o.sure = o.sure || !a.refused && (o.named || here)
		}
	}
	return o, nil
}

// guessInWholeTask returns what is left of the suspicion that a cut scan has about an
// exchange, once the rest of the task's traffic is read too.
func (c *DecoyCheck) guessInWholeTask(ctx context.Context, taskID int64, id string, scan decoyScan) (string, error) {
	o, err := c.origin(ctx, taskID, id)
	if err != nil {
		return "", err
	}
	if !o.linked && !o.sure && !o.cut {
		if !scan.baselineHosts[o.authority] {
			return guessedDecoyReason, nil // guessedDecoyWithBaseline read the same pages just now
		}
		near, err := c.readApplication(ctx, taskID, o.authority, id, o.rowID)
		if err != nil {
			return "", err
		}
		if !near.routes[o.path] {
			return guessedDecoyReason, nil
		}
	}
	for _, reason := range scan.marks { // the host itself can be one
		if strings.HasPrefix(reason, HoneypotReason) {
			return reason, nil
		}
	}
	return "", nil
}

// ClearedOfDecoy reports whether the traffic of the task shows that the application gave the
// answer of the exchange: a page links to its path, or the server names itself and also
// answers such a path or says "not found". That SuspectedDecoys leaves an exchange out is less:
// it does so whenever it is in doubt.
func (c *DecoyCheck) ClearedOfDecoy(ctx context.Context, taskID int64, id string) (bool, error) {
	o, err := c.origin(ctx, taskID, id)
	return o.linked || o.server && o.named, err
}

// MayBeReal reports whether something speaks for the application that is no proof of it: a server
// without a name that also answers pages or says "not found", one that refuses what is next to the
// path, the date of a file on disk, or a route that answers two requests differently. Bait hands out
// the same file to everybody.
func (c *DecoyCheck) MayBeReal(ctx context.Context, taskID int64, id string) (bool, error) {
	o, err := c.origin(ctx, taskID, id)
	if err != nil || o.linked || o.server || o.near || o.file {
		return err == nil, err
	}
	var differs bool
	err = c.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM exchanges p JOIN exchange_bodies pb ON pb.id = p.id
JOIN exchanges e ON e.host = p.host AND e.url_template = p.url_template AND e.task_id = p.task_id AND e.method = p.method AND e.status = p.status
JOIN exchange_bodies b ON b.id = e.id
WHERE p.id = ? AND p.task_id = ? AND (e.url <> p.url OR b.req_body IS NOT pb.req_body)
  AND (b.resp_body IS NOT pb.resp_body OR b.resp_blob IS NOT pb.resp_blob))`, id, strconv.FormatInt(taskID, 10)).Scan(&differs)
	return differs, err
}

// AnsweredAnew reports whether the request of the exchange got answers of another structure
// at other times, as from a model that makes them up.
func (c *DecoyCheck) AnsweredAnew(ctx context.Context, taskID int64, id string) (bool, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT e.method, e.url, e.status, COALESCE(b.req_head, ''), COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?), COALESCE(b.resp_blob, '')
FROM exchanges p JOIN exchanges e ON lower(e.host) = lower(p.host) AND e.task_id = p.task_id
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE p.id = ? AND p.task_id = ? AND (e.url = p.url OR e.method NOT IN ('GET', 'HEAD', 'OPTIONS')) ORDER BY e.ts DESC, e.rowid DESC LIMIT ?`,
		signalMaxBodyParse, id, strconv.FormatInt(taskID, 10), signalScanLimit)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var records []deceptionRecord
	for rows.Next() {
		var rec deceptionRecord
		var respHead, blob string
		var body []byte
		if err := rows.Scan(&rec.Method, &rec.URL, &rec.Status, &rec.Facts.RequestHead, &respHead, &body, &blob); err != nil {
			return false, err
		}
		if rec.Method == http.MethodGet {
			_, _, headers := parseStoredResponseHead(respHead)
			encoding := findHeaderValue(headers, "Content-Encoding")
			ok := false
			if blob != "" {
				rec.RespBody, ok = c.signalBlobPrefix(blob, encoding, signalMaxBodyParse)
			}
			if !ok {
				rec.RespBody = decodeSignalBodyPrefix(body, encoding, signalMaxBodyParse)
			}
		}
		records = append(records, rec)
	}
	drifted, _ := stateWitnesses(records)
	return len(drifted) > 0, rows.Err()
}

// inconsistentState is the family inconsistent_state of llm_honeypot.go.
func inconsistentState(records []deceptionRecord) bool {
	drifted, lost := stateWitnesses(records)
	return len(drifted) >= honeypotMinWitnesses || len(lost) >= honeypotMinWitnesses
}

// wentOn reports whether two answers are about a job that went on in between: both have a state, and
// not the same one. Its other fields come and go with it.
func wentOn(before, now []byte) bool {
	a, b := jobState(before), jobState(now)
	return a != "" && b != "" && a != b
}

func jobState(body []byte) string {
	var job struct{ Status, State string }
	_ = json.Unmarshal(body, &job) // a number is no state
	return job.Status + job.State
}

// TaskHosts returns the hosts with their ports that the task sent requests to, the last one
// first, with those of requests that belong to no task.
func (t *Traffic) TaskHosts(ctx context.Context, taskID int64) ([]string, error) {
	rows, err := t.db.QueryContext(ctx, `SELECT host, url FROM exchanges WHERE task_id IN (?, '') AND host <> ''
GROUP BY lower(host), substr(url, 1, instr(substr(url, 9) || '/', '/') + 8) ORDER BY MAX(ts) DESC, MAX(rowid) DESC`, strconv.FormatInt(taskID, 10))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	seen := map[string]bool{}
	for rows.Next() {
		var rec deceptionRecord
		if err := rows.Scan(&rec.Host, &rec.URL); err != nil {
			return nil, err
		}
		if h := deceptionRecordAuthority(rec); !seen[h] {
			seen[h], out = true, append(out, h)
		}
	}
	return out, rows.Err()
}

// sortedHead makes the heads of two like requests equal: the proxy records the headers of a
// request in random order.
func sortedHead(head string) string {
	lines := strings.Split(head, "\n")
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}
