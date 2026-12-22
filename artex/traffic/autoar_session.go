package traffic

import "context"

// HuntRequest is one captured request of a hunt, without its answer's body.
type HuntRequest struct {
	ID, Method, URL string
	Status          int
	ReqHead, Body   string
}

// What one check reads: this many requests before the exchange and after it.
const (
	huntRequestsBefore = 4000
	huntRequestsAfter  = 1000
)

// HuntRequests returns, in the order they were captured, the requests to the host
// of exchange id by the same hunt: those with a changing method and those to the
// address of id, the nearest ones when there are many, and all those named in also.
func (t *Traffic) HuntRequests(ctx context.Context, id string, also []string) ([]HuntRequest, error) {
	if t == nil {
		return nil, nil
	}
	const from = `SELECT e.id,e.ts,e.rowid AS n FROM exchanges e JOIN exchanges o ON o.id=? AND o.host=e.host AND o.task_id=e.task_id WHERE `
	const near = from + `(e.method NOT IN ('GET','HEAD','OPTIONS') OR e.url=o.url) AND `
	q := `SELECT * FROM (` + near + `(e.ts,e.rowid)<=(o.ts,o.rowid) ORDER BY e.ts DESC,e.rowid DESC LIMIT ?)
UNION SELECT * FROM (` + near + `(e.ts,e.rowid)>(o.ts,o.rowid) ORDER BY e.ts,e.rowid LIMIT ?)`
	args := []any{id, huntRequestsBefore, id, huntRequestsAfter}
	for _, a := range also {
		q += ` UNION ` + from + `e.id=?`
		args = append(args, id, a)
	}
	rows, err := t.db.QueryContext(ctx, `SELECT e.id,e.method,e.url,e.status,COALESCE(b.req_head,''),COALESCE(b.req_body,'')
FROM (`+q+`) k JOIN exchanges e ON e.id=k.id LEFT JOIN exchange_bodies b ON b.id=e.id ORDER BY k.ts,k.n`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HuntRequest
	for rows.Next() {
		var r HuntRequest
		var body []byte
		if err := rows.Scan(&r.ID, &r.Method, &r.URL, &r.Status, &r.ReqHead, &body); err != nil {
			return nil, err
		}
		r.Body = string(body)
		out = append(out, r)
	}
	return out, rows.Err()
}
