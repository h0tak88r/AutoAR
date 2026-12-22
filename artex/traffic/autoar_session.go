package traffic

import "context"

// HuntRequest is one captured request of a hunt, without its answer's body.
type HuntRequest struct {
	ID, Method, URL string
	Status          int
	ReqHead, Body   string
}

// huntRequestsMax bounds what one check reads; the newest requests count.
const huntRequestsMax = 5000

// HuntRequests returns, in the order they were captured, the requests to the host
// of exchange id by the same hunt: every one with a changing method, those to the
// address of id, and those named in also.
func (t *Traffic) HuntRequests(ctx context.Context, id string, also []string) ([]HuntRequest, error) {
	if t == nil {
		return nil, nil
	}
	q := `SELECT e.id,e.method,e.url,e.status,COALESCE(b.req_head,''),COALESCE(b.req_body,'') FROM exchanges e
JOIN exchanges o ON o.id=? AND o.host=e.host AND o.task_id=e.task_id LEFT JOIN exchange_bodies b ON b.id=e.id
WHERE e.method NOT IN ('GET','HEAD','OPTIONS') OR e.url=o.url`
	args := []any{id}
	for _, a := range also {
		q += ` OR e.id=?`
		args = append(args, a)
	}
	rows, err := t.db.QueryContext(ctx, `SELECT * FROM (`+q+` ORDER BY e.ts DESC,e.rowid DESC LIMIT ?)`, append(args, huntRequestsMax)...)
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
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}
