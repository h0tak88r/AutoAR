package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/oob"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) evidenceStore() *evidence.Store {
	return evidence.New(s.m.pg, s.m.traffic, filepath.Join(s.m.dir, "evidence"))
}

// scopedFindingRecorder extends *evidence.Store with task-scoped VerifiedScope
// lookup over captured proxy exchanges so debrief FALSIFIED_CLAIMS citing curl,
// WebFetch, or wire exchanges inherit exact secret-free scopes.
type scopedFindingRecorder struct {
	*evidence.Store
	oob *oob.Store // nil while the callback listener is off
}

func (r scopedFindingRecorder) TrafficScopeForTask(ctx context.Context, taskID int64, trafficID string) (agent.VerifiedScope, bool, error) {
	if r.Store == nil || r.Traffic == nil || r.Traffic.DB() == nil || taskID <= 0 || strings.TrimSpace(trafficID) == "" {
		return agent.VerifiedScope{}, false, nil
	}
	var host, method, rawURL, reqHead string
	var status int
	err := r.Traffic.DB().QueryRowContext(ctx,
		`SELECT COALESCE(e.host, ''), COALESCE(e.method, ''), COALESCE(e.url, ''), COALESCE(e.status, 0), COALESCE(b.req_head, '')
		 FROM exchanges e
		 LEFT JOIN exchange_bodies b ON b.id = e.id
		 WHERE e.id = ? AND e.task_id = ?`,
		strings.TrimSpace(trafficID), strconv.FormatInt(taskID, 10),
	).Scan(&host, &method, &rawURL, &status, &reqHead)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return agent.VerifiedScope{}, false, nil
		}
		return agent.VerifiedScope{}, false, err
	}
	return agent.VerifiedScopeFromCapturedExchange(host, method, rawURL, reqHead, status, agent.VerifiedModeSequential), true, nil
}

// FindingCallbacks counts the out-of-band callbacks that belong to a request of
// the task: those of the callback listener whose token it alone carried, and
// those of a DNSLog domain that it holds. The caller must not read a zero as
// proof that nothing came back: the listener forgets on a restart, and a poll
// by hand takes events that are then not recorded.
func (r scopedFindingRecorder) FindingCallbacks(ctx context.Context, taskID int64, x traffic.AccessExchange) (int, error) {
	if taskID <= 0 {
		return 0, errors.New("callbacks need the task")
	}
	n := 0
	// A request to the listener itself (HTTP base or DNS zone) is no request to a target.
	isSelfOOB := false
	if origin := traffic.AccessOrigin(r.oob.PublicBaseURL()); origin != "" && origin == traffic.AccessOrigin(x.URL) {
		isSelfOOB = true
	}
	if !isSelfOOB {
		if dnsDomain := r.oob.DNSDomain(); dnsDomain != "" {
			if u, err := url.Parse(x.URL); err == nil {
				if host := strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")); host == dnsDomain || strings.HasSuffix(host, "."+dnsDomain) {
					isSelfOOB = true
				}
			}
		}
	}
	if !isSelfOOB {
		for _, ev := range r.oob.Interactions(strconv.FormatInt(taskID, 10)) {
			if ev.OriginExchangeID == x.ID && !ev.OriginAmbiguous {
				n++
			}
		}
	}
	if r.Store == nil || r.DB == nil {
		return n, nil
	}
	rows, err := r.DB.QueryContext(ctx, `
SELECT lower(n.payload->>'domain'), CASE jsonb_typeof(n.payload->'interactions') WHEN 'array' THEN jsonb_array_length(n.payload->'interactions') ELSE 0 END
FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE t.id=$1 AND n.kind='fact' AND n.origin='dnslog' AND n.state<>'dismissed' AND COALESCE(n.payload->>'domain','')<>''
ORDER BY n.id DESC LIMIT 256`, taskID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	u, err := url.Parse(x.URL)
	if err != nil {
		return 0, err
	}
	values, _ := traffic.RequestValues(x)
	for rows.Next() {
		var domain string
		var hits int
		if err := rows.Scan(&domain, &hits); err != nil {
			return 0, err
		}
		if host := strings.ToLower(u.Hostname()); host == domain || strings.HasSuffix(host, "."+domain) {
			continue
		}
		if slices.ContainsFunc(values, func(v traffic.RequestValue) bool { return strings.Contains(strings.ToLower(v.Value), domain) }) {
			n += hits
		}
	}
	return n, rows.Err()
}

func (s *Server) taskFindingRecorder() agent.FindingRecorder {
	r := scopedFindingRecorder{Store: s.evidenceStore()}
	if s.m.oob != nil {
		r.oob = s.m.oob.store
	}
	return r
}

// Add only new optional properties; preserve edited descriptions, existing
// properties, agent bindings and disabled flags. The one-time flag also keeps
// subsequent user unbinding of the evidence reader intact.
func (s *Server) seedFindingTrafficTools() {
	const flag = "finding_traffic_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, key := range []string{"report_finding", "update_finding_report"} {
		var schema any
		if key == "update_finding_report" {
			schema = s.toolUpdateFindingReport().InputSchema()
		} else {
			for _, seed := range agent.BuiltinToolSeeds() {
				if seed.Key == key {
					schema = seed.Schema
					break
				}
			}
		}
		raw, err := json.Marshal(schema)
		if err != nil {
			log.Printf("[evidence] tool schema: %v", err)
			return
		}
		var obj map[string]json.RawMessage
		if err = json.Unmarshal(raw, &obj); err != nil {
			return
		}
		// BuiltinToolSeeds stores Schema as RawMessage; both forms marshal as JSON.
		var properties map[string]json.RawMessage
		if err = json.Unmarshal(obj["properties"], &properties); err != nil {
			return
		}
		name := "traffic_refs"
		if key == "update_finding_report" {
			name = "evidence_version"
		}
		if len(properties[name]) == 0 {
			return
		}
		_, err = s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, key, name, string(properties[name]))
		if err != nil {
			log.Printf("[evidence] upgrade tool %s: %v", key, err)
			return
		}
	}
	if reporter, _ := s.m.pg.GetAgentByKey("reporter"); reporter != nil {
		if err := s.m.pg.AddAgentToToolBinding("reporter", []string{"get_finding_traffic"}); err != nil {
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) registerFindingTraffic(mux *apiMux) {
	base := "/api/exploration/findings/{id}/traffic"
	s.handle(mux, "GET "+base, perm.Authenticated, s.getFindingTraffic)
	s.handle(mux, "POST "+base, perm.Authenticated, s.bindFindingTraffic)
	s.handle(mux, "PATCH "+base+"/{binding_id}", perm.Authenticated, s.editFindingTraffic)
	s.handle(mux, "DELETE "+base+"/{binding_id}", perm.Authenticated, s.editFindingTraffic)
	s.handle(mux, "PUT "+base+"/order", perm.Authenticated, s.editFindingTraffic)
	s.handle(mux, "GET "+base+"/{binding_id}", perm.Authenticated, s.getFindingTrafficDetail)
	s.handle(mux, "GET "+base+"/{binding_id}/body", perm.Authenticated, s.getFindingTrafficBody)
}

func evidenceError(w http.ResponseWriter, err error) {
	status := http.StatusUnprocessableEntity
	if errors.Is(err, db.ErrEvidenceConflict) || errors.Is(err, db.ErrTaskArchiveState) {
		status = http.StatusConflict
	}
	if errors.Is(err, db.ErrFindingNotFound) || errors.Is(err, db.ErrEvidenceNotFound) {
		status = http.StatusNotFound
	}
	writeErr(w, status, err.Error())
}

func (s *Server) findingTrafficAccess(w http.ResponseWriter, r *http.Request, write bool) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return 0, false
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return 0, false
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return 0, false
	}
	if taskID := r.URL.Query().Get("context_task"); taskID != "" {
		task := s.m.ResolveTask(taskID)
		if task == nil {
			writeErr(w, 404, "context task not found")
			return 0, false
		}
		_, inherited, allowed := findingProvenanceInTask(task, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return 0, false
		}
		if write && inherited {
			writeErr(w, 403, "inherited findings are read-only; modify them in the source task")
			return 0, false
		}
	}
	return id, true
}

func trafficSummary(in *db.FindingTraffic) *db.FindingTraffic {
	out := *in
	out.Bindings = append([]db.FindingTrafficBinding{}, in.Bindings...)
	for i := range out.Bindings {
		out.Bindings[i].Snapshot.ReqHead = ""
		out.Bindings[i].Snapshot.RespHead = ""
	}
	return &out
}

func (s *Server) getFindingTraffic(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	out, err := s.m.pg.GetFindingTraffic(r.Context(), id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	s.writeMasked(w, r, "", trafficSummary(out))
}

func (s *Server) bindFindingTraffic(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if len(body.Refs) == 0 {
		writeErr(w, 400, "no traffic selected")
		return
	}
	out, err := s.evidenceStore().BindAllowUnowned(r.Context(), id, body.Refs)
	if err != nil {
		evidenceError(w, err)
		return
	}
	s.writeMasked(w, r, "", trafficSummary(out))
}

func (s *Server) editFindingTraffic(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Version *int64   `json:"version"`
		Role    *string  `json:"role"`
		Note    *string  `json:"note"`
		Order   []string `json:"binding_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil || body.Version == nil {
		writeErr(w, 400, "version and a valid request body are required")
		return
	}
	var order []int64
	bindingID := int64(0)
	if r.Method == http.MethodPut {
		if body.Order == nil {
			writeErr(w, 400, "binding_ids is required")
			return
		}
		order = []int64{}
		for _, raw := range body.Order {
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || v <= 0 {
				writeErr(w, 400, "invalid binding id")
				return
			}
			order = append(order, v)
		}
	} else {
		var err error
		bindingID, err = strconv.ParseInt(r.PathValue("binding_id"), 10, 64)
		if err != nil || bindingID <= 0 {
			writeErr(w, 400, "invalid binding id")
			return
		}
	}
	if s.m.traffic != nil {
		s.m.pg.SetDecoyTrafficChecker(s.m.traffic.SuspectedDecoys)
	}
	err := s.m.pg.EditFindingTraffic(r.Context(), id, bindingID, *body.Version, body.Role, body.Note, r.Method == http.MethodDelete, order)
	if err != nil {
		evidenceError(w, err)
		return
	}
	s.getFindingTraffic(w, r)
}

type evidencePreview struct {
	Content    string `json:"content"`
	Offset     int64  `json:"offset"`
	Total      int64  `json:"total"`
	NextOffset int64  `json:"next_offset"`
	Truncated  bool   `json:"truncated"`
	Binary     bool   `json:"binary"`
}

// readEvidencePreview reads one part of a body, unpacked when it was sent compressed.
// mask, nil for everybody but members, applies to the whole body first, so no part
// shows half a password.
func readEvidencePreview(store *evidence.Store, mask *textMasker, snapshot db.TrafficEvidenceSnapshot, side string, offset, length int64) (out evidencePreview, err error) {
	if offset < 0 || length < 0 {
		return out, errors.New("offset / length must not be negative")
	}
	if length == 0 || length > 8192 {
		length = 8192
	}
	file, total, err := store.OpenBody(snapshot, side)
	if err != nil {
		return out, err
	}
	defer file.Close()
	f, total, err := shownBody(mask, evidenceHead(snapshot, side), file, total)
	if err != nil { // the rest of the page stays readable
		return evidencePreview{Content: "[" + err.Error() + "]", Offset: offset, Total: total, NextOffset: offset, Binary: true}, nil
	}
	if offset > total {
		return out, errors.New("offset exceeds the body length")
	}
	if _, err = f.Seek(offset, io.SeekStart); err != nil {
		return out, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, length))
	if err != nil {
		return out, err
	}
	// Leave an incomplete trailing UTF-8 rune for the next page. Explicit byte
	// offsets are still accepted; complete downloads always retain original bytes.
	if offset+int64(len(raw)) < total && len(raw) >= utf8.UTFMax {
		start := len(raw) - 1
		for start > 0 && raw[start]&0xc0 == 0x80 {
			start--
		}
		if !utf8.FullRune(raw[start:]) {
			raw = raw[:start]
		}
	}
	out = evidencePreview{Offset: offset, Total: total, NextOffset: offset + int64(len(raw)), Truncated: offset+int64(len(raw)) < total,
		Binary: bytes.IndexByte(raw, 0) >= 0 || (offset == 0 && !utf8.Valid(raw))}
	if out.Binary {
		out.Content = fmt.Sprintf("[binary body, %d bytes; download to view]", total)
	} else {
		out.Content = string(bytes.ToValidUTF8(raw, []byte("")))
	}
	return out, nil
}

func (s *Server) getFindingTrafficDetail(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	bid, err := strconv.ParseInt(r.PathValue("binding_id"), 10, 64)
	if err != nil || bid <= 0 {
		writeErr(w, 400, "invalid binding id")
		return
	}
	store := s.evidenceStore()
	mask := s.secretMasker(r, "")
	var result any
	err = readBinding(r.Context(), store, id, bid, func(b db.FindingTrafficBinding) error {
		req, err := readEvidencePreview(store, mask, b.Snapshot, "request", 0, 8192)
		if err != nil {
			return err
		}
		resp, err := readEvidencePreview(store, mask, b.Snapshot, "response", 0, 8192)
		if err != nil {
			return err
		}
		result = map[string]any{"binding": b, "request": req, "response": resp}
		return nil
	})
	if err != nil {
		evidenceError(w, err)
		return
	}
	s.writeMasked(w, r, "", result)
}

func (s *Server) getFindingTrafficBody(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	bid, err := strconv.ParseInt(r.PathValue("binding_id"), 10, 64)
	if err != nil || bid <= 0 {
		writeErr(w, 400, "invalid binding id")
		return
	}
	side := r.URL.Query().Get("side")
	store := s.evidenceStore()
	// Resolve the binding under the evidence lock, then read the blob without it:
	// both paths below are O(body size) and would otherwise stall every evidence
	// write for as long as the client takes to receive the data.
	b, err := store.Binding(r.Context(), id, bid)
	if err != nil {
		evidenceError(w, err)
		return
	}
	if r.URL.Query().Get("download") == "1" {
		f, length, err := store.OpenBody(b.Snapshot, side)
		if err != nil {
			evidenceError(w, err)
			return
		}
		defer f.Close()
		body, length, err := maskBody(s.secretMasker(r, ""), evidenceHead(b.Snapshot, side), f, length)
		if err != nil {
			evidenceError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"evidence-%d-%s.bin\"", bid, side))
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		_, _ = io.Copy(w, body)
		return
	}
	offset, length := int64(0), int64(8192)
	for name, dst := range map[string]*int64{"offset": &offset, "length": &length} {
		if raw := r.URL.Query().Get(name); raw != "" {
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				evidenceError(w, err)
				return
			}
			*dst = v
		}
	}
	preview, err := readEvidencePreview(store, s.secretMasker(r, ""), b.Snapshot, side, offset, length)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, 200, preview)
}

func (s *Server) toolGetFindingTraffic() actool.CoreTool {
	return roTool("get_finding_traffic", "Read the real traffic evidence already bound to a finding; does not depend on the capture switch. finding_id is the standalone finding record ID returned by report_finding JSON (not the exploration node ID on the first line). First call without binding_id to get the list and its version; an empty list is normal — for non-HTTP findings such as TCP, or when nothing was captured, reports can still be written from text/command evidence and binding is not mandatory. When bindings exist, read the body in segments by binding_id, side (request/response), and offset. When writing the report, pass the version you read as evidence_version to update_finding_report, whose finding_id is still the exploration node ID.",
		objSchema(map[string]any{"finding_id": strParam("standalone finding record ID"), "binding_id": strParam("binding ID from the list; omit to return the list"), "side": strParam("request or response, default response"), "offset": map[string]any{"type": "integer"}, "length": map[string]any{"type": "integer"}}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID      json.RawMessage `json:"finding_id"`
				BindingID      json.RawMessage `json:"binding_id"`
				Side           string          `json:"side"`
				Offset, Length int64
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id, bid := parseProfileID(a.FindingID), parseProfileID(a.BindingID)
			if err := s.agentFindingTrafficAccess(ctx, id, false); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(a.BindingID) == 0 {
				list, err := s.m.pg.GetFindingTraffic(ctx, id)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(trafficSummary(list))
			}
			if a.Side == "" {
				a.Side = "response"
			}
			store := s.evidenceStore()
			var result any
			err := store.WithBinding(ctx, id, bid, func(b db.FindingTrafficBinding) error {
				preview, err := readEvidencePreview(store, nil, b.Snapshot, a.Side, a.Offset, a.Length)
				if err != nil {
					return err
				}
				head := b.Snapshot.ReqHead
				if a.Side == "response" {
					head = b.Snapshot.RespHead
				}
				result = map[string]any{"binding_id": strconv.FormatInt(bid, 10), "head": head, "body": preview}
				return nil
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(result)
		})
}
