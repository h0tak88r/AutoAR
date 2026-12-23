package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

const autoarAssetsMax = 500

// autoarAddAssets puts hosts that AutoAR came to know into the assets of a hunt that is
// already there. A new hunt gets them with its create request (taskStartReq).
func (s *Server) autoarAddAssets(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID int64          `json:"task_id"`
		Hosts  []db.KnownHost `json:"hosts"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	id := strconv.FormatInt(req.TaskID, 10)
	if _, ok := s.m.Task(id); !ok || s.m.Assets() == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(id) {
		writeErr(w, 409, "Task is being deleted; cannot add assets")
		return
	}
	defer s.engine.decInflight(id)
	added, err := s.m.Assets().AddKnownHosts(req.TaskID, req.Hosts)
	if errors.Is(err, db.ErrTooManyKnownHosts) {
		writeErr(w, 400, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, added)
}

// autoarAssets is what AutoAR reads on every sync for its Subdomains, Ports and endpoints:
// the assets that hunts recorded or changed since the last time.
func (s *Server) autoarAssets(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	assets, next, more, err := pg.AssetUpdates(r.Context(), q.Get("after"), autoarAssetsMax, q.Get("now") == "1")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mask, err := s.membersMask(r.Context(), "") // members read them in AutoAR
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, a := range assets {
		for i := range a.URLs {
			a.URLs[i].URL, a.URLs[i].Title = mask.Replace(a.URLs[i].URL), mask.Replace(a.URLs[i].Title)
		}
		for i := range a.Endpoints {
			a.Endpoints[i].URL = mask.Replace(a.Endpoints[i].URL)
		}
	}
	writeJSON(w, 200, map[string]any{"assets": assets, "next": next, "more": more})
}
