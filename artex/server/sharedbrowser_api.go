package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

// Shared browser API (Function → Browser in the web UI).
//
//	GET  /api/browser/list     the browsers of the runs that are open now
//	GET  /api/browser/status   state: running, tabs, who drives it, CAPTCHA seen
//	GET  /api/browser/stream   SSE: status and JPEG frame events of the viewed tab
//	POST /api/browser/start    start the browser (opt-in; optional {task_id|session_id} profile scope)
//	POST /api/browser/control  {action: take|release|select_tab|goto|back|forward|reload|new_tab|close_tab, target}
//	POST /api/browser/input    {events: [...]} mouse, wheel, key and text input (takes control)
//
// With ?id= from the list, status, stream, control and input are about the browser of
// that run (run_browser_view.go) and not about the shared one.
//
// All of them sit behind requireAuth like every other /api route.

func (s *Server) registerSharedBrowserRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/browser/list", perm.Authenticated, s.browserList)
	s.handle(mux, "GET /api/browser/status", perm.Authenticated, s.browserStatus)
	s.handle(mux, "GET /api/browser/stream", perm.Authenticated, s.browserStream)
	s.handle(mux, "POST /api/browser/start", perm.Authenticated, s.browserStart)
	s.handle(mux, "POST /api/browser/control", perm.Authenticated, s.browserControl)
	s.handle(mux, "POST /api/browser/input", perm.Authenticated, s.browserInput)
	s.handle(mux, "GET /api/browser/sign-in", perm.Authenticated, s.browserSignIn) // AutoAR (autoar_signin_page.go)
	s.handle(mux, "POST /api/browser/sign-in", perm.Authenticated, s.browserSaveSignIn)
}

// browserFor is the browser a request is about, with its run when it belongs to one.
// Without one it answers the request and returns nil.
func (s *Server) browserFor(w http.ResponseWriter, r *http.Request) (*sharedBrowser, *runBrowser) {
	if id := r.URL.Query().Get("id"); id != "" {
		run := runBrowserByID(id)
		if run == nil {
			writeErr(w, 404, "this browser has ended")
			return nil, nil
		}
		return run.view, run
	}
	if s.browser == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
	}
	return s.browser, nil
}

func (s *Server) browserStatus(w http.ResponseWriter, r *http.Request) {
	if s.browser == nil && r.URL.Query().Get("id") == "" {
		writeJSON(w, 200, SharedBrowserStatus{Tabs: []sbPage{}})
		return
	}
	if b, _ := s.browserFor(w, r); b != nil {
		writeJSON(w, 200, b.Status())
	}
}

// browserStart starts the browser with the proxy the browser MCP row carries, so
// the operator can sign in before any task runs. Optional JSON body {task_id,
// session_id} selects an isolated profile; empty body uses the "operator" scope.
func (s *Server) browserStart(w http.ResponseWriter, r *http.Request) {
	if s.browser == nil {
		writeErr(w, 409, "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)")
		return
	}
	scope := "operator"
	taskID := ""
	if r.Body != nil {
		var req struct {
			TaskID    int64  `json:"task_id"`
			SessionID string `json:"session_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err == nil {
			switch {
			case req.TaskID > 0:
				scope = fmt.Sprintf("task-%d", req.TaskID)
				taskID = fmt.Sprint(req.TaskID)
			case strings.TrimSpace(req.SessionID) != "":
				scope = "session-" + sanitizeProfileScope(req.SessionID)
			}
		}
	}
	proxy, caCertPath := "", ""
	if s.m != nil && s.m.pg != nil {
		if servers, err := s.m.pg.ListMCP(); err == nil {
			for _, m := range servers {
				if isSharedBrowserMCP(m) {
					proxy, caCertPath = browserMCPProxy(jsonStrSlice(m.Args), jsonStrMap(m.Env))
					break
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	if err := s.browser.EnsureTask(ctx, scope, proxy, caCertPath, "", taskID); err != nil {
		writeErr(w, 500, "start the shared browser: "+err.Error())
		return
	}
	writeJSON(w, 200, s.browser.Status())
}

func (s *Server) browserControl(w http.ResponseWriter, r *http.Request) {
	b, run := s.browserFor(w, r)
	if b == nil {
		return
	}
	var req struct {
		Action string `json:"action"`
		Target string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	who, navigate := "", b.Navigate
	if run != nil {
		p, _ := requestPrincipal(r)
		who, navigate = p.Username, run.navigate
	}
	var err error
	switch req.Action {
	case "take", "release":
		err = b.SetOperator(who, req.Action == "take")
	case "select_tab":
		err = b.SelectTab(who, req.Target)
	case "goto", "back", "forward", "reload", "new_tab", "close_tab":
		err = navigate(ctx, who, req.Action, req.Target)
	default:
		writeErr(w, 400, fmt.Sprintf("unknown action %q", req.Action))
		return
	}
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	s.writeMasked(w, r, "", b.Status())
}

func (s *Server) browserInput(w http.ResponseWriter, r *http.Request) {
	b, run := s.browserFor(w, r)
	if b == nil {
		return
	}
	var req struct {
		Events []sbInput `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if len(req.Events) > 200 {
		writeErr(w, 400, "too many events in one request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	who := ""
	if run != nil {
		p, _ := requestPrincipal(r)
		who = p.Username
	}
	if err := b.Input(ctx, who, req.Events); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	w.WriteHeader(204)
}

// browserStream is the live view: one status event on connect and on every
// change, and a frame event per screencast frame of the viewed tab.
func (s *Server) browserStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	if _, ok := requestPrincipal(r); !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	live := s.streamSession(r) // checked again on every keep-alive
	b, _ := s.browserFor(w, r)
	if b == nil {
		return
	}
	// A long-lived stream must not be cut by the server's write timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	defer s.endWritesOnStop(w)()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := b.Subscribe()
	defer unsub()
	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.parent.Done():
			return // the run is over
		case <-s.ctx.Done():
			return // http.Server.Shutdown waits for this handler
		case ev := <-ch:
			if bytes.HasPrefix(ev, []byte(`{"status"`)) { // the addresses and titles of the tabs
				if m := s.secretMasker(r, ""); m != nil {
					ev = m.json(ev)
				}
			}
			fmt.Fprintf(w, "data: %s\n\n", ev)
			flusher.Flush()
		case <-ping.C:
			if !live() {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
