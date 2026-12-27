package server

import (
	"encoding/json"
	"log"
	"net/http"
	"unicode/utf8"

	"github.com/Autumn-27/artex/traffic"
)

// Ingest caps: a browser tab can produce a burst of entries, but the ingest
// path is meant for deliberate operator captures, not bulk sync. Bodies are
// truncated server-side as a second line of defense behind the extension's
// own caps.
const (
	maxIngestBatch    = 50
	maxIngestBodySize = 256 << 10 // 256 KiB per body
)

// ingestTraffic accepts exchanges captured outside the MITM proxy (currently
// the browsers linked in AutoAR, internal/api/browser_link_api.go) into the global
// traffic store, so operator-driven authenticated browsing becomes evidence the same
// way proxy traffic is.
func (s *Server) ingestTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic store is not available")
		return
	}
	var req struct {
		Exchanges []traffic.ExternalExchange `json:"exchanges"`
		// From AutoAR: the hunt and the account of the linked browser.
		Task    int64  `json:"task"`
		Account string `json:"account"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.Exchanges) == 0 {
		writeErr(w, 400, "empty exchanges")
		return
	}
	if len(req.Exchanges) > maxIngestBatch {
		writeErr(w, 400, "too many exchanges in one batch")
		return
	}

	record := func(e traffic.ExternalExchange) error { return tr.RecordExternal(e) }
	if p, _ := requestPrincipal(r); p.Role == roleService && req.Task > 0 {
		record = func(e traffic.ExternalExchange) error { return tr.RecordLinked(req.Task, e) }
		if err := s.hideRecorded(r.Context(), req.Task, req.Account, req.Exchanges); err != nil {
			log.Printf("[autoar] hide the sign-in in recorded traffic: %v", err)
			writeErr(w, 500, "the traffic could not be stored")
			return
		}
	}

	ingested, failed := 0, 0
	for _, e := range req.Exchanges {
		e.RequestBody = truncateBody(e.RequestBody)
		e.ResponseBody = truncateBody(e.ResponseBody)
		if err := record(e); err != nil {
			failed++
			continue
		}
		ingested++
	}
	writeJSON(w, 200, map[string]any{"ingested": ingested, "failed": failed})
}

func truncateBody(s string) string {
	if len(s) <= maxIngestBodySize {
		return s
	}
	cut := maxIngestBodySize
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut-- // never split a multi-byte rune
	}
	return s[:cut] + "\n... [truncated by ingest]"
}
