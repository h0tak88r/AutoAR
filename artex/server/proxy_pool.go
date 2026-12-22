package server

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
)

// --- proxy pool (#545) ---
//
// Stored candidates for the global egress proxy. Operator API only, never an
// agent tool. Activating an entry makes its address the global proxy, so
// whatever follows the global proxy follows the pool, and nothing else does.
// Setting the global proxy by hand in Settings deactivates the pool.
//
// An address is never returned: reads give maskedSecret and address_set. On
// update, an address that is absent or masked keeps the stored one.

type proxyPoolDTO struct {
	ID          int64      `json:"id"`
	Label       string     `json:"label"`
	Address     string     `json:"address"` // maskedSecret, never the address
	AddressSet  bool       `json:"address_set"`
	Enabled     bool       `json:"enabled"`
	Active      bool       `json:"active"`
	EgressIP    *string    `json:"egress_ip"`     // null: never checked
	LastCheckAt *time.Time `json:"last_check_at"` // null: never checked
	LastCheckOK *bool      `json:"last_check_ok"` // null: never checked
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	// Applied reports how the global proxy was applied, when the call
	// changed it (activation, or a new address on the active entry).
	Applied *globalProxyApply `json:"applied,omitempty"`
	// Check is the result of POST /api/proxy-pool/{id}/check.
	Check *proxyCheckResult `json:"check,omitempty"`
}

func proxyPoolEntryDTO(e db.ProxyPoolEntry) proxyPoolDTO {
	return proxyPoolDTO{ID: e.ID, Label: e.Label, Address: maskedSecret(e.Address), AddressSet: e.Address != "",
		Enabled: e.Enabled, Active: e.Active, EgressIP: e.EgressIP, LastCheckAt: e.LastCheckAt, LastCheckOK: e.LastCheckOK,
		CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt}
}

type proxyPoolCreateReq struct {
	Label   string `json:"label"`
	Address string `json:"address"`
	Enabled *bool  `json:"enabled"` // default true
}

type proxyPoolPatchReq struct {
	Label   *string `json:"label"`
	Address *string `json:"address"` // null or masked: keep
	Enabled *bool   `json:"enabled"`
}

// proxyPoolWriteErr answers a failed entry write.
func proxyPoolWriteErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, 404, "proxy pool entry not found")
	case errors.Is(err, db.ErrProxyPoolInvalid), errors.Is(err, db.ErrProxyPoolLimit):
		writeErr(w, 400, err.Error())
	case errors.Is(err, db.ErrProxyPoolDuplicate), errors.Is(err, db.ErrProxyPoolActive), errors.Is(err, db.ErrProxyPoolDisabled),
		errors.Is(err, db.ErrProxyPoolMoved):
		writeErr(w, 409, err.Error())
	default:
		proxyPoolStoreErr(w, err)
	}
}

// proxyPoolStoreErr answers an unexpected store error with a fixed message:
// this API handles proxy credentials, so no store detail reaches the client.
// The log gets the error, which never carries an address: addresses reach
// the database sealed, and constraint errors name only the column.
func proxyPoolStoreErr(w http.ResponseWriter, err error) {
	log.Printf("[proxy-pool] store error: %v", err)
	writeErr(w, 500, "proxy pool store error")
}

func (s *Server) proxyPoolList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	entries, err := pg.ListProxyPool()
	if err != nil {
		proxyPoolStoreErr(w, err)
		return
	}
	out := make([]proxyPoolDTO, 0, len(entries))
	for _, e := range entries {
		out = append(out, proxyPoolEntryDTO(e))
	}
	writeJSON(w, 200, map[string]any{"entries": out})
}

// proxyPoolCreate stores a new entry, never active: creating an entry does not
// change the global proxy.
func (s *Server) proxyPoolCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req proxyPoolCreateReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if isMaskedSecret(req.Address) {
		writeErr(w, 400, "send the proxy address: nothing is stored for a new entry")
		return
	}
	enabled := req.Enabled == nil || *req.Enabled
	e, err := pg.CreateProxyPoolEntry(req.Label, req.Address, enabled)
	if err != nil {
		proxyPoolWriteErr(w, err)
		return
	}
	writeJSON(w, 200, proxyPoolEntryDTO(e))
}

func (s *Server) proxyPoolUpdate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad proxy pool entry id")
		return
	}
	var req proxyPoolPatchReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	e, applied, err := s.m.UpdateProxyPoolEntry(id, db.ProxyPoolEdit{Label: req.Label, Address: keepIfMasked(req.Address), Enabled: req.Enabled})
	if err != nil {
		proxyPoolWriteErr(w, err)
		return
	}
	out := proxyPoolEntryDTO(e)
	if applied != nil {
		applied.Agents = s.rebuildAgentsForProxy()
		out.Applied = applied
	}
	writeJSON(w, 200, out)
}

// proxyPoolActivate makes an entry the global proxy. Saving is all or nothing
// (an error answers 4xx/5xx and changes nothing); the recorder swap, the
// browser MCP sync and the agent rebuild that follow are best effort and
// reported in applied. Existing upstream connections and tunnels drain on the
// proxy they were opened with.
func (s *Server) proxyPoolActivate(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad proxy pool entry id")
		return
	}
	e, applied, err := s.m.ActivateProxyPoolEntry(id)
	if err != nil {
		proxyPoolWriteErr(w, err)
		return
	}
	applied.Agents = s.rebuildAgentsForProxy()
	out := proxyPoolEntryDTO(e)
	out.Applied = &applied
	writeJSON(w, 200, out)
}

// rebuildAgentsForProxy rebuilds the agents so capture-off Bash and WebFetch
// take the new global proxy, as PUT /api/settings does. Best effort.
func (s *Server) rebuildAgentsForProxy() string {
	s.cfgMu.Lock()
	cfg, on := s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if !on {
		return applySkipped
	}
	if err := s.applyLLM(cfg); err != nil {
		log.Printf("[proxy-pool] agent rebuild after a global proxy change failed: %v", err)
		return applyFailed
	}
	return applyOK
}

func (s *Server) proxyPoolDelete(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad proxy pool entry id")
		return
	}
	if err := pg.DeleteProxyPoolEntry(id); err != nil {
		proxyPoolWriteErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

// globalProxyView reads the global proxy and the active entry (its id and
// label, never its address) under globalProxyMu, so the two never come from
// different writes. entry is nil when none is active or the store is
// unavailable.
func (s *Server) globalProxyView() (proxy string, entry map[string]any) {
	if s.m == nil {
		return "", nil
	}
	s.m.globalProxyMu.Lock()
	defer s.m.globalProxyMu.Unlock()
	proxy = s.m.GlobalProxy()
	if s.m.pg == nil {
		return proxy, nil
	}
	if id, label, ok, err := s.m.pg.ActiveProxyPoolEntryLabel(); err == nil && ok {
		entry = map[string]any{"id": id, "label": label}
	}
	return proxy, entry
}
