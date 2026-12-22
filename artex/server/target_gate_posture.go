package server

import (
	"context"
	"log"
	"net/http"
	"time"
)

const targetGatePostureQueryTimeout = 5 * time.Second

// targetGatePosture reports current committed task counts to a signed-in operator.
func (s *Server) targetGatePosture(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), targetGatePostureQueryTimeout)
	defer cancel()
	posture, err := pg.GetTargetGatePosture(ctx)
	if err != nil {
		log.Printf("[target-gate] posture query failed: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "target-gate posture unavailable")
		return
	}
	writeJSON(w, http.StatusOK, posture)
}
