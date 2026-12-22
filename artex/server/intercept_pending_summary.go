package server

import "net/http"

func (s *Server) interceptTaskPendingSummary(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	summary, err := pg.TaskInterceptPendingSummary(r.Context(), r.PathValue("taskID"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}
