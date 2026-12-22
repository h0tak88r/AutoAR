package server

import (
	"log"
	"net/http"
	"strconv"
)

// chatMasker is secretMasker for the messages of a chat. A retest works on the
// records of its hunt, so that hunt's accounts are hidden here too.
func (s *Server) chatMasker(r *http.Request, conversationID int64) *textMasker {
	if !isMember(r) {
		return nil
	}
	id, err := s.m.PG().RetestSourceTask(conversationID)
	if err != nil {
		log.Printf("[autoar] the hunt chat %d belongs to could not be read, hiding its texts from a member: %v", conversationID, err)
		return &textMasker{}
	}
	return s.secretMasker(r, strconv.FormatInt(id, 10))
}

// huntOfRequest is the hunt whose accounts an approval request can quote: its own, or
// for a retest the one that found the bug.
func (s *Server) huntOfRequest(taskID *string, conversationID *int64) string {
	if taskID == nil && conversationID != nil {
		if id, err := s.m.PG().RetestSourceTask(*conversationID); err == nil && id > 0 {
			return strconv.FormatInt(id, 10)
		}
	}
	return optionalTask(taskID)
}
