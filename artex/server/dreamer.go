package server

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
)

type dreamerSourceDTO struct {
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	Origin     string `json:"origin"`
	RecordedAt string `json:"recorded_at,omitempty"`
	Text       string `json:"text"`
}
type dreamerCitationDTO struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Quote string `json:"quote"`
}
type dreamerProposalDTO struct {
	RecordID   string               `json:"record_id,omitempty"`
	Kind       string               `json:"kind"`
	Text       string               `json:"text"`
	Relation   string               `json:"relation,omitempty"`
	FromFactID string               `json:"from_fact_id,omitempty"`
	ToFactID   string               `json:"to_fact_id,omitempty"`
	Evidence   []dreamerCitationDTO `json:"evidence"`
}
type dreamerBatchDTO struct {
	ID        string               `json:"id"`
	CreatedAt string               `json:"created_at"`
	Origin    string               `json:"origin"`
	Sources   []dreamerSourceDTO   `json:"sources"`
	Proposals []dreamerProposalDTO `json:"proposals"`
}

func (s *Server) taskDreamerCandidates(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if _, ok := s.m.Task(i64s(id)); !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var before int64
	if v := r.URL.Query().Get("before"); v != "" {
		before, err = strconv.ParseInt(v, 10, 64)
		if err != nil || before < 0 {
			writeErr(w, 400, "invalid cursor")
			return
		}
	}
	batches, more, err := s.m.pg.DreamerCandidates(r.Context(), id, before, 10)
	if err != nil {
		writeErr(w, 500, "could not load Dreamer candidates")
		return
	}
	items := []dreamerBatchDTO{}
	for _, b := range batches {
		var review agent.DreamerReview
		if json.Unmarshal(b.Payload, &review) != nil || review.TaskID != id || review.Origin != "dreamer" {
			writeErr(w, 500, "invalid stored Dreamer candidate batch")
			return
		}
		item := dreamerBatchDTO{ID: i64s(b.ID), CreatedAt: rfc3339(b.CreatedAt), Origin: "dreamer", Sources: []dreamerSourceDTO{}, Proposals: []dreamerProposalDTO{}}
		for _, source := range review.Sources {
			if source.TaskID != id {
				writeErr(w, 500, "invalid stored Dreamer source")
				return
			}
			item.Sources = append(item.Sources, dreamerSourceDTO{source.Kind, i64s(source.ID), source.Origin, source.RecordedAt, source.Text})
		}
		for i, p := range review.Proposals {
			proposal := dreamerProposalDTO{Kind: p.Kind, Text: p.Text, Relation: p.Relation, Evidence: []dreamerCitationDTO{}}
			if len(b.RecordIDs) == len(review.Proposals) && b.RecordIDs[i] > 0 {
				proposal.RecordID = i64s(b.RecordIDs[i])
			}
			if p.Kind == "relation" {
				proposal.FromFactID, proposal.ToFactID = i64s(p.FromFactID), i64s(p.ToFactID)
			}
			for _, e := range p.Evidence {
				proposal.Evidence = append(proposal.Evidence, dreamerCitationDTO{e.Kind, i64s(e.ID), e.Quote})
			}
			item.Proposals = append(item.Proposals, proposal)
		}
		items = append(items, item)
	}
	next := ""
	if more && len(items) > 0 {
		next = items[len(items)-1].ID
	}
	writeJSON(w, 200, map[string]any{"items": items, "next_before": next})
}
