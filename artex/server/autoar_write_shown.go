package server

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

// lowProof is the note of a finding whose level is too low to count as verified. One of level 2
// that was a change, with quotes that stand in its answers, says so: it stays unverified, and
// AutoAR tells the team of it (internal/api/hunt_engine_sync.go).
func (s *Server) lowProof(poe int, quotes []string, proofs []db.FindingTrafficBinding) string {
	note := fmt.Sprintf("POE L%d below L%d", poe, verificationMinPOE)
	if poe != verificationMinPOE-1 {
		return note
	}
	var checked []string
	for _, q := range quotes {
		if utf8.RuneCountInString(normalizeEvidenceText(q)) >= verificationMinQuoteRunes {
			checked = append(checked, q)
		}
	}
	store, changed := s.evidenceStore(), false
	bodies := make([]boundBody, 0, len(proofs))
	for _, b := range proofs {
		if validateVerificationBinding(b) != nil {
			return note
		}
		bb, err := readBoundResponse(store, b.Snapshot)
		if err != nil {
			return note
		}
		cl := classifyBoundBody(b.Snapshot, bb)
		bb.claimOnly, bb.outputs, bb.restrictOutput = cl.note, cl.outputs, cl.restrictOutput
		bodies = append(bodies, bb)
		changed = changed || cl.note == "" && tookChange(store, b.Snapshot)
	}
	if !changed || len(checked) == 0 {
		return note
	}
	if status, _ := assessBoundQuotes(checked, bodies); status != db.VerificationVerified {
		return note
	}
	return db.WriteShown
}

// readsByPost are the last words of addresses where a POST only asks or signs in.
var readsByPost = regexp.MustCompile(`(?i)^_?(?:m?search|query|lookup|find|filter|list|get|fetch|count|login|signin|sign-in|auth|authenticate|token|refresh|verify|validate|check|preview)(?:$|[-_.])|[-_](?:search|query|lookup|list|filter)$`)

// tookChange tells whether a request changed something and the target took it.
func tookChange(store *evidence.Store, snap db.TrafficEvidenceSnapshot) bool {
	if db.ResponseStatus(snap.Status, snap.RespHead)/100 != 2 {
		return false
	}
	switch strings.ToUpper(snap.Method) {
	case http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	case http.MethodPost:
	default:
		return false
	}
	u, err := url.Parse(snap.URL)
	if err != nil {
		return false
	}
	if last := path.Base(u.Path); !strings.EqualFold(last, "graphql") {
		return !readsByPost.MatchString(last)
	}
	f, _, err := store.OpenBody(snap, "request")
	if err != nil {
		return false
	}
	defer f.Close()
	body, _ := io.ReadAll(io.LimitReader(f, 64<<10))
	return mutationText.Match(body)
}

var mutationText = regexp.MustCompile(`"\s*mutation\b|^\s*mutation\b`)
