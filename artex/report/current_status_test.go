package report

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// getReport reads exploration nodes before FindingQualityByNodeID. An operator
// triage transaction between those reads updates both persisted statuses, but
// the already-materialized node remains the older snapshot. The report must use
// the later standalone status rather than resurrecting an excluded finding or
// dropping a reopened one.
func TestMarkdownUsesLatestAvailableFindingStatus(t *testing.T) {
	for _, tc := range []struct {
		name         string
		nodeStatus   string
		rowStatus    string
		hasRow       bool
		wantIncluded bool
	}{
		{"marked false positive during report read", db.FindingConfirmed, db.FindingFalsePositive, true, false},
		{"marked duplicate during report read", db.FindingConfirmed, db.FindingDuplicate, true, false},
		{"ignored during report read", db.FindingConfirmed, db.FindingIgnored, true, false},
		{"reopened during report read", db.FindingFalsePositive, db.FindingConfirmed, true, true},
		{"missing row keeps node triage", db.FindingFalsePositive, "", false, false},
		{"missing row keeps included node", db.FindingConfirmed, "", false, true},
		{"empty row status keeps node triage", db.FindingFalsePositive, "", true, false},
		{"blank row status keeps node triage", db.FindingIgnored, " \t", true, false},
		{"legacy node without status uses row", "", db.FindingFalsePositive, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := json.Marshal(map[string]string{
				"name": "operator-triaged-finding", "severity": "high", "status": tc.nodeStatus,
			})
			if err != nil {
				t.Fatal(err)
			}
			quality := map[int64]db.FindingQuality{}
			if tc.hasRow {
				quality[1] = db.FindingQuality{FindingMeta: db.FindingMeta{ID: 41, Status: tc.rowStatus}}
			}
			md := Markdown(Input{Title: "operator triage", Findings: []*db.Node{{ID: 1, Payload: payload}}, Quality: quality})
			count := 0
			if tc.wantIncluded {
				count = 1
			}
			if !strings.Contains(md, "Confirmed findings: **"+strconv.Itoa(count)+"**") {
				t.Errorf("report count ignored the available triage status:\n%s", md)
			}
			if included := strings.Contains(md, "operator-triaged-finding"); included != tc.wantIncluded {
				t.Errorf("finding included = %t, want %t", included, tc.wantIncluded)
			}
		})
	}
}
