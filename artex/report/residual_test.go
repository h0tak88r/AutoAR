package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestReportNamesWhatWasNotTested(t *testing.T) {
	cell := func(i int, why string) db.ResidualCell {
		return db.ResidualCell{Disposition: why, FrontierCell: db.FrontierCell{Surface: fmt.Sprintf("https://a.test/r%03d", i), RiskArea: "injection", State: db.FrontierStateUntested}}
	}
	r := &db.CoverageResidual{Finished: true, Epoch: 4, Late: 2, Counts: map[string]int{db.DispositionBlockedMissingAuth: 1, db.DispositionUntestedAtFinish: 2},
		Cells: []db.ResidualCell{cell(1, db.DispositionBlockedMissingAuth), cell(2, db.DispositionUntestedAtFinish), cell(3, db.DispositionUntestedAtFinish)}}
	md := Markdown(Input{Title: "t", Residual: r})
	for _, want := range []string{"## Untested surface", "**blocked_missing_auth**: 1 ", "**untested_at_finish**: 2 (not tested; not clean)", "epoch 4 was frozen: 2",
		"- blocked_missing_auth: ", "https://a.test/r001", "- untested_at_finish: ", "https://a.test/r003"} {
		if !strings.Contains(md, want) {
			t.Errorf("no %q in\n%s", want, md)
		}
	}
	if strings.Contains(md, "so far") || strings.Contains(md, "not complete") {
		t.Error("the task has ended and nothing was omitted")
	}

	r.Finished, r.Late, r.Omitted, r.Cells = false, 0, true, nil
	total := reportMaxGaps + 3
	r.Counts = map[string]int{db.DispositionUntestedAtFinish: total}
	for i := range total {
		r.Cells = append(r.Cells, cell(i, db.DispositionUntestedAtFinish))
	}
	md = Markdown(Input{Title: "t", Residual: r})
	if !strings.Contains(md, "open so far") || !strings.Contains(md, "not complete") || strings.Contains(md, "see the coverage API") || strings.Contains(md, "was frozen") || strings.Count(md, "https://a.test/r") != total || !strings.Contains(md, fmt.Sprintf("https://a.test/r%03d", total-1)) {
		t.Error(md)
	}
	for _, none := range []*db.CoverageResidual{nil, {Finished: true}} {
		if strings.Contains(Markdown(Input{Title: "t", Residual: none}), "Untested surface") {
			t.Error("nothing is left, so there is no section")
		}
	}
}
