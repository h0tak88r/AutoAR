package api

import (
	"fmt"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// mcpFindingsView is what list_findings has besides the list: the groups of the Findings
// page, and its findings that somebody shares.
func mcpFindingsView(role, view, by string, f db.FindingFilter) map[string]any {
	switch view {
	case "groups":
		groups, total, err := db.ListFindingGroups(f, firstNonEmptyStr(by, "program"))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("%d group(s) (total %d):\n%s", len(groups), total, mcpJSON(groups)))
	case "shared":
		out, err := mcpPage(role, apiListCollabFindings, mcpPageCall{})
		if err != nil {
			return mcpErr(err)
		}
		// Findings are shown without amounts, so these two are always 0 and read as "never paid".
		people, _ := out["people"].([]any)
		for _, p := range people {
			if m, ok := p.(map[string]any); ok {
				delete(m, "paid")
				delete(m, "earned")
			}
		}
		rows, _ := out["findings"].([]any)
		from, to, next := mcpPart(len(rows), f.Offset, min(f.Limit, 200))
		answer := map[string]any{"total": len(rows), "people": people, "findings": rows[from:to]}
		if next > 0 {
			answer["next_offset"] = next
		}
		return mcpAnswer(role, answer)
	}
	return mcpErr(fmt.Errorf("view must be list, groups or shared"))
}
