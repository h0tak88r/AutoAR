package agent

import (
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// emptyFinding answers a report_finding call that came without its fields. A model that
// writes its call as text leaves an empty one behind, and a raw tool is not checked against
// its schema. ResolveFindingName had its turn already: with no name, there was nothing in
// the class and the summary either. Tests of the original report one without a severity, so
// this is on only behind AutoAR (FitCalls).
func emptyFinding(name, severity string) (answer actool.Result, empty bool) {
	if !callsFitted.Load() || name != "" && strings.TrimSpace(severity) != "" {
		return actool.Result{}, false
	}
	return actool.Errorf("report_finding needs vulnclass, name, severity and summary: nothing was recorded. Send the finding again with every field inside the call."), true
}
