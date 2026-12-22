package agent

// covered reports whether a finding already registered makes a new one of this
// severity superfluous. In AutoAR mode the report writer compares the two when
// the new one is rated higher, or when the old one is not proven.
func (t *ToolSet) covered(findingID int64, severity string) bool {
	return !HuntingRulesOn() || t.ts.CoversFinding(findingID, severity)
}
