package db

// PoC-gated severity. Operationalizes the evidence-honesty rule: a finding may
// not be labeled High/Critical, nor moved to a reportable status, unless it
// carries proof a triager could replay (captured traffic, free-text evidence,
// or an operator-saved PoC link). Enforced in the finding edit/transition paths
// (UpdateFindingFields, UpdateFindingStatus) and by the create handlers, so a
// theoretical "critical" with no PoC is refused with a clear reason.

import (
	"errors"
	"fmt"
	"strings"
)

// ErrPoCRequired is returned (wrapped, with a human reason) when a finding would
// be labeled High/Critical, or marked reportable, without any proof attached.
var ErrPoCRequired = errors.New("PoC required")

// pocGatedStatuses are the "this is a real, filable bug" states a finding may
// not enter without evidence: the reportable-but-not-yet-filed set. submitted
// and resolved are already filed (not re-gated); discovered / rejected / dup /
// wontfix / fixed make no reportable claim.
var pocGatedStatuses = map[string]bool{"validated": true, "approved": true}

// FindingHasPoC reports whether a finding carries proof: captured traffic or
// free-text evidence, or an operator-saved PoC link.
func FindingHasPoC(evidence, pocRef string) bool {
	return strings.TrimSpace(evidence) != "" || strings.TrimSpace(pocRef) != ""
}

// SeverityIsHighOrCritical reports whether a severity label is high or critical.
func SeverityIsHighOrCritical(severity string) bool {
	s := strings.ToLower(strings.TrimSpace(severity))
	return s == "high" || s == "critical"
}

// CheckPoCGate enforces the PoC-gated-severity rule for a finding that would end
// up at the given severity / status / evidence / pocRef. It returns nil when the
// finding carries a PoC, when the severity is below high, and the status is not
// a reportable one; otherwise it returns ErrPoCRequired wrapped with the reason
// that blocked it, so the caller can surface it verbatim.
func CheckPoCGate(severity, status, evidence, pocRef string) error {
	if FindingHasPoC(evidence, pocRef) {
		return nil
	}
	high := SeverityIsHighOrCritical(severity)
	reportable := pocGatedStatuses[strings.TrimSpace(status)]
	if !high && !reportable {
		return nil
	}
	var reason string
	switch {
	case high && reportable:
		reason = fmt.Sprintf("%s severity and reportable status %q", strings.ToLower(strings.TrimSpace(severity)), strings.TrimSpace(status))
	case high:
		reason = fmt.Sprintf("%s severity", strings.ToLower(strings.TrimSpace(severity)))
	default:
		reason = fmt.Sprintf("reportable status %q", strings.TrimSpace(status))
	}
	return fmt.Errorf("%w: cannot set %s without a PoC — attach captured traffic (request/response/curl) or a PoC reference first (no theoretical impact)", ErrPoCRequired, reason)
}
