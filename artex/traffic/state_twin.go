package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	stDefaultLimit           = 30
	stMaxLimit               = 100
	stScanLimit              = 2000
	stBodyReadCap            = 128 << 10 // 128 KiB per request/response body
	stMaxTrackedObjects      = 2000
	stMaxTransitionsPerObj   = 32
	stMaxStateFieldsPerSnap  = 24
	stMaxListItems           = 20
	stMaxObjectsInReport     = 30
	stMaxCandidateFields     = 16
	stMaxStateTokenLen       = 32
	stMaxSchemaKeyLen        = 64
	stDefaultRaceConcurrency = 8
	stMaxProbeRelatedIDs     = 4
	stMaxProbeSessionJars    = 8
	stMaxPassiveSignals      = 8
)

// StateTwinOptions configures Traffic.StateTwin.
type StateTwinOptions struct {
	Host    string
	Limit   int
	TaskIDs []int64
}

// StateTwinTransition records one observed state snapshot or transition on a
// tracked resource object. Actors are opaque fingerprints and state values are
// strictly filtered short safe scalars/enums (never secrets or PII).
type StateTwinTransition struct {
	Actor      string            `json:"actor"`
	Method     string            `json:"method"`
	Route      string            `json:"route"`
	StatusCode int               `json:"status_code"`
	FromState  map[string]string `json:"from_state,omitempty"`
	ToState    map[string]string `json:"to_state,omitempty"`
	ExchangeID string            `json:"exchange_id"`
}

// StateTwinObject summarizes the reconstructed stateful lifecycle of one
// tracked (route_pattern, object_id) resource instance.
type StateTwinObject struct {
	RoutePattern         string                `json:"route_pattern"`
	ObjectID             string                `json:"object_id"`
	IDField              string                `json:"id_field,omitempty"`
	CreatorActor         string                `json:"creator_actor,omitempty"`
	Actors               []string              `json:"actors,omitempty"`
	CurrentState         map[string]string     `json:"current_state,omitempty"`
	TransitionCount      int                   `json:"transition_count"`
	TransitionsTruncated bool                  `json:"transitions_truncated,omitempty"`
	Transitions          []StateTwinTransition `json:"transitions"`
}

// StateTwinSessionJar exposes non-secret live SessionVault metadata matching
// hosts observed in the scoped task's recorded traffic.
type StateTwinSessionJar struct {
	Label        string   `json:"label"`
	Jar          string   `json:"jar"`
	Sites        []string `json:"sites,omitempty"`
	CookieCount  int      `json:"cookie_count"`
	TokenHeaders []string `json:"token_headers,omitempty"`
}

// StateTwinSuggestedProbe is a deterministic, secret-free, ready-to-execute
// follow-up probe specification for auto-chaining a StateTwinCandidate into
// AuthMatrix, RaceHTTP, or RawHTTP. It never carries raw cookies, Bearer/JWT
// tokens, passwords, secrets, or PII.
type StateTwinSuggestedProbe struct {
	Tool            string   `json:"tool"`                       // AuthMatrix | RaceHTTP | RawHTTP
	ExchangeID      string   `json:"exchange_id"`                // captured exchange ID to replay/probe
	RelatedIDs      []string `json:"related_ids,omitempty"`      // companion exchange IDs (e.g. creator vs mutator)
	SessionJars     []string `json:"session_jars,omitempty"`     // host-matched live SessionVault jar names (never raw cookies/tokens)
	Concurrency     int      `json:"concurrency,omitempty"`      // bounded concurrency for RaceHTTP (e.g. 8)
	CandidateFields []string `json:"candidate_fields,omitempty"` // privileged/immutable field names for mass_assignment_candidate
	Route           string   `json:"route,omitempty"`
	Objective       string   `json:"objective"` // concise deterministic verification goal
}

// StateTwinCandidate is one deterministic business-logic invariant lead.
// Candidates are verification leads, never confirmed findings.
type StateTwinCandidate struct {
	Kind            string                   `json:"kind"` // workflow_step_skip | race_window_candidate | mass_assignment_candidate | cross_actor_state_mutation
	Subtype         string                   `json:"subtype,omitempty"`
	Severity        string                   `json:"severity"` // high | medium | low
	RoutePattern    string                   `json:"route_pattern"`
	Route           string                   `json:"route"`
	ObjectID        string                   `json:"object_id,omitempty"`
	SampleID        string                   `json:"sample_id"`
	RelatedIDs      []string                 `json:"related_ids,omitempty"`
	Actors          []string                 `json:"actors,omitempty"`
	SessionJars     []string                 `json:"session_jars,omitempty"`
	Fields          []string                 `json:"fields,omitempty"`
	FromState       string                   `json:"from_state,omitempty"`
	ToState         string                   `json:"to_state,omitempty"`
	Delta           string                   `json:"delta,omitempty"`
	Detail          string                   `json:"detail"`
	RecommendedTool string                   `json:"recommended_tool,omitempty"`
	NextStep        string                   `json:"next_step"`
	SuggestedProbe  *StateTwinSuggestedProbe `json:"suggested_probe,omitempty"`
}

// StateTwinReport is the bounded, deterministic, read-only output of
// Traffic.StateTwin.
type StateTwinReport struct {
	Host             string                `json:"host"`
	Scanned          int                   `json:"scanned"`
	ScanTruncated    bool                  `json:"scan_truncated,omitempty"`
	ObservedActors   []string              `json:"observed_actors,omitempty"`
	LiveSessionJars  []StateTwinSessionJar `json:"live_session_jars,omitempty"`
	TrackedObjects   int                   `json:"tracked_objects"`
	ObjectsTruncated bool                  `json:"objects_truncated,omitempty"`
	Objects          []StateTwinObject     `json:"objects,omitempty"`
	CandidateCount   int                   `json:"candidate_count"`
	Truncated        bool                  `json:"truncated,omitempty"`
	Candidates       []StateTwinCandidate  `json:"candidates"`
}

var (
	stSafeEnumRe      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
	stSafeSchemaKeyRe = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	stNumericScalarRe = regexp.MustCompile(`^-?[0-9]+(?:\.[0-9]+)?$`)
	stFormKeyRe       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,63}$`)
	stHexOnlyRe       = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	stCamelBoundary   = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	stShortPrefixedRe = regexp.MustCompile(`^[a-zA-Z]{2,12}[_-][0-9a-zA-Z]{1,36}$`)
	stVersionSuffixRe = regexp.MustCompile(`^[vV][0-9]+$`)
)

// stSecretIDPrefixes blocks credential-like prefixed tokens from being tracked
// as object IDs or surfaced as state tokens.
var stSecretIDPrefixes = []string{
	"sk_", "pk_", "rk_", "tok_", "token_", "key_", "api_", "apikey_",
	"sec_", "secret_", "auth_", "sess_", "session_", "jwt_", "pwd_",
	"pass_", "csrf_", "xsrf_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
	"glpat_", "xoxb_", "xoxp_", "xoxa_", "xoxs_", "akia_", "asia_",
}

// stStateKeys lists normalized state-bearing field names tracked per object.
var stStateKeys = map[string]bool{
	// Lifecycle / workflow
	"status": true, "state": true, "stage": true, "step": true, "phase": true,
	"workflow_state": true, "workflow_status": true, "order_status": true,
	"payment_status": true, "approval_status": true, "fulfillment_status": true,
	"verification_status": true, "onboarding_step": true, "checkout_step": true,
	"approved": true, "is_approved": true, "verified": true, "email_verified": true,
	"is_verified": true, "active": true, "is_active": true, "enabled": true,
	"is_enabled": true, "confirmed": true, "is_confirmed": true, "paid": true,
	"is_paid": true, "completed": true, "is_completed": true, "shipped": true,
	"finalized": true, "locked": true, "published": true, "redeemed": true,
	"used": true, "claimed": true, "refunded": true, "cancelled": true, "canceled": true,
	// Privilege / entitlement
	"role": true, "roles": true, "is_admin": true, "admin": true, "is_staff": true,
	"staff": true, "is_superuser": true, "superuser": true, "permissions": true,
	"scopes": true, "tier": true, "plan": true, "plan_tier": true, "subscription": true,
	"level": true, "privilege": true, "privileges": true, "entitlement": true,
	// Scarcity / balance / financial / quota
	"balance": true, "credits": true, "credit": true, "points": true, "coins": true,
	"amount": true, "total": true, "subtotal": true, "price": true, "discount": true,
	"quantity": true, "qty": true, "stock": true, "inventory": true, "remaining": true,
	"quota": true, "limit": true, "usage": true, "uses": true, "count": true,
	"votes": true, "vote_count": true, "redeem_count": true, "redemptions": true,
	"invites_left": true, "seats": true, "available": true,
	// Ownership / tenant binding
	"owner_id": true, "user_id": true, "account_id": true, "tenant_id": true,
	"org_id": true, "organization_id": true, "company_id": true, "workspace_id": true,
	"team_id": true, "created_by": true, "assigned_to": true,
}

var stOwnershipKeys = map[string]bool{
	"owner_id": true, "user_id": true, "account_id": true, "tenant_id": true,
	"org_id": true, "organization_id": true, "company_id": true,
	"workspace_id": true, "team_id": true, "created_by": true, "assigned_to": true,
}

var stArrayStateKeys = map[string]bool{
	"roles": true, "permissions": true, "scopes": true, "privileges": true,
}

var stWorkflowKeys = map[string]bool{
	"status": true, "state": true, "stage": true, "step": true, "phase": true,
	"workflow_state": true, "workflow_status": true, "order_status": true,
	"payment_status": true, "approval_status": true, "fulfillment_status": true,
	"verification_status": true, "onboarding_step": true, "checkout_step": true,
	"approved": true, "is_approved": true, "verified": true, "email_verified": true,
	"is_verified": true, "active": true, "is_active": true, "confirmed": true,
	"is_confirmed": true, "paid": true, "is_paid": true, "completed": true,
	"is_completed": true, "shipped": true, "finalized": true, "refunded": true,
	"role": true, "is_admin": true, "admin": true,
}

var stStepActionSegments = map[string]bool{
	"approve": true, "confirm": true, "complete": true, "verify": true,
	"finalize": true, "ship": true, "capture": true, "settle": true,
	"activate": true, "elevate": true, "fulfill": true, "publish": true,
	"refund": true, "promote": true, "pay": true, "checkout": true,
	"accept": true, "release": true, "unlock": true, "grant": true,
}

var stActionPathSegments = map[string]bool{
	"approve": true, "confirm": true, "complete": true, "verify": true,
	"finalize": true, "ship": true, "capture": true, "settle": true,
	"activate": true, "elevate": true, "fulfill": true, "publish": true,
	"refund": true, "promote": true, "pay": true, "checkout": true,
	"accept": true, "release": true, "unlock": true, "grant": true,
	"cancel": true, "redeem": true, "claim": true, "submit": true,
	"close": true, "reopen": true, "transfer": true, "withdraw": true,
	"apply": true, "status": true, "state": true, "transition": true,
	"vote": true, "invite": true, "use": true, "deposit": true,
}

var stLifecycleStageMap = map[string]int{
	// Stage 0: initial / draft
	"draft": 0, "new": 0, "created": 0, "init": 0, "initialized": 0,
	"open": 0, "unverified": 0, "inactive": 0, "cart": 0, "started": 0,
	"step_1": 0, "stage_1": 0, "phase_1": 0, "unpaid": 0, "unused": 0,
	// Stage 1: intermediate / pending review / processing
	"pending": 1, "submitted": 1, "queued": 1, "processing": 1,
	"in_progress": 1, "in_review": 1, "review": 1, "pending_approval": 1,
	"pending_payment": 1, "awaiting_payment": 1, "awaiting_approval": 1,
	"authorized": 1, "checkout": 1, "step_2": 1, "stage_2": 1, "phase_2": 1,
	// Stage 2: paid / approved / verified / active
	"paid": 2, "approved": 2, "verified": 2, "confirmed": 2, "active": 2,
	"accepted": 2, "settled": 2, "captured": 2, "enabled": 2, "published": 2,
	"step_3": 2, "stage_3": 2, "phase_3": 2,
	// Stage 3: terminal / fulfilled / privileged
	"shipped": 3, "delivered": 3, "completed": 3, "complete": 3,
	"fulfilled": 3, "finalized": 3, "closed": 3, "refunded": 3,
	"done": 3, "admin": 3, "superuser": 3, "owner": 3, "redeemed": 3,
	"step_4": 3, "stage_4": 3, "phase_4": 3,
}

var stTerminalStates = map[string]bool{
	"paid": true, "approved": true, "verified": true, "shipped": true,
	"completed": true, "complete": true, "confirmed": true, "refunded": true,
	"finalized": true, "fulfilled": true, "delivered": true, "admin": true,
	"superuser": true, "active": true, "settled": true, "captured": true,
}

var stBoolTerminalKeys = map[string]bool{
	"approved": true, "is_approved": true, "verified": true,
	"email_verified": true, "is_verified": true, "confirmed": true,
	"is_confirmed": true, "paid": true, "is_paid": true, "completed": true,
	"is_completed": true, "shipped": true, "finalized": true,
	"refunded": true, "is_admin": true, "admin": true, "active": true, "is_active": true,
}

var stRaceRouteKeywords = []string{
	"coupon", "voucher", "promo", "discount", "redeem", "redemption",
	"credit", "balance", "wallet", "transfer", "withdraw", "payout",
	"deposit", "refund", "claim", "reward", "bonus", "vote", "poll",
	"upvote", "invite", "referral", "quota", "limit", "stock",
	"inventory", "reserve", "checkout", "purchase", "buy", "bid",
	"seat", "ticket", "mint", "gift", "points", "coins",
}

var stRaceFieldKeys = map[string]bool{
	"balance": true, "credits": true, "credit": true, "points": true, "coins": true,
	"amount": true, "total": true, "quantity": true, "qty": true, "stock": true,
	"inventory": true, "remaining": true, "quota": true, "limit": true,
	"redeemed": true, "used": true, "usage": true, "uses": true, "count": true,
	"votes": true, "vote_count": true, "redeem_count": true, "redemptions": true,
	"claimed": true, "refunded": true, "discount": true, "invites_left": true,
	"seats": true, "available": true,
}

var stMassAssignPrivilegedFields = map[string]bool{
	"role": true, "roles": true, "is_admin": true, "admin": true,
	"is_staff": true, "staff": true, "is_superuser": true, "superuser": true,
	"permissions": true, "scopes": true, "tier": true, "plan": true,
	"plan_tier": true, "subscription": true, "verified": true,
	"email_verified": true, "is_verified": true, "approved": true,
	"is_approved": true, "status": true, "state": true, "balance": true,
	"credits": true, "credit": true, "discount": true, "price": true,
	"owner_id": true, "user_id": true, "account_id": true, "tenant_id": true,
	"org_id": true, "organization_id": true, "company_id": true,
	"workspace_id": true, "privilege": true, "privileges": true,
}

var stMassAssignHighSeverityFields = map[string]bool{
	"role": true, "roles": true, "is_admin": true, "admin": true,
	"is_staff": true, "staff": true, "is_superuser": true, "superuser": true,
	"permissions": true, "scopes": true, "balance": true, "credits": true,
	"credit": true, "discount": true, "price": true, "owner_id": true,
	"user_id": true, "account_id": true, "tenant_id": true, "org_id": true,
	"organization_id": true, "company_id": true, "verified": true,
	"email_verified": true, "is_verified": true, "approved": true, "is_approved": true,
}

func stNormalizeKey(k string) string {
	k = strings.TrimSpace(k)
	if idx := strings.LastIndexByte(k, '.'); idx >= 0 {
		k = k[idx+1:]
	}
	// Strip bracket notation like user[role] -> role.
	if i := strings.LastIndexByte(k, '['); i >= 0 && strings.HasSuffix(k, "]") {
		k = k[i+1 : len(k)-1]
	}
	k = stCamelBoundary.ReplaceAllString(k, "${1}_${2}")
	k = strings.ReplaceAll(k, "-", "_")
	return strings.ToLower(strings.TrimSpace(k))
}

func stIsSecretPrefixedID(val string) bool {
	lv := strings.ToLower(strings.TrimSpace(val))
	for _, pfx := range stSecretIDPrefixes {
		if strings.HasPrefix(lv, pfx) {
			return true
		}
	}
	return false
}

var stNonObjectIDPrefixes = map[string]bool{
	"api": true, "ver": true, "version": true, "step": true, "stage": true,
	"phase": true, "tier": true, "level": true, "utf": true, "iso": true,
	"sha": true, "md": true, "tls": true, "ssl": true, "http": true,
	"oauth": true, "rc": true, "beta": true, "alpha": true,
}

func stClassifyObjectID(raw string, fromIDKey bool, vault *SessionVault) (string, string, bool) {
	val, kind, ok := pcClassifyIDValue(raw, fromIDKey)
	if !ok && fromIDKey {
		trimmed := strings.TrimSpace(raw)
		if len(trimmed) > 0 && len(trimmed) <= 64 && !strings.ContainsAny(trimmed, " \t\r\n.") &&
			stShortPrefixedRe.MatchString(trimmed) && strings.ContainsAny(trimmed, "0123456789") {
			sep := strings.IndexAny(trimmed, "_-")
			pfx := strings.ToLower(trimmed[:sep])
			sfx := trimmed[sep+1:]
			if !stNonObjectIDPrefixes[pfx] && !stVersionSuffixRe.MatchString(sfx) {
				val, kind, ok = trimmed, "prefixed", true
			}
		}
	}
	if !ok {
		return "", "", false
	}
	if stIsSecretPrefixedID(val) {
		return "", "", false
	}
	if strings.HasPrefix(strings.ToLower(val), "eyj") {
		return "", "", false
	}
	if redactSignalText(val) != val {
		return "", "", false
	}
	if vault != nil && string(vault.RedactBytes([]byte(val))) != val {
		return "", "", false
	}
	return val, kind, true
}

func stShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := range len(s) {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func stLooksHighEntropyToken(s string) bool {
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return false
	}
	ls := strings.ToLower(s)
	if _, known := stLifecycleStageMap[ls]; known {
		return false
	}
	if strings.HasPrefix(ls, "eyj") || stIsSecretPrefixedID(ls) {
		return true
	}
	if strings.Count(s, ".") >= 2 {
		return true
	}
	if len(s) >= 16 && stHexOnlyRe.MatchString(s) && strings.ContainsAny(s, "0123456789") && strings.ContainsAny(ls, "abcdef") {
		return true
	}
	var hasUpper, hasLower, hasDigit, hasSep bool
	var caseTransitions int
	prevCase := 0 // 1=upper, 2=lower
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
			if prevCase == 2 {
				caseTransitions++
			}
			prevCase = 1
		case c >= 'a' && c <= 'z':
			hasLower = true
			if prevCase == 1 {
				caseTransitions++
			}
			prevCase = 2
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '_' || c == '-' || c == '.':
			hasSep = true
			prevCase = 0
		}
	}
	if len(s) >= 12 && !hasSep && hasUpper && hasLower && hasDigit {
		return true
	}
	if len(s) >= 16 && hasUpper && hasLower && hasDigit {
		return true
	}
	if len(s) >= 16 && hasDigit && !hasSep && stShannonEntropy(s) >= 3.5 {
		return true
	}
	if len(s) >= 16 && hasUpper && hasLower {
		ent := stShannonEntropy(s)
		if (caseTransitions >= 6 && ent >= 3.7) || (len(s) >= 20 && !hasSep && ent >= 3.8) {
			return true
		}
	}
	return false
}

// stSanitizeStateScalar validates and converts a raw JSON/form scalar value into
// a safe state token strictly matching ^[A-Za-z0-9_.-]{1,32}$ while rejecting
// secrets, JWTs, URLs, emails, long strings, base64 blobs, and high-entropy tokens.
func stSanitizeStateScalar(normKey string, raw any, vault *SessionVault) (string, bool) {
	if pcIsSecretKey(normKey) {
		return "", false
	}
	switch v := raw.(type) {
	case bool:
		if v {
			return "true", true
		}
		return "false", true
	case json.Number:
		s := strings.TrimSpace(v.String())
		if s == "" || len(s) > 24 || !stNumericScalarRe.MatchString(s) {
			return "", false
		}
		if _, ok := new(big.Rat).SetString(s); !ok {
			return "", false
		}
		if vault != nil && string(vault.RedactBytes([]byte(s))) != s {
			return "", false
		}
		if redactSignalText(s) != s {
			return "", false
		}
		return s, true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", false
		}
		s := strconv.FormatFloat(v, 'f', -1, 64)
		if len(s) > 24 || !stNumericScalarRe.MatchString(s) {
			return "", false
		}
		if vault != nil && string(vault.RedactBytes([]byte(s))) != s {
			return "", false
		}
		if redactSignalText(s) != s {
			return "", false
		}
		return s, true
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return "", false
		}
		if vault != nil && string(vault.RedactBytes([]byte(s))) != s {
			return "", false
		}
		if redactSignalText(s) != s {
			return "", false
		}
		// Hash UUID ownership identifiers so they stay <= 32 chars and safe.
		if stOwnershipKeys[normKey] && (pcUUIDRe.MatchString(s) || pcHexIDRe.MatchString(s)) {
			return "uuid_" + shortHash(strings.ToLower(s)), true
		}
		if len(s) > stMaxStateTokenLen || !stSafeEnumRe.MatchString(s) {
			return "", false
		}
		if stLooksHighEntropyToken(s) {
			return "", false
		}
		return s, true
	case []any:
		if !stArrayStateKeys[normKey] || len(v) == 0 {
			return "", false
		}
		var parts []string
		seen := map[string]bool{}
		for i := 0; i < len(v) && len(parts) < 4; i++ {
			strVal, ok := v[i].(string)
			if !ok {
				continue
			}
			clean, ok := stSanitizeStateScalar(normKey, strVal, vault)
			if !ok || seen[clean] {
				continue
			}
			seen[clean] = true
			parts = append(parts, clean)
		}
		if len(parts) == 0 {
			return "", false
		}
		slices.Sort(parts)
		joined := strings.Join(parts, ".")
		if len(joined) > stMaxStateTokenLen || !stSafeEnumRe.MatchString(joined) {
			return parts[0], true
		}
		return joined, true
	default:
		return "", false
	}
}

func stMutates(method string) bool {
	switch canonicalMethod(method) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

// stSanitizePathSegment privacy-filters a non-ID fallback path segment so
// dotted JWTs, emails, live SessionVault secrets, secret-prefixed tokens, or
// high-entropy segments never appear raw in Route or RoutePattern.
func stSanitizePathSegment(seg string, vault *SessionVault) string {
	unesc := seg
	if dec, err := url.PathUnescape(seg); err == nil {
		unesc = dec
	}
	if len(seg) > stMaxStateTokenLen || len(unesc) > stMaxStateTokenLen {
		return "{redacted}"
	}
	if vault != nil && (string(vault.RedactBytes([]byte(seg))) != seg || string(vault.RedactBytes([]byte(unesc))) != unesc) {
		return "{redacted}"
	}
	if redactSignalText(seg) != seg || redactSignalText(unesc) != unesc {
		return "{redacted}"
	}
	if !stSafeEnumRe.MatchString(seg) || !stSafeEnumRe.MatchString(unesc) {
		return "{redacted}"
	}
	if strings.Contains(unesc, "@") || len(accessJWTs(unesc)) > 0 || stLooksHighEntropyToken(unesc) {
		return "{redacted}"
	}
	return seg
}

// stSanitizeFieldSegments scrubs unsafe or target-controlled path components
// (emails, secrets, vault values, long/high-entropy keys) from IDField values.
func stSanitizeFieldSegments(prefix string, segs []string, vault *SessionVault) string {
	if len(segs) == 0 {
		return ""
	}
	if len(segs) > 6 {
		segs = segs[:6]
	}
	clean := make([]string, 0, len(segs))
	for _, seg := range segs {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		unsafe := pcIsSecretKey(seg) ||
			len(seg) > stMaxStateTokenLen ||
			!stSafeEnumRe.MatchString(seg) ||
			strings.Contains(seg, "@") ||
			len(accessJWTs(seg)) > 0 ||
			stLooksHighEntropyToken(seg) ||
			redactSignalText(seg) != seg ||
			(vault != nil && string(vault.RedactBytes([]byte(seg))) != seg)
		if unsafe {
			clean = append(clean, "[redacted]")
		} else {
			clean = append(clean, seg)
		}
	}
	if len(clean) == 0 {
		return prefix + "[redacted]"
	}
	out := prefix + strings.Join(clean, ".")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// stCanonicalOrigin extracts scheme://host[:port] for scoping object and route
// family correlation so subdomains or ports never collide.
func stCanonicalOrigin(rawURL, fallbackHost string) string {
	if orig := AccessOrigin(rawURL); orig != "" {
		return orig
	}
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
		if scheme == "" {
			scheme = "https"
		}
		return scheme + "://" + strings.ToLower(strings.TrimSpace(u.Host))
	}
	if h := strings.ToLower(strings.TrimSpace(fallbackHost)); h != "" {
		return "https://" + h
	}
	return ""
}

// stParseRouteAndPathID normalizes a URL path into (routeTemplate, routePattern,
// concreteParentPath, pathObjectID, stepAction). Any path segment that classifies
// as an object ID (UUID, hex, numeric, or prefixed ID) is collapsed to {id} in
// routeTemplate/routePattern, while concreteParentPath preserves parent resource
// IDs so sibling tenant/parent sub-resources stay isolated. Non-ID fallback
// segments are privacy-filtered to prevent JWT/secret/PII leakage into routes.
func stParseRouteAndPathID(rawURL, storedTmpl string, vault *SessionVault) (routeTmpl, routePattern, parentPath, pathObjID, stepAction string) {
	var rawPath string
	if u, err := url.Parse(rawURL); err == nil {
		rawPath = u.EscapedPath()
	}
	if rawPath == "" {
		rawPath = strings.TrimSpace(storedTmpl)
	}
	if rawPath == "" {
		rawPath = "/"
	}
	rawSegs := strings.Split(strings.Trim(rawPath, "/"), "/")
	cleanedSegs := make([]string, 0, len(rawSegs))
	for _, seg := range rawSegs {
		if seg != "" {
			cleanedSegs = append(cleanedSegs, seg)
		}
	}
	if len(cleanedSegs) == 0 {
		return "/", "/", "/", "", ""
	}
	normSegs := make([]string, 0, len(cleanedSegs))
	concreteSegs := make([]string, 0, len(cleanedSegs))
	lastSegLower := strings.ToLower(cleanedSegs[len(cleanedSegs)-1])
	for i, seg := range cleanedSegs {
		if seg == "{id}" || seg == "{uuid}" || seg == "{hex}" || seg == "{token}" {
			normSegs = append(normSegs, "{id}")
			concreteSegs = append(concreteSegs, "{id}")
			continue
		}
		if val, _, ok := stClassifyObjectID(seg, true, vault); ok {
			isLeafID := i == len(cleanedSegs)-1 || (i == len(cleanedSegs)-2 && stActionPathSegments[lastSegLower])
			if isLeafID {
				pathObjID = val
			}
			normSegs = append(normSegs, "{id}")
			concreteSegs = append(concreteSegs, val)
			continue
		}
		// Fallback to db.TemplatePath for long high-entropy segments.
		if templated := db.TemplatePath("/" + seg); templated != "/"+seg {
			normSegs = append(normSegs, "{id}")
			concreteSegs = append(concreteSegs, "{id}")
			continue
		}
		safeSeg := stSanitizePathSegment(seg, vault)
		normSegs = append(normSegs, safeSeg)
		concreteSegs = append(concreteSegs, safeSeg)
	}
	routeTmpl = "/" + strings.Join(normSegs, "/")
	last := strings.ToLower(normSegs[len(normSegs)-1])
	if stStepActionSegments[last] {
		stepAction = last
	}
	patLen := len(normSegs)
	if patLen >= 2 && normSegs[patLen-2] == "{id}" && stActionPathSegments[last] {
		patLen -= 2
	} else if patLen >= 1 && normSegs[patLen-1] == "{id}" {
		patLen--
	}
	if patLen == 0 {
		routePattern = "/"
		parentPath = "/"
	} else {
		routePattern = "/" + strings.Join(normSegs[:patLen], "/")
		parentPath = "/" + strings.Join(concreteSegs[:patLen], "/")
	}
	return routeTmpl, routePattern, parentPath, pathObjID, stepAction
}

func stExtractFormMap(reqCT string, body []byte) (map[string]any, bool) {
	if len(body) == 0 {
		return nil, false
	}
	isFormCT := strings.Contains(strings.ToLower(reqCT), "application/x-www-form-urlencoded")
	if !isFormCT && !bytes.Contains(body, []byte("=")) {
		return nil, false
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil || len(vals) == 0 {
		return nil, false
	}
	out := make(map[string]any, len(vals))
	for k, vs := range vals {
		if !isFormCT && !stFormKeyRe.MatchString(k) {
			continue
		}
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

type stExtractedItem struct {
	objectID string
	idField  string
	state    map[string]string
}

var stPrimaryIDKeyExact = map[string]bool{
	"id": true, "uuid": true, "guid": true, "uid": true, "oid": true,
}

var stEnvelopeKeys = map[string]bool{
	"data": true, "item": true, "result": true, "payload": true,
	"resource": true, "record": true, "object": true, "entity": true,
	"order": true, "invoice": true, "user": true, "account": true,
	"wallet": true, "coupon": true, "payment": true, "payout": true,
	"ticket": true, "profile": true, "subscription": true, "document": true,
}

// stRouteNoun extracts the singularized resource noun from a routePattern
// (e.g. "/v1/orders" -> "order", "/v1/invoices" -> "invoice") for scoring
// resource-owned ID fields over foreign keys.
func stRouteNoun(routePattern string) string {
	segs := strings.Split(strings.Trim(routePattern, "/"), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		s := strings.ToLower(strings.TrimSpace(segs[i]))
		if s == "" || strings.HasPrefix(s, "{") || stActionPathSegments[s] {
			continue
		}
		if len(s) > 3 && strings.HasSuffix(s, "ies") {
			return s[:len(s)-3] + "y"
		}
		if len(s) > 2 && strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss") {
			return s[:len(s)-1]
		}
		return s
	}
	return ""
}

// stHasDirectResourceSignal reports whether m directly owns an object ID or a
// state-bearing field at its own level (not inside nested related objects).
func stHasDirectResourceSignal(m map[string]any, vault *SessionVault) bool {
	for k, child := range m {
		if pcIsSecretKey(k) {
			continue
		}
		norm := stNormalizeKey(k)
		if norm == "" || pcIsSecretKey(norm) {
			continue
		}
		if pcIsIDKey(k) && !stOwnershipKeys[norm] {
			switch c := child.(type) {
			case string:
				if _, _, ok := stClassifyObjectID(c, true, vault); ok {
					return true
				}
			case json.Number:
				if _, _, ok := stClassifyObjectID(c.String(), true, vault); ok {
					return true
				}
			}
		}
		if stStateKeys[norm] {
			if _, ok := stSanitizeStateScalar(norm, child, vault); ok {
				return true
			}
		}
	}
	return false
}

// stUnwrapResourceEnvelope unwraps wrapper envelopes such as {"data":{...}} or
// {"order":{...}} when the outer map carries no direct resource ID or state
// fields itself, keeping extraction strictly inside the owning resource boundary.
func stUnwrapResourceEnvelope(m map[string]any, vault *SessionVault) (map[string]any, []string) {
	cur := m
	var envSegs []string
	for depth := 0; depth < 2; depth++ {
		if stHasDirectResourceSignal(cur, vault) {
			return cur, envSegs
		}
		keys := slices.Sorted(maps.Keys(cur))
		var nextMap map[string]any
		var nextKey string
		mapCount := 0
		for _, k := range keys {
			if pcIsSecretKey(k) {
				continue
			}
			child, isMap := cur[k].(map[string]any)
			if !isMap {
				continue
			}
			mapCount++
			norm := stNormalizeKey(k)
			if stEnvelopeKeys[norm] && nextMap == nil {
				nextMap = child
				nextKey = k
			} else if nextMap == nil {
				nextMap = child
				nextKey = k
			}
		}
		if nextMap == nil || (mapCount > 1 && !stEnvelopeKeys[stNormalizeKey(nextKey)]) {
			return cur, envSegs
		}
		envSegs = append(envSegs, nextKey)
		cur = nextMap
	}
	return cur, envSegs
}

func stIsSafeSchemaKey(rawKey, normKey string, vault *SessionVault) bool {
	if rawKey == "" || normKey == "" || len(rawKey) > stMaxSchemaKeyLen || len(normKey) > stMaxSchemaKeyLen {
		return false
	}
	if pcIsSecretKey(rawKey) || pcIsSecretKey(normKey) {
		return false
	}
	if !stSafeSchemaKeyRe.MatchString(normKey) {
		return false
	}
	if redactSignalText(rawKey) != rawKey || redactSignalText(normKey) != normKey {
		return false
	}
	if vault != nil && (string(vault.RedactBytes([]byte(rawKey))) != rawKey || string(vault.RedactBytes([]byte(normKey))) != normKey) {
		return false
	}
	return true
}

// stExtractDirectResource extracts identity and state fields strictly from m's
// own level (after optional envelope unwrapping), preferring the owning
// resource's primary ID ("id" or "<noun>_id") over foreign keys and preventing
// nested related objects (e.g. {"customer":{"id":42,"status":"active"}}) from
// hijacking the parent resource's ID or state.
func stExtractDirectResource(m map[string]any, routePattern string, vault *SessionVault) (stExtractedItem, bool) {
	target, envSegs := stUnwrapResourceEnvelope(m, vault)
	var item stExtractedItem
	item.state = map[string]string{}
	noun := stRouteNoun(routePattern)
	bestIDRank := 99

	keys := slices.Sorted(maps.Keys(target))
	for _, k := range keys {
		if pcIsSecretKey(k) {
			continue
		}
		segSecret := false
		for _, es := range envSegs {
			if pcIsSecretKey(es) {
				segSecret = true
				break
			}
		}
		if segSecret {
			continue
		}
		norm := stNormalizeKey(k)
		if norm == "" || pcIsSecretKey(norm) {
			continue
		}
		child := target[k]
		if pcIsIDKey(k) && !stOwnershipKeys[norm] {
			var rawID string
			switch c := child.(type) {
			case string:
				rawID = c
			case json.Number:
				rawID = c.String()
			}
			if rawID != "" {
				if val, _, ok := stClassifyObjectID(rawID, true, vault); ok {
					rank := 2
					switch {
					case stPrimaryIDKeyExact[norm]:
						rank = 0
					case noun != "" && (norm == noun+"_id" || norm == noun+"id" || norm == noun):
						rank = 0
					default:
						rank = 1
					}
					if rank < bestIDRank {
						bestIDRank = rank
						item.objectID = val
						pathSegs := append(append([]string(nil), envSegs...), k)
						item.idField = stSanitizeFieldSegments("", pathSegs, vault)
					}
				}
			}
		}
		if stStateKeys[norm] && stIsSafeSchemaKey(k, norm, vault) && len(item.state) < stMaxStateFieldsPerSnap {
			if clean, ok := stSanitizeStateScalar(norm, child, vault); ok {
				if _, exists := item.state[norm]; !exists {
					item.state[norm] = clean
				}
			}
		}
	}
	if item.objectID == "" && len(item.state) == 0 {
		return stExtractedItem{}, false
	}
	return item, true
}

// stCollectResourceKeys records safe, bounded, non-secret normalized keys
// belonging to the owning resource (unwrapping response envelopes or list
// items, without bleeding unrelated nested sub-object attributes or vault/signal
// secrets into the parent schema).
func stCollectResourceKeys(parsed any, vault *SessionVault, onKey func(normKey string)) {
	if onKey == nil || parsed == nil {
		return
	}
	collectMap := func(m map[string]any) {
		target, _ := stUnwrapResourceEnvelope(m, vault)
		for _, k := range slices.Sorted(maps.Keys(target)) {
			norm := stNormalizeKey(k)
			if !stIsSafeSchemaKey(k, norm, vault) {
				continue
			}
			onKey(norm)
		}
	}
	switch root := parsed.(type) {
	case []any:
		lim := min(len(root), stMaxListItems)
		for i := range lim {
			if m, ok := root[i].(map[string]any); ok {
				collectMap(m)
			}
		}
	case map[string]any:
		if !stHasDirectResourceSignal(root, vault) {
			for _, k := range slices.Sorted(maps.Keys(root)) {
				if pcIsSecretKey(k) {
					continue
				}
				norm := stNormalizeKey(k)
				if arr, ok := root[k].([]any); ok && len(arr) > 0 && !stArrayStateKeys[norm] {
					if _, isMap := arr[0].(map[string]any); isMap {
						lim := min(len(arr), stMaxListItems)
						for i := range lim {
							if m, ok := arr[i].(map[string]any); ok {
								collectMap(m)
							}
						}
						return
					}
				}
			}
		}
		collectMap(root)
	}
}

// stResponseIsAsyncOrRejected reports whether a 2xx JSON response explicitly
// indicates asynchronous queueing or logical rejection without applying state.
func stResponseIsAsyncOrRejected(parsed any) bool {
	m, ok := parsed.(map[string]any)
	if !ok {
		return false
	}
	for k, v := range m {
		norm := stNormalizeKey(k)
		if b, isBool := v.(bool); isBool {
			switch norm {
			case "queued", "async", "deferred":
				if b {
					return true
				}
			case "ok", "success":
				if !b {
					return true
				}
			}
		}
	}
	return false
}

// stExtractObjectItems extracts one or more (objectID, state) items from a JSON
// response body within each owning resource boundary.
func stExtractObjectItems(parsed any, routePattern string, vault *SessionVault) []stExtractedItem {
	switch root := parsed.(type) {
	case []any:
		lim := min(len(root), stMaxListItems)
		var out []stExtractedItem
		for i := range lim {
			if m, ok := root[i].(map[string]any); ok {
				if it, ok := stExtractDirectResource(m, routePattern, vault); ok && it.objectID != "" {
					out = append(out, it)
				}
			}
		}
		return out
	case map[string]any:
		// Check if this is a list wrapper (e.g. {"orders":[...]} or {"data":[...]}).
		var listSlice []any
		hasTopSignal := stHasDirectResourceSignal(root, vault)
		if !hasTopSignal {
			for _, k := range slices.Sorted(maps.Keys(root)) {
				if pcIsSecretKey(k) {
					continue
				}
				norm := stNormalizeKey(k)
				if arr, ok := root[k].([]any); ok && len(arr) > 0 && listSlice == nil && !stArrayStateKeys[norm] {
					if _, isMap := arr[0].(map[string]any); isMap {
						listSlice = arr
					}
				}
			}
		}
		if listSlice != nil {
			lim := min(len(listSlice), stMaxListItems)
			var out []stExtractedItem
			for i := range lim {
				if m, ok := listSlice[i].(map[string]any); ok {
					if it, ok := stExtractDirectResource(m, routePattern, vault); ok && it.objectID != "" {
						out = append(out, it)
					}
				}
			}
			if len(out) > 0 {
				return out
			}
		}
		if it, ok := stExtractDirectResource(root, routePattern, vault); ok {
			return []stExtractedItem{it}
		}
	}
	return nil
}

type stObjectKey struct {
	origin       string
	parentPath   string
	routePattern string
	objectID     string
}

type stFamilyKey struct {
	origin       string
	routePattern string
}

type stObjectAcc struct {
	key             stObjectKey
	host            string
	idField         string
	explicitID      bool
	creatorActor    string
	creatorSampleID string
	actors          map[string]bool
	mutActors2xx    map[string]bool
	mutTriedAuth    map[string]bool
	firstMutActor   string
	firstMutSample  string
	firstObjMutID   string
	firstObjMutRte  string
	crossActorID    string
	crossActorRte   string
	crossActorWho   string
	currentState    map[string]string
	transitionCount int
	transTruncated  bool
	transitions     []StateTwinTransition
	firstTr         *StateTwinTransition
	latestTr        *StateTwinTransition
	latestMutTr     *StateTwinTransition
	observedStages  map[int]bool
	stepEndpoints   map[string]string // route -> sampleID
}

type stRouteFamilyAcc struct {
	key            stFamilyKey
	routePattern   string
	respFields     map[string]string            // normField -> sampleID
	mutReqRoutes   map[string]*stMutRouteSchema // "METHOD /tmpl" -> schema
	stepEndpoints  map[string]stStepEndpointHit // "METHOD /tmpl" -> hit
	observedStages map[int]bool
}

type stMutRouteSchema struct {
	host     string
	route    string
	method   string
	sampleID string
	fields   map[string]bool
}

type stStepEndpointHit struct {
	host       string
	route      string
	stepAction string
	sampleID   string
	objectID   string
	actor      string
	status     int
}

type stRaceHit struct {
	origin       string
	host         string
	routePattern string
	route        string
	objectID     string
	sampleID     string
	relatedID    string
	actor        string
	severity     string
	fields       []string
	delta        string
	detail       string
}

type stTaggedCandidate struct {
	origin string
	host   string
	cand   StateTwinCandidate
}

type stExchangeRow struct {
	id       string
	host     string
	method   string
	tmpl     string
	rawURL   string
	status   int
	ctype    string
	reqHead  string
	reqBody  []byte
	respHead string
	respBody []byte
}

// stParsedRow holds the compact, secret-free, body-free state-twin extraction
// of one HTTP exchange so Traffic.Signals and Traffic.TaskLeads share the exact
// same single-parse signalRow pipeline without retaining raw bodies or secrets.
type stParsedRow struct {
	id                   string
	host                 string
	method               string
	status               int
	sessGen              uint64
	actor                string
	origin               string
	routeTmpl            string
	routePattern         string
	parentPath           string
	pathObjID            string
	stepAction           string
	queryObjID           string
	queryObjField        string
	bodyObjID            string
	bodyObjField         string
	locObjID             string
	hasStructuredReqBody bool
	hasReqKeys           bool
	reqKeys              []string
	reqState             map[string]string
	respKeys             []string
	respItems            []stExtractedItem
	respAsyncOrRejected  bool
	sampleURL            string
}

func (p *stParsedRow) approxSize() int {
	if p == nil {
		return 0
	}
	n := 256 +
		len(p.id) + len(p.host) + len(p.method) + len(p.actor) +
		len(p.origin) + len(p.routeTmpl) + len(p.routePattern) + len(p.parentPath) +
		len(p.pathObjID) + len(p.stepAction) +
		len(p.queryObjID) + len(p.queryObjField) +
		len(p.bodyObjID) + len(p.bodyObjField) +
		len(p.locObjID) + len(p.sampleURL)
	for _, k := range p.reqKeys {
		n += 16 + len(k)
	}
	for _, k := range p.respKeys {
		n += 16 + len(k)
	}
	for k, v := range p.reqState {
		n += 48 + len(k) + len(v)
	}
	for _, it := range p.respItems {
		n += 64 + len(it.objectID) + len(it.idField)
		for k, v := range it.state {
			n += 48 + len(k) + len(v)
		}
	}
	return n
}

type stSampleMeta struct {
	status int
	actor  string
	url    string
}

type stAnalyzer struct {
	vault              *SessionVault
	scanned            int
	actorSet           map[string]bool
	authActorsByOrigin map[string]map[string]bool
	sampleMeta         map[string]stSampleMeta
	observedHosts      map[string]bool
	objects            map[stObjectKey]*stObjectAcc
	objectsTruncated   bool
	families           map[stFamilyKey]*stRouteFamilyAcc
	raceHits           map[string]*stRaceHit // key: origin + "|" + routePattern + "|" + route
	directJumpCands    []stTaggedCandidate
}

func newStateTwinAnalyzer(vault *SessionVault) *stAnalyzer {
	return &stAnalyzer{
		vault:              vault,
		actorSet:           map[string]bool{},
		authActorsByOrigin: map[string]map[string]bool{},
		sampleMeta:         map[string]stSampleMeta{},
		observedHosts:      map[string]bool{},
		objects:            map[stObjectKey]*stObjectAcc{},
		families:           map[stFamilyKey]*stRouteFamilyAcc{},
		raceHits:           map[string]*stRaceHit{},
	}
}

func (a *stAnalyzer) getFamily(origin, routePattern string) *stRouteFamilyAcc {
	fk := stFamilyKey{origin: origin, routePattern: routePattern}
	f, ok := a.families[fk]
	if !ok {
		f = &stRouteFamilyAcc{
			key:            fk,
			routePattern:   routePattern,
			respFields:     map[string]string{},
			mutReqRoutes:   map[string]*stMutRouteSchema{},
			stepEndpoints:  map[string]stStepEndpointHit{},
			observedStages: map[int]bool{},
		}
		a.families[fk] = f
	}
	return f
}

func (a *stAnalyzer) getObject(origin, parentPath, routePattern, objID, idField, host string, explicitID bool) *stObjectAcc {
	k := stObjectKey{origin: origin, parentPath: parentPath, routePattern: routePattern, objectID: objID}
	if o, ok := a.objects[k]; ok {
		if o.idField == "" && idField != "" {
			o.idField = idField
		}
		return o
	}
	if len(a.objects) >= stMaxTrackedObjects {
		a.objectsTruncated = true
		return nil
	}
	o := &stObjectAcc{
		key:            k,
		host:           host,
		idField:        idField,
		explicitID:     explicitID,
		actors:         map[string]bool{},
		mutActors2xx:   map[string]bool{},
		mutTriedAuth:   map[string]bool{},
		currentState:   map[string]string{},
		observedStages: map[int]bool{},
		stepEndpoints:  map[string]string{},
	}
	a.objects[k] = o
	return o
}

// StateTwin reconstructs per-object stateful lifecycles from recorded HTTP
// traffic for opts.Host (scoped to opts.TaskIDs when set) and runs four
// deterministic business-logic invariant detectors without sending any network
// requests or exposing credentials, cookies, tokens, or PII.
func (t *Traffic) StateTwin(ctx context.Context, opts StateTwinOptions) (StateTwinReport, error) {
	hostName, port, limit, err := t.reportHost(opts.Host, opts.Limit, stDefaultLimit, stMaxLimit)
	if err != nil {
		return StateTwinReport{}, err
	}
	taskIDs := positiveTaskIDs(opts.TaskIDs)
	whereSQL, whereArgs := hostTaskWhere(hostName, port, taskIDs)
	displayHost := hostName
	if port != "" {
		displayHost = net.JoinHostPort(hostName, port)
	}

	q := `SELECT e.id, lower(e.host), e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.req_head, ''), substr(b.req_body, 1, ?), COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?)
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE ` + whereSQL + ` ORDER BY e.ts ASC, e.rowid ASC LIMIT ?`
	rows, err := t.db.QueryContext(ctx, q, bodyScanArgs(stBodyReadCap, whereArgs, stScanLimit+1)...)
	if err != nil {
		return StateTwinReport{}, err
	}
	defer rows.Close()

	an := newStateTwinAnalyzer(t.Sessions())
	scanTruncated := false
	for rows.Next() {
		if an.scanned == stScanLimit {
			scanTruncated = true
			break
		}
		var r stExchangeRow
		if err := rows.Scan(&r.id, &r.host, &r.method, &r.tmpl, &r.rawURL, &r.status, &r.ctype, &r.reqHead, &r.reqBody, &r.respHead, &r.respBody); err != nil {
			return StateTwinReport{}, err
		}
		an.ingest(r)
	}
	if err := rows.Err(); err != nil {
		return StateTwinReport{}, err
	}
	report, _ := an.finish(displayHost, limit, scanTruncated)
	return report, nil
}

func stHashOpaque(prefix, s string) string {
	if s == "" {
		return ""
	}
	return prefix + strconv.FormatUint(rowHash(s), 36)
}

func stCloneMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[strings.Clone(k)] = strings.Clone(v)
	}
	return out
}

func stCloneStrings(xs []string) []string {
	if len(xs) == 0 {
		return nil
	}
	out := make([]string, len(xs))
	for i, s := range xs {
		out[i] = strings.Clone(s)
	}
	return out
}

func stParseRowData(id, rowHost, method, tmpl, rawURL string, status int, reqHead string, reqHeaders []HARHeader, reqBody []byte, respHeaders []HARHeader, decodedResp []byte, vault *SessionVault, hashIDs bool) *stParsedRow {
	method = canonicalMethod(method)
	actor := pcActorFingerprint(reqHead)
	origin := stCanonicalOrigin(rawURL, rowHost)
	routeTmpl, routePattern, parentPath, pathObjID, stepAction := stParseRouteAndPathID(rawURL, tmpl, vault)
	is2xx := status >= 200 && status < 300

	reqCT := findHeaderValue(reqHeaders, "Content-Type")
	var reqState map[string]string
	reqKeySet := map[string]bool{}
	var queryObjID, queryObjField string
	// Check query params for object IDs as fallback.
	if u, perr := url.Parse(rawURL); perr == nil {
		qvals := u.Query()
		qkeys := slices.Sorted(maps.Keys(qvals))
		for _, qk := range qkeys {
			if pcIsSecretKey(qk) {
				continue
			}
			norm := stNormalizeKey(qk)
			if queryObjID == "" && pcIsIDKey(qk) && !stOwnershipKeys[norm] {
				for _, qv := range qvals[qk] {
					if val, _, ok := stClassifyObjectID(qv, true, vault); ok {
						queryObjID = val
						if !hashIDs {
							queryObjField = stSanitizeFieldSegments("query:", []string{qk}, vault)
						}
						break
					}
				}
			}
		}
	}

	var parsedReq any
	hasStructuredReqBody := false
	if len(reqBody) > 0 {
		if p, ok := identityJSON(reqBody); ok {
			parsedReq = p
			hasStructuredReqBody = true
		} else if fm, ok := stExtractFormMap(reqCT, reqBody); ok {
			parsedReq = fm
			hasStructuredReqBody = true
		}
	}
	var bodyObjID, bodyObjField string
	hasReqKeys := false
	if parsedReq != nil {
		stCollectResourceKeys(parsedReq, vault, func(normKey string) {
			hasReqKeys = true
			if stMassAssignPrivilegedFields[normKey] {
				reqKeySet[normKey] = true
			}
		})
		if reqMap, ok := parsedReq.(map[string]any); ok {
			if item, ok := stExtractDirectResource(reqMap, routePattern, vault); ok {
				if item.objectID != "" {
					bodyObjID = item.objectID
					if !hashIDs {
						if item.idField != "" {
							bodyObjField = "body:" + item.idField
						} else {
							bodyObjField = "body:[redacted]"
						}
					}
				}
				if len(item.state) > 0 {
					reqState = item.state
				}
			}
		}
	}

	// Extract Location header ID (common on 201 Created).
	var locObjID string
	if is2xx {
		if loc := findHeaderValue(respHeaders, "Location"); loc != "" {
			if lu, lerr := url.Parse(loc); lerr == nil {
				for _, seg := range strings.Split(strings.Trim(lu.Path, "/"), "/") {
					if val, _, ok := stClassifyObjectID(seg, true, vault); ok {
						locObjID = val
					}
				}
			}
		}
	}

	var respItems []stExtractedItem
	var respKeySet map[string]bool
	respAsyncOrRejected := false
	if is2xx && len(decodedResp) > 0 {
		if parsedResp, ok := identityJSON(decodedResp); ok {
			respAsyncOrRejected = stResponseIsAsyncOrRejected(parsedResp)
			respKeySet = map[string]bool{}
			// Record non-secret privileged response keys belonging to the owning resource for mass assignment.
			stCollectResourceKeys(parsedResp, vault, func(normKey string) {
				if stMassAssignPrivilegedFields[normKey] {
					respKeySet[normKey] = true
				}
			})
			respItems = stExtractObjectItems(parsedResp, routePattern, vault)
		}
	}

	reqKeys := sortedStrings(reqKeySet)
	respKeys := sortedStrings(respKeySet)
	if hashIDs {
		// Passive signalRow storage never keeps raw object IDs, raw field names,
		// or slices backed by stored heads/URLs.
		parentPath = stHashOpaque("p_", parentPath)
		pathObjID = stHashOpaque("h_", pathObjID)
		queryObjID = stHashOpaque("h_", queryObjID)
		bodyObjID = stHashOpaque("h_", bodyObjID)
		locObjID = stHashOpaque("h_", locObjID)
		queryObjField = ""
		bodyObjField = ""
		for i := range respItems {
			respItems[i].objectID = stHashOpaque("h_", respItems[i].objectID)
			respItems[i].idField = ""
			respItems[i].state = stCloneMap(respItems[i].state)
		}
		return &stParsedRow{
			id:                   strings.Clone(id),
			host:                 strings.Clone(rowHost),
			method:               strings.Clone(method),
			status:               status,
			actor:                strings.Clone(actor),
			origin:               strings.Clone(origin),
			routeTmpl:            strings.Clone(routeTmpl),
			routePattern:         strings.Clone(routePattern),
			parentPath:           parentPath,
			pathObjID:            pathObjID,
			stepAction:           strings.Clone(stepAction),
			queryObjID:           queryObjID,
			bodyObjID:            bodyObjID,
			locObjID:             locObjID,
			hasStructuredReqBody: hasStructuredReqBody,
			hasReqKeys:           hasReqKeys,
			reqKeys:              stCloneStrings(reqKeys),
			reqState:             stCloneMap(reqState),
			respKeys:             stCloneStrings(respKeys),
			respItems:            respItems,
			respAsyncOrRejected:  respAsyncOrRejected,
		}
	}

	return &stParsedRow{
		id:                   id,
		host:                 rowHost,
		method:               method,
		status:               status,
		actor:                actor,
		origin:               origin,
		routeTmpl:            routeTmpl,
		routePattern:         routePattern,
		parentPath:           parentPath,
		pathObjID:            pathObjID,
		stepAction:           stepAction,
		queryObjID:           queryObjID,
		queryObjField:        queryObjField,
		bodyObjID:            bodyObjID,
		bodyObjField:         bodyObjField,
		locObjID:             locObjID,
		hasStructuredReqBody: hasStructuredReqBody,
		hasReqKeys:           hasReqKeys,
		reqKeys:              reqKeys,
		reqState:             reqState,
		respKeys:             respKeys,
		respItems:            respItems,
		respAsyncOrRejected:  respAsyncOrRejected,
		sampleURL:            stSampleCredentialURL(rawURL, origin, routeTmpl),
	}
}

func stSampleCredentialURL(rawURL, origin, routeTmpl string) string {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Scheme != "" && u.Host != "" {
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + path
	}
	if origin != "" {
		return origin + routeTmpl
	}
	return ""
}

func stParseSignalRow(x signalExchange, reqHeaders, respHeaders []HARHeader, decodedResp []byte, vault *SessionVault) *stParsedRow {
	if len(decodedResp) > stBodyReadCap {
		decodedResp = decodedResp[:stBodyReadCap]
	}
	// Capture the SessionVault generation BEFORE parsing so any concurrent vault
	// update during parsing advances past sessGen and triggers re-parsing.
	sessGen := vault.Generation()
	row := stParseRowData(x.id, x.host, x.method, x.tmpl, x.url, x.status, x.reqHead, reqHeaders, x.reqBody, respHeaders, decodedResp, vault, true)
	row.sessGen = sessGen
	return row
}

func (a *stAnalyzer) ingest(r stExchangeRow) {
	_, reqHeaders := parseStoredRequestHead(r.reqHead)
	_, _, respHeaders := parseStoredResponseHead(r.respHead)
	decodedResp := r.respBody
	if enc := findHeaderValue(respHeaders, "Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		if dec, derr := identityResponseBody(bytes.NewReader(r.respBody), enc); derr == nil {
			if len(dec) > stBodyReadCap {
				dec = dec[:stBodyReadCap]
			}
			decodedResp = dec
		}
	}
	a.ingestParsed(stParseRowData(r.id, r.host, r.method, r.tmpl, r.rawURL, r.status, r.reqHead, reqHeaders, r.reqBody, respHeaders, decodedResp, a.vault, false))
}

func (a *stAnalyzer) ingestParsed(p *stParsedRow) {
	if p == nil {
		return
	}
	id, rowHost, method := p.id, p.host, p.method
	status := p.status
	actor := p.actor
	origin := p.origin
	routeTmpl, routePattern, parentPath, pathObjID, stepAction := p.routeTmpl, p.routePattern, p.parentPath, p.pathObjID, p.stepAction
	route := method + " " + routeTmpl
	isMut := stMutates(method)
	is2xx := status >= 200 && status < 300

	a.scanned++
	sampleURL := p.sampleURL
	if sampleURL == "" && origin != "" {
		sampleURL = origin + routeTmpl
	}
	a.sampleMeta[id] = stSampleMeta{
		status: status,
		actor:  actor,
		url:    sampleURL,
	}
	a.actorSet[actor] = true
	if actor != "anon" && origin != "" {
		if a.authActorsByOrigin[origin] == nil {
			a.authActorsByOrigin[origin] = map[string]bool{}
		}
		a.authActorsByOrigin[origin][actor] = true
	}
	if rowHost != "" {
		a.observedHosts[rowHost] = true
	}
	fam := a.getFamily(origin, routePattern)

	// Record mutating request body schema for mass_assignment_candidate.
	if (method == "POST" || method == "PUT" || method == "PATCH") && p.hasStructuredReqBody && (p.hasReqKeys || len(p.reqKeys) > 0) {
		ms, ok := fam.mutReqRoutes[route]
		if !ok {
			ms = &stMutRouteSchema{
				host:     rowHost,
				route:    route,
				method:   method,
				sampleID: id,
				fields:   map[string]bool{},
			}
			fam.mutReqRoutes[route] = ms
		}
		for _, k := range p.reqKeys {
			ms.fields[k] = true
		}
	}

	// Record non-secret response keys belonging to the owning resource for mass assignment.
	if is2xx && len(p.respKeys) > 0 {
		for _, normKey := range p.respKeys {
			if _, exists := fam.respFields[normKey]; !exists {
				fam.respFields[normKey] = id
			}
		}
	}

	// Request-side object ID used for step endpoints and non-2xx cross-actor tracking.
	reqTargetID := pathObjID
	if reqTargetID == "" {
		reqTargetID = p.queryObjID
	}
	if reqTargetID == "" {
		reqTargetID = p.bodyObjID
	}

	// Record exposed step-action mutating endpoints (even if response had no JSON body).
	// Prefer a non-4xx sample when both refused and accepted samples exist on the same route.
	if isMut && stepAction != "" && status >= 200 && status < 500 {
		prev, exists := fam.stepEndpoints[route]
		if !exists || (prev.status >= 400 && status < 400) {
			fam.stepEndpoints[route] = stStepEndpointHit{
				host:       rowHost,
				route:      route,
				stepAction: stepAction,
				sampleID:   id,
				objectID:   reqTargetID,
				actor:      actor,
				status:     status,
			}
		}
	}

	// Track non-2xx cross-actor mutation attempts on an explicit object so we know
	// which authenticated actors already probed this object's mutating route.
	if isMut && !is2xx && reqTargetID != "" && actor != "anon" {
		if existing, ok := a.objects[stObjectKey{origin: origin, parentPath: parentPath, routePattern: routePattern, objectID: reqTargetID}]; ok {
			existing.mutTriedAuth[actor] = true
		}
		return
	}
	if !is2xx {
		return
	}

	// Build list of (objectID, idField, explicitID, stateSnapshot) observations from this 2xx exchange.
	type obs struct {
		objectID          string
		idField           string
		explicitID        bool
		targetsExistingID bool
		state             map[string]string
	}
	var observations []obs
	if len(p.respItems) > 1 {
		// Multi-item list response (e.g. GET /v1/orders).
		for _, it := range p.respItems {
			if it.objectID == "" {
				continue
			}
			observations = append(observations, obs{
				objectID:   it.objectID,
				idField:    it.idField,
				explicitID: true,
				state:      it.state,
			})
		}
	} else {
		mergedState := map[string]string{}
		var respID, respIDField string
		if len(p.respItems) == 1 {
			respID = p.respItems[0].objectID
			respIDField = p.respItems[0].idField
			maps.Copy(mergedState, p.respItems[0].state)
		}
		// Never commit requested state as observed state on 202 Accepted or
		// responses that signal asynchronous queueing / logical rejection.
		if isMut && status != 202 && !p.respAsyncOrRejected {
			for _, k := range slices.Sorted(maps.Keys(p.reqState)) {
				if len(mergedState) >= stMaxStateFieldsPerSnap {
					break
				}
				if _, exists := mergedState[k]; !exists {
					mergedState[k] = p.reqState[k]
				}
			}
		}
		// Choose primary object ID:
		// - When URL path explicitly names an object (pathObjID != ""), prefer pathObjID.
		// - For collection creation / non-path routes (pathObjID == ""), prefer the
		//   response JSON ID or Location header ID over arbitrary request-body foreign keys.
		var objID, idField string
		var explicitID bool
		switch {
		case pathObjID != "":
			objID, idField, explicitID = pathObjID, "path", true
		case respID != "":
			objID, idField, explicitID = respID, respIDField, true
		case p.locObjID != "":
			objID, idField, explicitID = p.locObjID, "header.Location", true
		case p.queryObjID != "":
			objID, idField, explicitID = p.queryObjID, p.queryObjField, true
		case p.bodyObjID != "":
			objID, idField, explicitID = p.bodyObjID, p.bodyObjField, true
		case len(mergedState) > 0 || (isMut && stRouteHasRaceKeyword(routeTmpl)):
			objID, idField, explicitID = "self_"+strings.ReplaceAll(actor, ":", "_"), "singleton", false
		}
		targetsExistingID := pathObjID != "" ||
			method == "PUT" || method == "PATCH" || method == "DELETE" ||
			(p.queryObjID != "" && p.queryObjID == objID) ||
			(p.bodyObjID != "" && p.bodyObjID == objID)
		if objID != "" && (len(mergedState) > 0 || isMut) {
			observations = append(observations, obs{
				objectID:          objID,
				idField:           idField,
				explicitID:        explicitID,
				targetsExistingID: targetsExistingID,
				state:             mergedState,
			})
		}
	}

	for _, ob := range observations {
		acc := a.getObject(origin, parentPath, routePattern, ob.objectID, ob.idField, rowHost, ob.explicitID)
		if acc == nil {
			continue
		}
		acc.actors[actor] = true
		if isMut && stepAction != "" {
			if _, exists := acc.stepEndpoints[route]; !exists {
				acc.stepEndpoints[route] = id
			}
		}

		// Compute state diff against acc.currentState.
		fromDiff := map[string]string{}
		toDiff := map[string]string{}
		hasPriorState := len(acc.currentState) > 0
		for k, newVal := range ob.state {
			oldVal, existed := acc.currentState[k]
			if !existed {
				toDiff[k] = newVal
			} else if oldVal != newVal {
				fromDiff[k] = oldVal
				toDiff[k] = newVal
			}
		}

		// Check direct terminal jump before updating acc.observedStages.
		if isMut {
			if cand, ok := stDetectDirectTerminalJump(acc, fam, route, id, actor, fromDiff, toDiff, hasPriorState); ok {
				a.directJumpCands = append(a.directJumpCands, stTaggedCandidate{origin: origin, host: rowHost, cand: cand})
			}
		}

		// Check race window candidate (numeric delta / scarcity flip / race route mutation).
		if isMut {
			stRecordRaceHit(a.raceHits, acc, route, routeTmpl, id, actor, fromDiff, toDiff, ob.state)
		}

		// Update lifecycle stages observed on this object & family.
		for k, v := range ob.state {
			if stage, ok := stFieldLifecycleStage(k, v); ok {
				acc.observedStages[stage] = true
				fam.observedStages[stage] = true
			}
		}

		// Update actor mutation tracking for cross_actor_state_mutation.
		if isMut && acc.explicitID {
			if acc.creatorActor == "" {
				acc.creatorActor = actor
				acc.creatorSampleID = id
			}
			if acc.firstMutActor == "" {
				acc.firstMutActor = actor
				acc.firstMutSample = id
			}
			acc.mutActors2xx[actor] = true
			if actor != "anon" {
				acc.mutTriedAuth[actor] = true
			}
			if ob.targetsExistingID && acc.firstObjMutID == "" {
				acc.firstObjMutID = id
				acc.firstObjMutRte = route
			}
			if actor != acc.creatorActor && acc.crossActorID == "" {
				acc.crossActorID = id
				acc.crossActorRte = route
				acc.crossActorWho = actor
			}
		}

		// Record transition when state changed, initial state observed, or mutating step occurred.
		if len(toDiff) > 0 || (isMut && stepAction != "") {
			acc.transitionCount++
			tr := StateTwinTransition{
				Actor:      actor,
				Method:     method,
				Route:      route,
				StatusCode: status,
				ExchangeID: id,
			}
			if len(fromDiff) > 0 {
				tr.FromState = fromDiff
			}
			if len(toDiff) > 0 {
				tr.ToState = toDiff
			}
			if acc.firstTr == nil {
				firstCopy := tr
				acc.firstTr = &firstCopy
			}
			latestCopy := tr
			acc.latestTr = &latestCopy
			if isMut {
				mutCopy := tr
				acc.latestMutTr = &mutCopy
			}
			if len(acc.transitions) < stMaxTransitionsPerObj {
				acc.transitions = append(acc.transitions, tr)
			} else {
				acc.transTruncated = true
			}
		}

		// Update running currentState.
		for k, v := range ob.state {
			acc.currentState[k] = v
		}
	}
}

func (a *stAnalyzer) finish(displayHost string, limit int, scanTruncated bool) (StateTwinReport, []stTaggedCandidate) {
	// Collect matching live SessionVault jars ONLY for hosts observed in this
	// scoped task's scanned exchanges (strict host & task isolation, metadata only).
	liveJars, jarsByHost := stMatchingSessionJars(a.vault, a.observedHosts)
	allActors := sortedStrings(a.actorSet)
	authActorsByOrigin := make(map[string][]string, len(a.authActorsByOrigin))
	for orig, set := range a.authActorsByOrigin {
		authActorsByOrigin[orig] = sortedStrings(set)
	}

	// Assemble candidates from all 4 deterministic detectors, deduplicated cleanly.
	type candDedupKey struct {
		origin       string
		kind         string
		subtype      string
		routePattern string
		route        string
	}
	candMap := map[candDedupKey]stTaggedCandidate{}
	addCand := func(origin, host string, c StateTwinCandidate) {
		meta := a.sampleMeta[c.SampleID]
		sampleJars := stJarsForSampleURL(a.vault, jarsByHost[host], meta.url)
		stAttachSuggestedProbe(&c, sampleJars, authActorsByOrigin[origin], meta.status, meta.actor, a.vault)
		k := candDedupKey{
			origin:       origin,
			kind:         c.Kind,
			subtype:      c.Subtype,
			routePattern: c.RoutePattern,
			route:        c.Route,
		}
		existing, ok := candMap[k]
		if !ok || stSeverityRank(c.Severity) < stSeverityRank(existing.cand.Severity) ||
			(stSeverityRank(c.Severity) == stSeverityRank(existing.cand.Severity) && c.SampleID < existing.cand.SampleID) {
			candMap[k] = stTaggedCandidate{origin: origin, host: host, cand: c}
		}
	}

	// Deterministic key orders for families and objects.
	famKeys := make([]stFamilyKey, 0, len(a.families))
	for fk := range a.families {
		famKeys = append(famKeys, fk)
	}
	sort.Slice(famKeys, func(i, j int) bool {
		if famKeys[i].origin != famKeys[j].origin {
			return famKeys[i].origin < famKeys[j].origin
		}
		return famKeys[i].routePattern < famKeys[j].routePattern
	})

	objKeys := make([]stObjectKey, 0, len(a.objects))
	for k := range a.objects {
		objKeys = append(objKeys, k)
	}
	sort.Slice(objKeys, func(i, j int) bool {
		if objKeys[i].origin != objKeys[j].origin {
			return objKeys[i].origin < objKeys[j].origin
		}
		if objKeys[i].parentPath != objKeys[j].parentPath {
			return objKeys[i].parentPath < objKeys[j].parentPath
		}
		if objKeys[i].routePattern != objKeys[j].routePattern {
			return objKeys[i].routePattern < objKeys[j].routePattern
		}
		return objKeys[i].objectID < objKeys[j].objectID
	})

	// Detector 1a: workflow_step_skip — direct terminal jumps observed during scan.
	for _, tc := range a.directJumpCands {
		addCand(tc.origin, tc.host, tc.cand)
	}

	// Detector 1b & 1c: workflow_step_skip — multi-step lifecycles and step-specific endpoints.
	for _, fk := range famKeys {
		fam := a.families[fk]
		// Multi-step lifecycle detected across objects in this route family.
		if len(fam.observedStages) >= 2 {
			// Pick the object with the richest transition sequence in this family,
			// preferring objects with at least one observed mutating transition.
			var best *stObjectAcc
			for _, okKey := range objKeys {
				obj := a.objects[okKey]
				if obj.key.origin != fam.key.origin || obj.key.routePattern != fam.routePattern {
					continue
				}
				if obj.firstTr == nil || obj.latestTr == nil || obj.transitionCount < 2 {
					continue
				}
				objHasMut := obj.latestMutTr != nil
				bestHasMut := best != nil && best.latestMutTr != nil
				if best == nil ||
					(objHasMut && !bestHasMut) ||
					(objHasMut == bestHasMut && obj.transitionCount > best.transitionCount) ||
					(objHasMut == bestHasMut && obj.transitionCount == best.transitionCount && obj.latestTr.ExchangeID < best.latestTr.ExchangeID) ||
					(objHasMut == bestHasMut && obj.transitionCount == best.transitionCount && obj.latestTr.ExchangeID == best.latestTr.ExchangeID && obj.key.objectID < best.key.objectID) {
					best = obj
				}
			}
			if best != nil {
				firstTr := best.firstTr
				targetTr := best.latestMutTr
				recTool := "RawHTTP"
				var detail, nextStep string
				if targetTr != nil {
					toState := stFormatStateMap(targetTr.ToState)
					if toState == "" {
						toState = stFormatStateMap(best.latestTr.ToState)
					}
					var related []string
					if firstTr.ExchangeID != targetTr.ExchangeID {
						related = []string{firstTr.ExchangeID}
					}
					detail = fmt.Sprintf("multi-step lifecycle (%d transitions across %d stages) observed on %s; test jumping directly from initial state to terminal transition", best.transitionCount, len(fam.observedStages), fam.routePattern)
					nextStep = fmt.Sprintf("create a fresh test object on %s and replay %s (sample %s) directly before intermediate steps to verify server-side state machine enforcement", fam.routePattern, targetTr.Route, targetTr.ExchangeID)
					addCand(fam.key.origin, best.host, StateTwinCandidate{
						Kind:            "workflow_step_skip",
						Subtype:         "multi_step_lifecycle",
						Severity:        "medium",
						RoutePattern:    fam.routePattern,
						Route:           targetTr.Route,
						ObjectID:        best.key.objectID,
						SampleID:        targetTr.ExchangeID,
						RelatedIDs:      related,
						Actors:          sortedStrings(best.actors),
						FromState:       stFormatStateMap(firstTr.ToState),
						ToState:         toState,
						Detail:          detail,
						RecommendedTool: recTool,
						NextStep:        nextStep,
					})
				} else {
					// Lifecycle observed only passively via read responses; do not recommend replaying a GET.
					lastRead := best.latestTr
					var related []string
					if firstTr.ExchangeID != lastRead.ExchangeID {
						related = []string{firstTr.ExchangeID}
					}
					addCand(fam.key.origin, best.host, StateTwinCandidate{
						Kind:         "workflow_step_skip",
						Subtype:      "multi_step_lifecycle",
						Severity:     "low",
						RoutePattern: fam.routePattern,
						Route:        lastRead.Route,
						ObjectID:     best.key.objectID,
						SampleID:     lastRead.ExchangeID,
						RelatedIDs:   related,
						Actors:       sortedStrings(best.actors),
						FromState:    stFormatStateMap(firstTr.ToState),
						ToState:      stFormatStateMap(lastRead.ToState),
						Detail:       fmt.Sprintf("multi-step lifecycle (%d transitions across %d stages) observed passively in read responses on %s with no mutating endpoint recorded yet", best.transitionCount, len(fam.observedStages), fam.routePattern),
						NextStep:     fmt.Sprintf("capture the state-mutating endpoints for %s before probing out-of-order state transitions on a freshly created test object", fam.routePattern),
					})
				}
			}
		}

		// Exposed step-specific mutating endpoints (/approve, /confirm, /ship, /complete, etc.).
		for _, rk := range slices.Sorted(maps.Keys(fam.stepEndpoints)) {
			hit := fam.stepEndpoints[rk]
			addCand(fam.key.origin, hit.host, StateTwinCandidate{
				Kind:            "workflow_step_skip",
				Subtype:         "step_endpoint_exposed",
				Severity:        "medium",
				RoutePattern:    fam.routePattern,
				Route:           hit.route,
				ObjectID:        hit.objectID,
				SampleID:        hit.sampleID,
				Actors:          []string{hit.actor},
				Detail:          fmt.Sprintf("step-specific mutating endpoint %s (action=%s) exposed on %s; may allow out-of-order state transition", hit.route, hit.stepAction, fam.routePattern),
				RecommendedTool: "RawHTTP",
				NextStep:        fmt.Sprintf("probe %s (sample %s) out of order on a newly created initial-state test object to verify prerequisite workflow states are enforced server-side", hit.route, hit.sampleID),
			})
		}
	}

	// Detector 2: race_window_candidate.
	for _, hk := range slices.Sorted(maps.Keys(a.raceHits)) {
		h := a.raceHits[hk]
		var related []string
		if h.relatedID != "" && h.relatedID != h.sampleID {
			related = []string{h.relatedID}
		}
		addCand(h.origin, h.host, StateTwinCandidate{
			Kind:            "race_window_candidate",
			Subtype:         "scarcity_or_balance_mutation",
			Severity:        h.severity,
			RoutePattern:    h.routePattern,
			Route:           h.route,
			ObjectID:        h.objectID,
			SampleID:        h.sampleID,
			RelatedIDs:      related,
			Actors:          []string{h.actor},
			Fields:          h.fields,
			Delta:           h.delta,
			Detail:          h.detail,
			RecommendedTool: "RaceHTTP",
			NextStep:        fmt.Sprintf("run RaceHTTP (last-byte sync) against %s (sample %s) on a dedicated test account/object to check for TOCTOU double-spend or quota bypass", h.route, h.sampleID),
		})
	}

	// Detector 3: mass_assignment_candidate.
	for _, fk := range famKeys {
		fam := a.families[fk]
		if len(fam.respFields) == 0 || len(fam.mutReqRoutes) == 0 {
			continue
		}
		for _, rk := range slices.Sorted(maps.Keys(fam.mutReqRoutes)) {
			ms := fam.mutReqRoutes[rk]
			var missing []string
			relatedSet := map[string]bool{}
			highSev := false
			for _, field := range slices.Sorted(maps.Keys(fam.respFields)) {
				respSample := fam.respFields[field]
				if !stMassAssignPrivilegedFields[field] || pcIsSecretKey(field) {
					continue
				}
				if ms.fields[field] {
					continue
				}
				missing = append(missing, field)
				if respSample != "" && respSample != ms.sampleID {
					relatedSet[respSample] = true
				}
				if stMassAssignHighSeverityFields[field] {
					highSev = true
				}
			}
			if len(missing) == 0 {
				continue
			}
			slices.Sort(missing)
			if len(missing) > stMaxCandidateFields {
				missing = missing[:stMaxCandidateFields]
			}
			sev := "medium"
			if highSev {
				sev = "high"
			}
			related := sortedStrings(relatedSet)
			if len(related) > 4 {
				related = related[:4]
			}
			addCand(fam.key.origin, ms.host, StateTwinCandidate{
				Kind:            "mass_assignment_candidate",
				Subtype:         "response_only_privileged_fields",
				Severity:        sev,
				RoutePattern:    fam.routePattern,
				Route:           ms.route,
				SampleID:        ms.sampleID,
				RelatedIDs:      related,
				Fields:          missing,
				Detail:          fmt.Sprintf("2xx responses on %s expose server-owned field(s) [%s] absent from baseline %s request body", fam.routePattern, strings.Join(missing, ", "), ms.route),
				RecommendedTool: "RawHTTP",
				NextStep:        fmt.Sprintf("replay %s (sample %s) on a test object adding field(s) [%s] and inspect subsequent GET response to verify whether the server ignores or persists over-posted attributes", ms.route, ms.sampleID, strings.Join(missing, ", ")),
			})
		}
	}

	// Detector 4: cross_actor_state_mutation.
	for _, k := range objKeys {
		acc := a.objects[k]
		if !acc.explicitID || len(acc.mutActors2xx) == 0 {
			continue
		}
		hostJars := jarsByHost[acc.host]
		if len(acc.mutActors2xx) >= 2 && acc.crossActorID != "" {
			sampleJars := stJarsForSampleURL(a.vault, hostJars, a.sampleMeta[acc.crossActorID].url)
			var related []string
			if acc.creatorSampleID != "" && acc.creatorSampleID != acc.crossActorID {
				related = []string{acc.creatorSampleID}
			}
			next := fmt.Sprintf("verify object ownership between %s (sample %s) and %s (sample %s) via traffic_get and diff_identity", acc.creatorActor, acc.creatorSampleID, acc.crossActorWho, acc.crossActorID)
			if len(sampleJars) > 0 {
				next += fmt.Sprintf("; re-verify with AuthMatrix using live SessionVault jar(s) [%s]", strings.Join(sampleJars, ", "))
			}
			addCand(acc.key.origin, acc.host, StateTwinCandidate{
				Kind:            "cross_actor_state_mutation",
				Subtype:         "cross_actor_2xx_overlap",
				Severity:        "high",
				RoutePattern:    acc.key.routePattern,
				Route:           acc.crossActorRte,
				ObjectID:        acc.key.objectID,
				SampleID:        acc.crossActorID,
				RelatedIDs:      related,
				Actors:          sortedStrings(acc.mutActors2xx),
				SessionJars:     sampleJars,
				Detail:          fmt.Sprintf("object %s on %s was created/mutated by %s and also mutated with 2xx by %s via %s", acc.key.objectID, acc.key.routePattern, acc.creatorActor, acc.crossActorWho, acc.crossActorRte),
				RecommendedTool: "AuthMatrix",
				NextStep:        next,
			})
			continue
		}

		// Object-targeting mutation: recommend AuthMatrix with live SessionVault jars
		// whose credentials actually match the sample URL (scheme, host, path, expiry)
		// or untested recorded actors on the same origin.
		if acc.firstObjMutID == "" {
			continue
		}
		var related []string
		if acc.creatorSampleID != "" && acc.creatorSampleID != acc.firstObjMutID {
			related = []string{acc.creatorSampleID}
		}
		sampleJars := stJarsForSampleURL(a.vault, hostJars, a.sampleMeta[acc.firstObjMutID].url)
		if len(sampleJars) > 0 {
			addCand(acc.key.origin, acc.host, StateTwinCandidate{
				Kind:            "cross_actor_state_mutation",
				Subtype:         "live_session_untested",
				Severity:        "medium",
				RoutePattern:    acc.key.routePattern,
				Route:           acc.firstObjMutRte,
				ObjectID:        acc.key.objectID,
				SampleID:        acc.firstObjMutID,
				RelatedIDs:      related,
				Actors:          sortedStrings(acc.mutActors2xx),
				SessionJars:     sampleJars,
				Detail:          fmt.Sprintf("stateful mutation %s on object %s has live SessionVault jar(s) [%s] available on %s for cross-actor write authorization testing (jar credentials are not matched against recorded actors)", acc.firstObjMutRte, acc.key.objectID, strings.Join(sampleJars, ", "), acc.host),
				RecommendedTool: "AuthMatrix",
				NextStep:        fmt.Sprintf("run AuthMatrix on endpoints=[%q] with allow_mutations=true and live SessionVault jar(s) [%s] (via identities[].session / owner.session) on a dedicated test object to verify cross-actor write authorization", acc.firstObjMutID, strings.Join(sampleJars, ", ")),
			})
			continue
		}
		originAuthActors := authActorsByOrigin[acc.key.origin]
		if len(originAuthActors) >= 2 {
			var untested []string
			for _, act := range originAuthActors {
				if !acc.mutTriedAuth[act] && !acc.mutActors2xx[act] {
					untested = append(untested, act)
				}
			}
			if len(untested) > 0 {
				addCand(acc.key.origin, acc.host, StateTwinCandidate{
					Kind:            "cross_actor_state_mutation",
					Subtype:         "cross_actor_untested",
					Severity:        "low",
					RoutePattern:    acc.key.routePattern,
					Route:           acc.firstObjMutRte,
					ObjectID:        acc.key.objectID,
					SampleID:        acc.firstObjMutID,
					RelatedIDs:      related,
					Actors:          untested,
					Detail:          fmt.Sprintf("stateful mutation %s on object %s succeeded for %s but was never attempted by %d other observed authenticated actor(s)", acc.firstObjMutRte, acc.key.objectID, acc.firstMutActor, len(untested)),
					RecommendedTool: "AuthMatrix",
					NextStep:        fmt.Sprintf("run AuthMatrix on endpoints=[%q] with allow_mutations=true using another observed actor's exchange credentials on a dedicated test object", acc.firstObjMutID),
				})
			}
		}
	}

	tagged := make([]stTaggedCandidate, 0, len(candMap))
	for _, tc := range candMap {
		tagged = append(tagged, tc)
	}
	sort.Slice(tagged, func(i, j int) bool {
		ci, cj := tagged[i].cand, tagged[j].cand
		if si, sj := stSeverityRank(ci.Severity), stSeverityRank(cj.Severity); si != sj {
			return si < sj
		}
		if ki, kj := stKindRank(ci.Kind), stKindRank(cj.Kind); ki != kj {
			return ki < kj
		}
		if ci.RoutePattern != cj.RoutePattern {
			return ci.RoutePattern < cj.RoutePattern
		}
		if ci.Route != cj.Route {
			return ci.Route < cj.Route
		}
		if ci.Subtype != cj.Subtype {
			return ci.Subtype < cj.Subtype
		}
		if ci.ObjectID != cj.ObjectID {
			return ci.ObjectID < cj.ObjectID
		}
		if ci.SampleID != cj.SampleID {
			return ci.SampleID < cj.SampleID
		}
		return tagged[i].host < tagged[j].host
	})

	totalCandidates := len(tagged)
	truncated := false
	displayTagged := tagged
	if limit > 0 && len(displayTagged) > limit {
		displayTagged = displayTagged[:limit]
		truncated = true
	}
	candidates := make([]StateTwinCandidate, len(displayTagged))
	for i, tc := range displayTagged {
		candidates[i] = tc.cand
	}

	// Build bounded, deterministically sorted object lifecycle summaries.
	type objEntry struct {
		key stObjectKey
		obj StateTwinObject
	}
	allObjEntries := make([]objEntry, 0, len(a.objects))
	for _, k := range objKeys {
		acc := a.objects[k]
		if len(acc.transitions) == 0 && len(acc.currentState) == 0 {
			continue
		}
		curCopy := make(map[string]string, len(acc.currentState))
		maps.Copy(curCopy, acc.currentState)
		allObjEntries = append(allObjEntries, objEntry{
			key: acc.key,
			obj: StateTwinObject{
				RoutePattern:         acc.key.routePattern,
				ObjectID:             acc.key.objectID,
				IDField:              acc.idField,
				CreatorActor:         acc.creatorActor,
				Actors:               sortedStrings(acc.actors),
				CurrentState:         curCopy,
				TransitionCount:      acc.transitionCount,
				TransitionsTruncated: acc.transTruncated,
				Transitions:          acc.transitions,
			},
		})
	}
	sort.Slice(allObjEntries, func(i, j int) bool {
		if allObjEntries[i].obj.TransitionCount != allObjEntries[j].obj.TransitionCount {
			return allObjEntries[i].obj.TransitionCount > allObjEntries[j].obj.TransitionCount
		}
		if len(allObjEntries[i].obj.Actors) != len(allObjEntries[j].obj.Actors) {
			return len(allObjEntries[i].obj.Actors) > len(allObjEntries[j].obj.Actors)
		}
		if allObjEntries[i].key.routePattern != allObjEntries[j].key.routePattern {
			return allObjEntries[i].key.routePattern < allObjEntries[j].key.routePattern
		}
		if allObjEntries[i].key.objectID != allObjEntries[j].key.objectID {
			return allObjEntries[i].key.objectID < allObjEntries[j].key.objectID
		}
		if allObjEntries[i].key.origin != allObjEntries[j].key.origin {
			return allObjEntries[i].key.origin < allObjEntries[j].key.origin
		}
		return allObjEntries[i].key.parentPath < allObjEntries[j].key.parentPath
	})
	trackedCount := len(allObjEntries)
	objectsTruncated := a.objectsTruncated
	if len(allObjEntries) > stMaxObjectsInReport {
		allObjEntries = allObjEntries[:stMaxObjectsInReport]
		objectsTruncated = true
	}
	allObjs := make([]StateTwinObject, len(allObjEntries))
	for i, e := range allObjEntries {
		allObjs[i] = e.obj
	}

	return StateTwinReport{
		Host:             displayHost,
		Scanned:          a.scanned,
		ScanTruncated:    scanTruncated,
		ObservedActors:   allActors,
		LiveSessionJars:  liveJars,
		TrackedObjects:   trackedCount,
		ObjectsTruncated: objectsTruncated,
		Objects:          allObjs,
		CandidateCount:   totalCandidates,
		Truncated:        truncated,
		Candidates:       candidates,
	}, tagged
}

func stFieldLifecycleStage(normKey, val string) (int, bool) {
	if !stWorkflowKeys[normKey] {
		return 0, false
	}
	lv := strings.ToLower(strings.TrimSpace(val))
	if stBoolTerminalKeys[normKey] {
		if lv == "true" {
			return 2, true
		}
		if lv == "false" {
			return 0, true
		}
	}
	stage, ok := stLifecycleStageMap[lv]
	return stage, ok
}

func stDetectDirectTerminalJump(acc *stObjectAcc, fam *stRouteFamilyAcc, route, sampleID, actor string, fromDiff, toDiff map[string]string, hasPriorState bool) (StateTwinCandidate, bool) {
	keys := slices.Sorted(maps.Keys(toDiff))
	for _, k := range keys {
		if !stWorkflowKeys[k] {
			continue
		}
		newVal := toDiff[k]
		lNew := strings.ToLower(newVal)
		newStage, hasNewStage := stFieldLifecycleStage(k, newVal)
		isTerminal := stTerminalStates[lNew] || (stBoolTerminalKeys[k] && lNew == "true")
		if !isTerminal {
			continue
		}
		oldVal, hadOld := fromDiff[k]
		var jump bool
		var detail string
		if hadOld {
			oldStage, hasOldStage := stFieldLifecycleStage(k, oldVal)
			if hasOldStage && hasNewStage && newStage-oldStage >= 2 {
				jump = true
				detail = fmt.Sprintf("object %s on %s jumped directly from %s=%s to %s=%s via %s without intermediate stage", acc.key.objectID, acc.key.routePattern, k, oldVal, k, newVal, route)
			}
		} else if !hasPriorState && !acc.observedStages[1] {
			jump = true
			detail = fmt.Sprintf("object %s on %s entered terminal/privileged state %s=%s directly via %s with no prior intermediate state observed", acc.key.objectID, acc.key.routePattern, k, newVal, route)
		}
		if !jump {
			continue
		}
		fromStr := ""
		if hadOld {
			fromStr = k + "=" + oldVal
		}
		var related []string
		if acc.creatorSampleID != "" && acc.creatorSampleID != sampleID {
			related = []string{acc.creatorSampleID}
		}
		return StateTwinCandidate{
			Kind:            "workflow_step_skip",
			Subtype:         "direct_terminal_jump",
			Severity:        "high",
			RoutePattern:    fam.routePattern,
			Route:           route,
			ObjectID:        acc.key.objectID,
			SampleID:        sampleID,
			RelatedIDs:      related,
			Actors:          []string{actor},
			Fields:          []string{k},
			FromState:       fromStr,
			ToState:         k + "=" + newVal,
			Detail:          detail,
			RecommendedTool: "RawHTTP",
			NextStep:        fmt.Sprintf("create a fresh test object on %s and replay %s (sample %s) directly to verify whether server-side workflow guards block skipping intermediate stages", fam.routePattern, route, sampleID),
		}, true
	}
	return StateTwinCandidate{}, false
}

func stRouteHasRaceKeyword(routeTmpl string) bool {
	lr := strings.ToLower(routeTmpl)
	for _, kw := range stRaceRouteKeywords {
		if strings.Contains(lr, kw) {
			return true
		}
	}
	return false
}

func stDecimalPlaces(s string) int {
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		return len(s) - dot - 1
	}
	return 0
}

// stExactNumericDelta computes an exact signed decimal delta between two
// preserved numeric strings using math/big.Rat so integers above 2^53 (such as
// 9007199254740993 -> 9007199254740992) never lose precision.
func stExactNumericDelta(oldStr, newStr string) (deltaStr string, changed bool, ok bool) {
	if !stNumericScalarRe.MatchString(oldStr) || !stNumericScalarRe.MatchString(newStr) {
		return "", false, false
	}
	oldRat, ok1 := new(big.Rat).SetString(oldStr)
	newRat, ok2 := new(big.Rat).SetString(newStr)
	if !ok1 || !ok2 {
		return "", false, false
	}
	if oldRat.Cmp(newRat) == 0 {
		return "0", false, true
	}
	diff := new(big.Rat).Sub(newRat, oldRat)
	var formatted string
	if diff.IsInt() {
		formatted = diff.Num().String()
	} else {
		prec := max(stDecimalPlaces(oldStr), stDecimalPlaces(newStr))
		formatted = diff.FloatString(prec)
		if strings.ContainsRune(formatted, '.') {
			formatted = strings.TrimRight(formatted, "0")
			formatted = strings.TrimRight(formatted, ".")
		}
	}
	if diff.Sign() > 0 && !strings.HasPrefix(formatted, "+") {
		formatted = "+" + formatted
	}
	return formatted, true, true
}

func stRecordRaceHit(hits map[string]*stRaceHit, acc *stObjectAcc, route, routeTmpl, sampleID, actor string, fromDiff, toDiff, obsState map[string]string) {
	routeRace := stRouteHasRaceKeyword(routeTmpl)
	var deltaParts []string
	var matchedFields []string
	highSev := false

	keys := slices.Sorted(maps.Keys(toDiff))
	for _, k := range keys {
		if !stRaceFieldKeys[k] {
			continue
		}
		newVal := toDiff[k]
		if oldVal, hadOld := fromDiff[k]; hadOld {
			if diffStr, changed, ok := stExactNumericDelta(oldVal, newVal); ok && changed {
				deltaParts = append(deltaParts, fmt.Sprintf("%s: %s -> %s (%s)", k, oldVal, newVal, diffStr))
				matchedFields = append(matchedFields, k)
				highSev = true
				continue
			}
			// Boolean or one-time redemption flip (false -> true).
			if (oldVal == "false" && newVal == "true") || (oldVal == "true" && newVal == "false") {
				deltaParts = append(deltaParts, fmt.Sprintf("%s: %s -> %s", k, oldVal, newVal))
				matchedFields = append(matchedFields, k)
				highSev = true
				continue
			}
		}
	}

	// Also detect a single-observation mutation on a scarcity/coupon/balance route
	// carrying race-sensitive state fields.
	if len(deltaParts) == 0 && routeRace {
		allKeys := slices.Sorted(maps.Keys(obsState))
		for _, k := range allKeys {
			if stRaceFieldKeys[k] || k == "status" || k == "state" {
				matchedFields = append(matchedFields, k)
				deltaParts = append(deltaParts, fmt.Sprintf("%s=%s", k, obsState[k]))
				if len(deltaParts) >= 3 {
					break
				}
			}
		}
		if len(deltaParts) == 0 {
			deltaParts = append(deltaParts, "state_mutating_scarcity_route")
		}
	}
	if len(deltaParts) == 0 {
		return
	}
	sev := "medium"
	if highSev {
		sev = "high"
	}
	key := acc.key.origin + "|" + acc.key.routePattern + "|" + route
	prev, exists := hits[key]
	if exists && stSeverityRank(prev.severity) <= stSeverityRank(sev) {
		return
	}
	relatedID := ""
	if acc.latestTr != nil {
		relatedID = acc.latestTr.ExchangeID
	}
	delta := strings.Join(deltaParts, "; ")
	detail := fmt.Sprintf("mutating route %s modified scarcity/balance state (%s)", route, delta)
	hits[key] = &stRaceHit{
		origin:       acc.key.origin,
		host:         acc.host,
		routePattern: acc.key.routePattern,
		route:        route,
		objectID:     acc.key.objectID,
		sampleID:     sampleID,
		relatedID:    relatedID,
		actor:        actor,
		severity:     sev,
		fields:       matchedFields,
		delta:        delta,
		detail:       detail,
	}
}

func stMatchingSessionJars(vault *SessionVault, observedHosts map[string]bool) ([]StateTwinSessionJar, map[string][]string) {
	if vault == nil || len(observedHosts) == 0 {
		return nil, nil
	}
	summaries := vault.List()
	if len(summaries) == 0 {
		return nil, nil
	}
	hosts := sortedStrings(observedHosts)
	jarsByHost := map[string][]string{}
	var matched []StateTwinSessionJar
	for _, s := range summaries {
		if s.CookieCount == 0 && len(s.TokenHeaders) == 0 {
			continue
		}
		var coveredAny bool
		for _, h := range hosts {
			if HostMatchesSites(h, s.Sites) {
				coveredAny = true
				jarsByHost[h] = append(jarsByHost[h], s.Label)
			}
		}
		if coveredAny {
			matched = append(matched, StateTwinSessionJar{
				Label:        s.Label,
				Jar:          s.Jar,
				Sites:        s.Sites,
				CookieCount:  s.CookieCount,
				TokenHeaders: s.TokenHeaders,
			})
		}
	}
	for h := range jarsByHost {
		slices.Sort(jarsByHost[h])
		jarsByHost[h] = slices.Compact(jarsByHost[h])
	}
	return matched, jarsByHost
}

func stFormatStateMap(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(m))
	if len(keys) > 4 {
		keys = keys[:4]
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, ",")
}

func stSeverityRank(sev string) int {
	switch sev {
	case "high":
		return 0
	case "medium":
		return 1
	default:
		return 2
	}
}

func stKindRank(kind string) int {
	switch kind {
	case "cross_actor_state_mutation":
		return 0
	case "workflow_step_skip":
		return 1
	case "race_window_candidate":
		return 2
	case "mass_assignment_candidate":
		return 3
	default:
		return 4
	}
}

func stRedactProbeText(s string, vault *SessionVault) string {
	s = redactSignalText(s)
	if vault != nil && s != "" {
		s = string(vault.RedactBytes([]byte(s)))
	}
	return strings.TrimSpace(s)
}

func stBoundedIDs(ids []string, exclude string, maxN int) []string {
	if len(ids) == 0 || maxN <= 0 {
		return nil
	}
	out := make([]string, 0, min(len(ids), maxN))
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || id == exclude || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	slices.Sort(out)
	if len(out) > maxN {
		out = out[:maxN]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func stBoundedSafeStrings(items []string, maxN int, vault *SessionVault) []string {
	if len(items) == 0 || maxN <= 0 {
		return nil
	}
	out := make([]string, 0, min(len(items), maxN))
	seen := map[string]bool{}
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		if redactSignalText(s) != s {
			continue
		}
		if vault != nil && string(vault.RedactBytes([]byte(s))) != s {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	slices.Sort(out)
	if len(out) > maxN {
		out = out[:maxN]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func stJarsForSampleURL(vault *SessionVault, hostJars []string, sampleURL string) []string {
	if vault == nil || len(hostJars) == 0 || sampleURL == "" {
		return nil
	}
	var out []string
	for _, label := range hostJars {
		if vault.HasCredentialsForURL(label, sampleURL) {
			out = append(out, label)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func stCountAuthActors(actors []string) int {
	n := 0
	for _, a := range actors {
		if a != "" && a != "anon" {
			n++
		}
	}
	return n
}

// stAttachSuggestedProbe populates a deterministic, secret-free, ready-to-execute
// follow-up probe specification on actionable StateTwinCandidates.
func stAttachSuggestedProbe(c *StateTwinCandidate, sampleJars, originAuthActors []string, sampleStatus int, sampleActor string, vault *SessionVault) {
	if c == nil || c.SampleID == "" {
		return
	}
	related := stBoundedIDs(c.RelatedIDs, c.SampleID, stMaxProbeRelatedIDs)
	route := stRedactProbeText(c.Route, vault)

	switch c.Kind {
	case "cross_actor_state_mutation":
		jars := stBoundedSafeStrings(c.SessionJars, stMaxProbeSessionJars, vault)
		if len(jars) == 0 {
			jars = stBoundedSafeStrings(sampleJars, stMaxProbeSessionJars, vault)
		}
		var obj string
		switch c.Subtype {
		case "cross_actor_2xx_overlap":
			obj = fmt.Sprintf("Verify cross-actor write authorization on %s via AuthMatrix (allow_mutations=true) on a dedicated test object", route)
		case "live_session_untested":
			obj = fmt.Sprintf("Replay %s across live SessionVault jar(s) via AuthMatrix (allow_mutations=true) on a dedicated test object to verify write isolation", route)
		default:
			obj = fmt.Sprintf("Replay %s with another observed authenticated actor via AuthMatrix (allow_mutations=true) on a dedicated test object", route)
		}
		c.SuggestedProbe = &StateTwinSuggestedProbe{
			Tool:        "AuthMatrix",
			ExchangeID:  c.SampleID,
			RelatedIDs:  related,
			SessionJars: jars,
			Route:       route,
			Objective:   stRedactProbeText(obj, vault),
		}

	case "workflow_step_skip":
		// Passive read-only GET lifecycles carry no mutating replay target.
		if c.RecommendedTool == "" {
			return
		}
		jars := stBoundedSafeStrings(sampleJars, stMaxProbeSessionJars, vault)
		tool := "RawHTTP"
		// AuthMatrix skips mutating samples whose source response was refused (4xx)
		// as owner_was_refused and skips samples whose owner has no credentials
		// (anon) as no_owner_credentials; keep those on RawHTTP.
		canUseAuthMatrix := sampleActor != "anon" && (sampleStatus == 0 || (sampleStatus >= 200 && sampleStatus < 400))
		if canUseAuthMatrix && (len(jars) >= 2 || len(originAuthActors) >= 2 || stCountAuthActors(c.Actors) >= 2 || (len(jars) >= 1 && len(originAuthActors) >= 1)) {
			tool = "AuthMatrix"
		}
		c.RecommendedTool = tool
		var obj string
		if tool == "AuthMatrix" {
			obj = fmt.Sprintf("Test out-of-order workflow transition on %s across available actors/session jars on a fresh initial-state test object", route)
		} else {
			obj = fmt.Sprintf("Replay %s out of order against a fresh initial-state test object to verify server-side workflow guards", route)
		}
		c.SuggestedProbe = &StateTwinSuggestedProbe{
			Tool:        tool,
			ExchangeID:  c.SampleID,
			RelatedIDs:  related,
			SessionJars: jars,
			Route:       route,
			Objective:   stRedactProbeText(obj, vault),
		}

	case "race_window_candidate":
		obj := fmt.Sprintf("Send synchronized concurrent requests to %s via RaceHTTP on a dedicated test object to check for TOCTOU double-spend or quota bypass", route)
		c.SuggestedProbe = &StateTwinSuggestedProbe{
			Tool:        "RaceHTTP",
			ExchangeID:  c.SampleID,
			RelatedIDs:  related,
			Concurrency: stDefaultRaceConcurrency,
			Route:       route,
			Objective:   stRedactProbeText(obj, vault),
		}

	case "mass_assignment_candidate":
		fields := stBoundedSafeStrings(c.Fields, stMaxCandidateFields, vault)
		obj := fmt.Sprintf("Replay %s on a test object adding server-owned field(s) [%s] and inspect a follow-up GET to verify server-side filtering", route, strings.Join(fields, ", "))
		c.SuggestedProbe = &StateTwinSuggestedProbe{
			Tool:            "RawHTTP",
			ExchangeID:      c.SampleID,
			RelatedIDs:      related,
			CandidateFields: fields,
			Route:           route,
			Objective:       stRedactProbeText(obj, vault),
		}
	}
}

func stLooksLikeJSONPrefix(b []byte) bool {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[':
			return true
		default:
			return false
		}
	}
	return false
}

// stRowEligibleForPassive is an O(1) prefilter used by Traffic.Signals so
// read-only HTML/CSS/JS/image pages allocate zero state-twin buffers and run
// zero extra analysis when no state-mutating traffic is present.
func stRowEligibleForPassive(x signalExchange) (eligible bool, mutating bool) {
	method := canonicalMethod(x.method)
	if stMutates(method) {
		if x.status >= 200 && x.status < 500 {
			return true, true
		}
		return false, false
	}
	if x.status < 200 || x.status >= 300 {
		return false, false
	}
	if containsASCIIFold(x.ctype, "json") || containsASCIIFold(x.respHead, "json") || stLooksLikeJSONPrefix(x.respBody) {
		return true, false
	}
	return false, false
}

func stPassiveKind(candKind string) string {
	switch candKind {
	case "workflow_step_skip":
		return "STATEFUL_WORKFLOW_SKIP_CANDIDATE"
	case "race_window_candidate":
		return "STATEFUL_RACE_WINDOW_CANDIDATE"
	case "mass_assignment_candidate":
		return "STATEFUL_MASS_ASSIGNMENT_CANDIDATE"
	case "cross_actor_state_mutation":
		return "STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE"
	default:
		return ""
	}
}

func stFormatPassiveDetail(c StateTwinCandidate, vault *SessionVault) string {
	tool := c.RecommendedTool
	if c.SuggestedProbe != nil && c.SuggestedProbe.Tool != "" {
		tool = c.SuggestedProbe.Tool
	}
	parts := make([]string, 0, 6)
	if tool != "" {
		parts = append(parts, "recommended_tool="+redactSignalText(tool))
	}
	if c.SampleID != "" {
		parts = append(parts, "sample_id="+redactSignalText(c.SampleID))
	}
	switch {
	case c.FromState != "" && c.ToState != "":
		parts = append(parts, "transition="+redactSignalText(c.FromState+"->"+c.ToState))
	case c.ToState != "":
		parts = append(parts, "transition=->"+redactSignalText(c.ToState))
	}
	fields := c.Fields
	if c.SuggestedProbe != nil && len(c.SuggestedProbe.CandidateFields) > 0 {
		fields = c.SuggestedProbe.CandidateFields
	}
	if len(fields) > 0 {
		shown := fields
		suffix := ""
		if len(shown) > 5 {
			suffix = fmt.Sprintf("(+%d)", len(shown)-5)
			shown = shown[:5]
		}
		parts = append(parts, "fields="+redactSignalText(strings.Join(shown, ",")+suffix))
	}
	if c.Delta != "" {
		parts = append(parts, "delta="+redactSignalText(truncateUTF8([]byte(c.Delta), 60)))
	}
	jars := c.SessionJars
	if c.SuggestedProbe != nil && len(c.SuggestedProbe.SessionJars) > 0 {
		jars = c.SuggestedProbe.SessionJars
	}
	// Validate each SessionVault jar label individually (never running
	// redactKeyValueAssignments over the "session_jars=" prefix itself, since
	// "session" is a credential label word in redactSignalText).
	if safeJars := stBoundedSafeStrings(jars, 4, vault); len(safeJars) > 0 {
		parts = append(parts, "session_jars="+strings.Join(safeJars, ","))
	}
	if len(parts) <= 2 && c.Subtype != "" {
		parts = append(parts, "subtype="+redactSignalText(c.Subtype))
	}
	detail := strings.Join(parts, " ")
	if vault != nil && detail != "" {
		detail = string(vault.RedactBytes([]byte(detail)))
	}
	return cleanSignalDetail(detail)
}

// stateTwinPassiveSignals converts high/medium-severity stateful business-logic
// leads from already-parsed signalRows (ordered newest-first) into bounded,
// deterministic, secret-free PassiveSignals shared identically by Traffic.Signals
// and Traffic.TaskLeads.
func stateTwinPassiveSignals(rows []*signalRow, displayHost, port string, vault *SessionVault) []PassiveSignal {
	if len(rows) == 0 {
		return nil
	}
	hasMutating := false
	for _, row := range rows {
		if row != nil && row.stateTwin != nil && stMutates(row.stateTwin.method) {
			hasMutating = true
			break
		}
	}
	if !hasMutating {
		return nil
	}
	an := newStateTwinAnalyzer(vault)
	for i := len(rows) - 1; i >= 0; i-- {
		if row := rows[i]; row != nil && row.stateTwin != nil {
			an.ingestParsed(row.stateTwin)
		}
	}
	_, tagged := an.finish(displayHost, stMaxLimit, false)
	if len(tagged) == 0 {
		return nil
	}

	byKey := make(map[string]PassiveSignal, len(tagged))
	for _, tc := range tagged {
		c := tc.cand
		if (c.Severity != "high" && c.Severity != "medium") || c.SampleID == "" {
			continue
		}
		kind := stPassiveKind(c.Kind)
		if kind == "" {
			continue
		}
		method, tmpl, ok := strings.Cut(strings.TrimSpace(c.Route), " ")
		if !ok {
			method, tmpl = "POST", c.RoutePattern
		}
		method = canonicalMethod(method)
		cleanTmpl := sanitizeSignalTemplate(redactSignalText(tmpl))
		if cleanTmpl == "" {
			cleanTmpl = "/"
		}
		sigHost := signalHostLabel(tc.host, displayHost, port)
		key := kind + "|" + sigHost + "|" + method + "|" + cleanTmpl + "|" + c.Subtype + "|state_twin"
		sig := PassiveSignal{
			Key:      key,
			Kind:     kind,
			Severity: c.Severity,
			Host:     sigHost,
			Method:   method,
			Template: cleanTmpl,
			Param:    c.Subtype,
			Context:  "state_twin",
			Detail:   stFormatPassiveDetail(c, vault),
			Count:    1,
			SampleID: c.SampleID,
		}
		if prev, exists := byKey[key]; !exists ||
			severityRank(sig.Severity) < severityRank(prev.Severity) ||
			(severityRank(sig.Severity) == severityRank(prev.Severity) && sig.SampleID < prev.SampleID) {
			byKey[key] = sig
		}
	}
	if len(byKey) == 0 {
		return nil
	}
	out := make([]PassiveSignal, 0, len(byKey))
	for _, sig := range byKey {
		out = append(out, sig)
	}
	sort.Slice(out, func(i, j int) bool {
		if ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity); ri != rj {
			return ri < rj
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].SampleID != out[j].SampleID {
			return out[i].SampleID < out[j].SampleID
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > stMaxPassiveSignals {
		out = out[:stMaxPassiveSignals]
	}
	return out
}

// StateTwinTool returns the read-only traffic_state_twin worker tool bound to scope.
func (t *Traffic) StateTwinTool(scope TaskScope) actool.CoreTool {
	return t.stateTwinTool(scope)
}

func (t *Traffic) stateTwinTool(scope TaskScope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_state_twin",
		Description: "Reconstruct per-object state transition graphs from recorded HTTP traffic and detect business-logic leads: " +
			"workflow_step_skip (out-of-order/terminal jumps), race_window_candidate (scarcity/balance/coupon mutations for RaceHTTP), " +
			"mass_assignment_candidate (server-owned response fields absent from baseline mutation bodies), and " +
			"cross_actor_state_mutation (2xx cross-actor overlaps or untested live SessionVault jars for AuthMatrix). " +
			"Read-only: sends no network requests, task-scoped, and emits no secrets, cookies, tokens, or PII.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":  map[string]any{"type": "string", "description": "Target host (bare host, host:port, or URL; includes subdomains)"},
				"limit": map[string]any{"type": "integer", "description": "Max candidates to return (default 30, max 100)"},
			},
			"required": []any{"host"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Host  string `json:"host"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report, err := t.StateTwin(ctx, StateTwinOptions{
				Host:    args.Host,
				Limit:   args.Limit,
				TaskIDs: taskIDs,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(report.Candidates) == 0 && len(report.Objects) == 0 {
				return actool.Text(fmt.Sprintf("No stateful object lifecycles or business-logic candidates observed for %s (scanned %d exchanges).",
					report.Host, report.Scanned)), nil
			}
			raw, _ := json.Marshal(report)
			return actool.Text(string(raw)), nil
		},
	})
}
