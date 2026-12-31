package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// objectiveTemplatesSeedSetting records that the built-in objective templates
// have been offered once. Like the intercept-rule seeds, the marker is what
// keeps a deleted built-in deleted and an edited one untouched: after the
// first seed the rows belong to the operator, and startup never writes them
// again. A future template set ships under a new marker (…_v2) and inserts
// only its own rows.
const objectiveTemplatesSeedSetting = "objective_templates_seed_v1"

// builtinObjectiveTemplate is one seeded starting objective. The goal text is
// a starting point for the operator to review and narrow, not a scope grant:
// every template carries a scope placeholder that must be filled in before a
// task is created from it.
type builtinObjectiveTemplate struct {
	name        string
	description string
	goal        string
}

// builtinObjectiveTemplates is the seeded library (#2086). Each goal follows
// the same shape — scope placeholder, what to test, success criteria, limits
// and stop conditions, evidence expectations — and stays bounded: no
// destructive action without operator approval, and the configured
// rate/noise limits always apply.
var builtinObjectiveTemplates = []builtinObjectiveTemplate{
	{
		name:        "Web application baseline",
		description: "Built-in objective template. Baseline review of one web application: surface mapping, authentication and authorization, injection, XSS, and security headers. Replace the <...> placeholders before starting.",
		goal: `Scope: <application URL(s) and the accounts/roles provided for testing>. Replace every <...> placeholder before starting; do not test anything outside this scope.

Objective: establish a baseline security picture of the application in scope.

Test areas:
- Map the reachable surface: routes, forms, file uploads, and third-party integrations actually used by the application.
- Authentication and authorization: unauthenticated access to protected pages, and whether one role can reach another role's functions or data.
- Injection and XSS: reflected, stored, and DOM-based, using harmless markers rather than payloads that change stored data for other users.
- Security headers and cookie flags on authenticated and unauthenticated responses.

Success criteria: every area above is either covered with evidence or explicitly reported as not applicable/unreachable, and each confirmed issue is reproducible from the recorded requests.

Limits and stop conditions: no destructive actions (deleting or corrupting data, locking accounts, changing other users' state) without explicit operator approval; respect the configured rate/noise limits; stop and report if the application shows instability, if testing would affect real users, or if the reachable surface turns out to be outside the stated scope.

Evidence: for each finding, keep the request/response pair that proves it, the account/role used, and a short note on impact; for areas with no finding, record what was tried so coverage is auditable.`,
	},
	{
		name:        "API security review",
		description: "Built-in objective template. Review of one HTTP API: authentication, object-level authorization (IDOR/BOLA), mass assignment, rate limiting, and error handling. Replace the <...> placeholders before starting.",
		goal: `Scope: <API base URL, version, and the accounts/roles provided for testing>. Replace every <...> placeholder before starting; do not test anything outside this scope.

Objective: check whether the API enforces authentication and per-object authorization on every endpoint in scope.

Test areas:
- Authentication: missing, expired, or malformed credentials on each endpoint family; whether any endpoint answers without them.
- Object-level authorization (IDOR/BOLA): with two accounts, request each account's objects using the other account's credentials, including nested and batch endpoints.
- Mass assignment: add fields the client should not control (role, owner, status, price) to create/update requests and verify they are ignored or rejected.
- Rate limiting and error handling: confirm limits exist on sensitive endpoints without flooding them, and that errors do not leak stack traces, internal paths, or other tenants' data.

Success criteria: each endpoint family in scope has an explicit verdict for authentication and object-level authorization, and every confirmed gap is shown with the two accounts' contrasting responses.

Limits and stop conditions: no destructive actions (deleting or corrupting data, changing other users' state) without explicit operator approval; respect the configured rate/noise limits and never run a load or brute-force test to prove a missing limit — a small, bounded sample is enough; stop and report on instability or on responses containing data outside the provided accounts.

Evidence: for each finding, keep the paired request/response evidence (owner vs. other account), the endpoint and object ids used, and the expected vs. actual status/body; note endpoints that behaved correctly so coverage is auditable.`,
	},
	{
		name:        "Authentication and session review",
		description: "Built-in objective template. Review of login, session lifecycle, password reset, and MFA flows for one application. Replace the <...> placeholders before starting.",
		goal: `Scope: <application URL and the test accounts provided, including any MFA enrollment available for testing>. Replace every <...> placeholder before starting; do not test anything outside this scope.

Objective: verify that authentication and session handling resist account takeover and session misuse.

Test areas:
- Login flow: credential-stuffing defenses (rate limiting, lockout or delay) sampled with a small bounded number of attempts, username enumeration via response or timing differences, and error messages that reveal which factor failed.
- Session lifecycle: session id rotation after login and after privilege change, cookie flags, idle/absolute timeout behavior, and whether logout and password change invalidate other sessions.
- Password reset: token entropy, expiry, single use, invalidation after use or after a new request, and whether reset links leak through referrers or logs you can observe.
- MFA: enrollment and recovery flows, whether MFA can be skipped by calling later steps directly, and whether recovery codes are single-use.

Success criteria: each flow above has an explicit verdict, and any bypass or enumeration issue is reproduced end to end with the provided accounts only.

Limits and stop conditions: no destructive actions without explicit operator approval, and no attempts against accounts that were not provided for testing; respect the configured rate/noise limits — prove missing throttling with a small sample, never a flood; stop and report if an account locks, if real user data appears, or if a flow would require social engineering or mailbox access beyond the provided accounts.

Evidence: record the full request sequence for each finding (including token/session values before and after, redacted in the report), timestamps for expiry claims, and the exact responses that show enumeration or bypass.`,
	},
	{
		name:        "JWT review",
		description: "Built-in objective template. Review of JWT issuance and validation for one application or API: algorithm handling, key management, claim validation, and expiry. Replace the <...> placeholders before starting.",
		goal: `Scope: <application/API URL and the accounts provided; where tokens are issued and where they are accepted>. Replace every <...> placeholder before starting; do not test anything outside this scope.

Objective: verify that tokens are issued and validated so they cannot be forged, confused, or replayed beyond their intended lifetime.

Test areas:
- Algorithm handling: "none" algorithm, algorithm confusion between asymmetric and symmetric verification, and tokens whose header names an unexpected algorithm or key id.
- Key handling: weak or guessable signing secrets (offline check against a small wordlist only), key id injection (path traversal, SQL, or URL values in kid), and whether public keys or JWKS endpoints expose more than intended.
- Claim validation: issuer, audience, subject, and role/permission claims — whether modifying a claim without re-signing, or replaying a token against a different service/audience, is rejected.
- Expiry and revocation: expired tokens, tokens used after logout or password change, and refresh-token rotation/reuse behavior.

Success criteria: each validation property above is confirmed or shown broken with a concrete token pair (original vs. modified) and the server's contrasting responses.

Limits and stop conditions: no destructive actions without explicit operator approval, and no forging tokens for accounts that were not provided — a modified token is only ever presented to prove it is rejected, or accepted against the provided test account; respect the configured rate/noise limits; stop and report if a token grants access beyond the provided accounts' intended privileges in a way that would expose real user data — record the proof minimally and do not explore further.

Evidence: keep the original and modified tokens (redacted in the report), the exact header/claim diff, and the request/response pair for each verdict.`,
	},
	{
		name:        "Recon and attack surface (passive-first)",
		description: "Built-in objective template. Passive-first mapping of the attack surface for one domain or organization scope: subdomains, exposed services, and forgotten endpoints. Replace the <...> placeholders before starting.",
		goal: `Scope: <root domain(s) and any explicitly in-scope hosts; note anything explicitly out of scope>. Replace every <...> placeholder before starting; do not test anything outside this scope.

Objective: build an accurate, evidence-backed inventory of the in-scope attack surface, passive sources first.

Test areas:
- Passive discovery first: certificate transparency, DNS records, public code/search references, and archived URLs for the in-scope domains.
- Subdomain and host inventory: resolve what passive sources found, group by likely owner/purpose, and flag hosts that look forgotten (old staging, admin, or test names).
- Exposed services: for confirmed in-scope hosts only, identify listening services and their versions with light-touch checks.
- Forgotten endpoints: old API versions, debug/health endpoints, and backup or config files referenced by the discovered surface.

Success criteria: an inventory where every entry states how it was found (passive source or active check), whether it resolves/responds, and a short risk note; anything uncertain is marked unverified rather than assumed in scope.

Limits and stop conditions: passive sources before any active probing; no destructive actions, no exploitation, and no credential attempts in this task — discovery only; respect the configured rate/noise limits and keep active checks minimal (no broad port scans or directory brute-forcing without operator approval); stop and report if a host appears to belong to a third party or to fall outside the stated scope, and do not probe it further.

Evidence: for each inventory entry, keep the source (query/record/URL) or the request/response that confirmed it, with timestamps, so the inventory can be re-checked without repeating the noise.`,
	},
	{
		name:        "GraphQL review",
		description: "Built-in objective template. Review of one GraphQL endpoint: introspection, per-resolver authorization, and batching/depth abuse resistance. Replace the <...> placeholders before starting.",
		goal: `Scope: <GraphQL endpoint URL and the accounts/roles provided for testing>. Replace every <...> placeholder before starting; do not test anything outside this scope.

Objective: verify that the GraphQL endpoint enforces authorization per field/resolver and resists query-shape abuse.

Test areas:
- Introspection and schema exposure: whether introspection is enabled for unauthenticated and low-privilege callers, and what the schema reveals about mutations and admin fields.
- Per-resolver authorization: with two accounts, query and mutate each account's objects as the other account, including fields reachable only through nested selections.
- Batching and depth abuse: batched operations, deeply nested or cyclic queries, and alias-based amplification — sampled small to prove whether limits exist, never to load the server.
- Error handling and suggestions: whether errors leak internal details or field suggestions that expose hidden schema.

Success criteria: every sensitive query/mutation family in the schema has an explicit authorization verdict, and abuse limits are confirmed present or shown absent with a bounded sample.

Limits and stop conditions: no destructive mutations (deleting or corrupting data, changing other users' state) without explicit operator approval — prove a mutation is reachable with the least state-changing variant available, or stop at the authorization check; respect the configured rate/noise limits; stop and report on instability, timeouts, or responses containing data outside the provided accounts.

Evidence: keep the exact query/mutation documents and variables for each verdict, the account used, and the contrasting responses between owner and other account.`,
	},
	{
		name:        "Business logic review",
		description: "Built-in objective template. Review of one application's core workflows: step bypass, race conditions, and price/quantity tampering. Replace the <...> placeholders before starting.",
		goal: `Scope: <application URL, the workflow(s) in scope (e.g. checkout, booking, transfer), and the accounts/payment methods provided for testing>. Replace every <...> placeholder before starting; do not test anything outside this scope.

Objective: check whether the workflow enforces its rules server-side, in order, and under concurrency.

Test areas:
- Workflow bypass: skip, repeat, or reorder steps (payment, approval, verification) and call later steps directly; confirm the server, not the client, tracks state.
- Price/quantity tampering: modify amounts, quantities, discounts, and currency in requests and verify totals are recomputed server-side.
- Race conditions: submit the same state-changing request concurrently a small bounded number of times (coupon reuse, balance spend, one-time action) and check for double-spend or duplicate effects.
- Limits and quotas: negative or zero quantities, boundary values, and whether per-user limits hold across sessions.

Success criteria: each rule the workflow claims to enforce has an explicit verdict, and every confirmed bypass is reproduced with the smallest transaction that proves it.

Limits and stop conditions: no destructive actions without explicit operator approval and no real financial transactions — use only the provided test accounts/payment methods and stop before any step that would charge, ship, or notify real parties; respect the configured rate/noise limits and keep race samples small; stop and report if a test creates state that cannot be undone with the provided accounts, or if other users' data or orders appear.

Evidence: record the full request sequence with amounts/state before and after each step, the concurrent request set and responses for race claims, and how the resulting state was verified.`,
	},
	{
		name:        "Retest and verification",
		description: "Built-in objective template. Verify that a previously reported finding is fixed, with before/after evidence. Replace the <...> placeholders before starting.",
		goal: `Scope: <application/API URL, the account(s) provided, and the original finding reference (id/title) with its original proof>. Replace every <...> placeholder before starting; do not test anything outside this scope.

Objective: confirm whether the reported issue is actually fixed, without widening into a new assessment.

Test areas:
- Replay the original proof exactly as reported and record the current response.
- Try the closest variants of the original technique (same endpoint/parameter family, encoding or method variations) to check the fix addresses the root cause, not just the reported payload.
- Check for regressions the fix may have introduced in the same flow (legitimate use still works with the provided accounts).
- If the fix is partial or bypassable, characterize precisely what still works and what no longer does.

Success criteria: a clear verdict — fixed, partially fixed, or not fixed — backed by before/after evidence for the original proof and each variant tried.

Limits and stop conditions: no destructive actions without explicit operator approval, and no expanding scope to unrelated findings — note anything unrelated briefly for a separate task instead of pursuing it; respect the configured rate/noise limits; stop and report if the original proof would now affect real users or data beyond the provided accounts.

Evidence: side-by-side before/after request/response pairs (original proof vs. current result), the variant list with individual outcomes, and the regression check result.`,
	},
}

// seedObjectiveTemplates inserts the built-in objective templates once, on
// first startup after upgrade (or on a fresh install). It runs under the
// schema advisory lock in Open, so concurrent instances cannot seed twice.
//
// The template inserts and the marker setting commit in one transaction, so
// no other instance ever sees a partial seed: a failure rolls everything
// back and retries on the next start, and a row an operator deletes can
// never be resurrected by a retry of a seed that had not recorded its
// marker yet (the advisory lock serializes seeders, not template CRUD).
// ON CONFLICT (nkey) DO NOTHING means a pre-existing user template that
// happens to share a built-in's name is kept as-is and never marked
// built-in, and once the marker is set, user edits and deletions of the
// seeded rows are final — nothing is overwritten or resurrected.
func (d *DB) seedObjectiveTemplates() error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("seed objective templates: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful Commit
	var v string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, objectiveTemplatesSeedSetting).Scan(&v)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("seed objective templates: read marker: %w", err)
	}
	if v == "done" {
		return nil
	}
	for _, tmpl := range builtinObjectiveTemplates {
		if _, err := tx.Exec(`
INSERT INTO task_templates(name, nkey, description, goal, builtin)
VALUES ($1, $2, $3, $4, true)
ON CONFLICT (nkey) DO NOTHING`,
			tmpl.name, taskTemplateNKey(tmpl.name), tmpl.description, tmpl.goal); err != nil {
			return fmt.Errorf("seed objective template %q: %w", tmpl.name, err)
		}
	}
	if _, err := tx.Exec(insertSettings+"($1, $2)"+updateSettings,
		objectiveTemplatesSeedSetting, "done"); err != nil {
		return fmt.Errorf("seed objective templates: write marker: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("seed objective templates: commit: %w", err)
	}
	return nil
}
