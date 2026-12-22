package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/landlock"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// pathScopeStore persists a task's filesystem grant requests and approvals.
type pathScopeStore interface {
	ListTaskPathScopeContext(context.Context, int64) ([]db.TaskPathScope, error)
	ClaimAgentPathScopeReview(context.Context, int64, string, string, string, string) (db.TaskPathScope, bool, error)
	FinishAgentPathScopeReview(context.Context, int64, string, string, string, bool, string, *db.PathDecisionAudit, func(*sql.Tx) (bool, error)) (db.TaskPathScope, error)
	ReleaseAgentPathScopeReview(context.Context, int64, string, string, string) error
}

func newPathReviewToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// pathAccess is the worker-script counterpart of network_access: the model
// declares a directory its script needs. A valid request is first reviewed by
// the platform's LLM fallback judge; an allow becomes a grant immediately,
// while every other result (ask, deny, disabled or unavailable judge) stays
// pending for an operator. Only approved rows reach the worker's Landlock policy.
func (t *ToolSet) pathAccess() actool.CoreTool {
	// The definition - name, the text the model reads (Landlock, the already
	// allowed paths) and the schema - lives with the permission model in
	// landlock, so it cannot drift from the policy the kernel enforces. This
	// layer only records the request and reports its status.
	def := landlock.PathAccessToolDefinition()
	return writeTool(def.Name, def.Description, def.Schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var store pathScopeStore
		if t.as != nil {
			store = t.as
		}
		return declarePathAccess(ctx, t.taskID, store, in)
	})
}

func pathAccessRowResult(policy landlock.Policy, result map[string]any, clean string, row db.TaskPathScope) (actool.Result, error) {
	if row.Approved() {
		if rule, err := (sandbox.PathGrant{Path: row.Path, Access: row.Access}).LandlockRule(); err == nil {
			policy.Rules = append(policy.Rules, rule)
		}
		result["effective"] = policy.Effective(clean).String()
		result["status"] = landlock.AccessApproved
		decided := row.DecidedBy
		if decided == "" && row.ApprovedByOperator {
			decided = db.PathDecidedByHuman
		}
		if decided != "" {
			result["decided_by"] = decided
		}
		result["next_action"] = "the request was approved and recorded. Interactive sessions never receive extra grants."
		return jsonResult(result)
	}
	result["status"] = landlock.AccessApprovalPending
	result["approval_location"] = "GET /api/tasks/{id}/path-scope (POST approves a request)"
	result["next_action"] = "request recorded; wait for operator approval or do independent work. Do not poll or resubmit, and do not retry the denied command or try to reach the path another way"
	if row.DecisionReason != "" {
		result["review_reason"] = row.DecisionReason
	}
	return jsonResult(result)
}

type pathAccessArgs struct {
	Path   string `json:"path"`
	Access string `json:"access"`
	Reason string `json:"reason"`
}

// validatePathAccessJSONFields strictly validates the top-level object keys:
// only the exact lowercase names path/access/reason are allowed, and each may
// appear once. Go's decoder ignores key case, so accepting "Path" would let it
// overwrite "path" without the judge seeing the same value.
func validatePathAccessJSONFields(in []byte) error {
	dec := json.NewDecoder(bytes.NewReader(in))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("expected object key")
		}
		switch key {
		case "path", "access", "reason":
		default:
			return fmt.Errorf("unknown field %q", key)
		}
		if seen[key] {
			return fmt.Errorf("duplicate field %q", key)
		}
		seen[key] = true
		var discard json.RawMessage
		if err := dec.Decode(&discard); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func declarePathAccess(ctx context.Context, taskID int64, store pathScopeStore, in json.RawMessage) (actool.Result, error) {
	if err := validatePathAccessJSONFields(in); err != nil {
		return actool.Errorf("PATH_INVALID_INPUT: " + err.Error()), nil
	}
	var args pathAccessArgs
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&args); err != nil {
		return actool.Errorf("PATH_INVALID_INPUT: " + err.Error()), nil
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return actool.Errorf("PATH_INVALID_INPUT: expected one JSON object"), nil
	}
	args.Access = strings.ToLower(strings.TrimSpace(args.Access))
	args.Reason = strings.TrimSpace(args.Reason)
	if args.Access != landlock.PathAccessRead && args.Access != landlock.PathAccessWrite {
		return actool.Errorf("PATH_INVALID_INPUT: access must be read or write"), nil
	}
	if args.Reason == "" || len(args.Reason) > 2000 {
		return actool.Errorf("PATH_INVALID_INPUT: provide a reason (1-2000 bytes)"), nil
	}
	clean, err := landlock.ValidateGrantPath(args.Path)
	if err != nil {
		// A protected root is a refusal, not a malformed argument: say so, so
		// the model stops instead of retrying with another spelling.
		if strings.Contains(err.Error(), "may not be granted") || strings.Contains(err.Error(), "filesystem root") {
			return jsonResult(map[string]any{
				"path": args.Path, "status": landlock.AccessDenied,
				"next_action": "the worker filesystem policy never grants this root (panel data, keys, /root, /proc, /sys, /dev); do not request it again or try to bypass it with another path",
			})
		}
		return actool.Errorf("PATH_INVALID_INPUT: " + err.Error()), nil
	}
	if !SandboxRequired() {
		return actool.Errorf("PATH_POLICY_UNAVAILABLE: path_access requires the worker sandbox (ARTEX_SANDBOX=required)"), nil
	}
	info, err := CurrentSandboxRunInfo(ctx)
	if err != nil || taskID <= 0 || info.TaskID != fmt.Sprint(taskID) {
		return actool.Errorf("PATH_POLICY_UNAVAILABLE: current task policy is unavailable; do not try to bypass it"), nil
	}

	// Effective rights are the union of the base allowlist and the task's
	// approved grants. Interactive sessions use the base policy only.
	policy := landlock.WorkerPolicy()
	if store != nil {
		rows, err := store.ListTaskPathScopeContext(ctx, taskID)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("PATH_POLICY_UNAVAILABLE: cannot read task path policy: %v; no access was granted", err)), nil
		}
		for i := range rows {
			row := rows[i]
			if !row.Approved() {
				continue
			}
			rule, err := sandbox.PathGrant{Path: row.Path, Access: row.Access}.LandlockRule()
			if err == nil {
				policy.Rules = append(policy.Rules, rule)
			}
		}
	}
	want := landlock.Read
	if args.Access == landlock.PathAccessWrite {
		want = landlock.Write
	}
	effective := policy.Effective(clean)
	result := map[string]any{
		"path":                 clean,
		"access":               args.Access,
		"effective":            effective.String(),
		"connection_attempted": false,
	}
	if effective&want == want {
		result["status"] = landlock.AccessInScope
		result["next_action"] = "proceed with the script; the kernel already allows this path for this task"
		return jsonResult(result)
	}
	if store == nil {
		return actool.Errorf("PATH_POLICY_UNAVAILABLE: cannot persist an approval request; no access was granted"), nil
	}
	if err := ctx.Err(); err != nil {
		return actool.Errorf("PATH_POLICY_UNAVAILABLE: work cancelled before the path request was recorded; no access was granted"), nil
	}
	token, err := newPathReviewToken()
	if err != nil {
		return actool.Errorf("PATH_POLICY_UNAVAILABLE: cannot create a review claim; no access was granted"), nil
	}
	claimedRow, claimed, err := store.ClaimAgentPathScopeReview(ctx, taskID, clean, args.Access, args.Reason, token)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("PATH_POLICY_UNAVAILABLE: cannot record request: %v; no access was granted", err)), nil
	}
	if !claimed {
		// Another request or an operator settled the row first; report its state.
		return pathAccessRowResult(policy, result, clean, claimedRow)
	}

	releaseReview := func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = store.ReleaseAgentPathScopeReview(rctx, taskID, clean, args.Access, token)
	}
	canonical, err := json.Marshal(pathAccessArgs{Path: clean, Access: args.Access, Reason: args.Reason})
	if err != nil {
		return actool.Errorf("PATH_INVALID_INPUT: cannot serialize canonical arguments"), nil
	}
	// Automatic review first; every non-allow result (ask, deny, disabled,
	// unavailable judge or a fallback verdict) falls through to human approval.
	var allow bool
	var decisionReason string
	var audit *db.PathDecisionAudit
	var reviewDecision *intercept.Decision
	if info.ReviewPathAccess != nil {
		review, ok := info.ReviewPathAccess(ctx, "path_access", canonical)
		if ok {
			if ctx.Err() != nil {
				releaseReview()
				return actool.Errorf("PATH_POLICY_UNAVAILABLE: work cancelled before the path request was recorded; no access was granted"), nil
			}
			audit = &db.PathDecisionAudit{
				Action:           review.Action,
				Message:          review.Message,
				ProfileID:        review.ProfileID,
				ConfigDigest:     review.ConfigDigest,
				ModelInput:       review.ModelInput,
				ModelInputDigest: review.ModelInputDigest,
				ModelFallback:    review.ModelFallback,
				JudgeAnswers:     review.JudgeAnswers,
			}
			decisionReason = review.Message
			// A fallback verdict (freeform fail action) is never an automatic
			// approval: a broken or unavailable judge must go to a human.
			allow = review.Action == "allow" && !review.ModelFallback
			d := review
			reviewDecision = &d
		}
	}
	if ctx.Err() != nil {
		releaseReview()
		return actool.Errorf("PATH_POLICY_UNAVAILABLE: work cancelled before the path request was recorded; no access was granted"), nil
	}
	// Bind automatic approval to the configuration that produced the review:
	// the check runs inside the settlement transaction, so an allow cannot be
	// persisted after the operator disables or changes the judge.
	allowCheck := func(tx *sql.Tx) (bool, error) {
		if info.PathAccessReviewCurrent == nil || reviewDecision == nil {
			return false, nil
		}
		return info.PathAccessReviewCurrent(ctx, tx, *reviewDecision)
	}
	finishedRow, err := store.FinishAgentPathScopeReview(ctx, taskID, clean, args.Access, token, allow, decisionReason, audit, allowCheck)
	if err != nil {
		releaseReview()
		return actool.Errorf(fmt.Sprintf("PATH_POLICY_UNAVAILABLE: cannot record request: %v; no access was granted", err)), nil
	}
	return pathAccessRowResult(policy, result, clean, finishedRow)
}
