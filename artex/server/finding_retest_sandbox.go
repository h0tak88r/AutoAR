package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// retestSandboxContext gives a running retest its own runner identity and
// workspace. Only the source task's operator-approved egress is inherited;
// the finding snapshot, notes, and conversation approval pins grant no egress.
func (s *Server) retestSandboxContext(ctx context.Context, r *db.FindingRetest) (context.Context, func(), error) {
	cleanup := func() {}
	if s.sandboxMode != sandbox.ModeRequired {
		return ctx, cleanup, nil
	}
	if r.ConversationID == nil || *r.ConversationID <= 0 {
		return ctx, cleanup, errors.New("retest has no conversation")
	}
	if err := s.checkSandboxReady(ctx); err != nil {
		return ctx, cleanup, err
	}
	f, err := s.m.pg.GetFinding(r.FindingID)
	if err != nil {
		return ctx, cleanup, fmt.Errorf("load retest source: %w", err)
	}
	if f == nil {
		return ctx, cleanup, errors.New("retest source finding no longer exists")
	}
	var info agent.SandboxRunInfo
	if f.TaskID != nil {
		srcTaskID := strconv.FormatInt(*f.TaskID, 10)
		info, err = taskSandboxRunInfoChecked(s.m.pg, s.m.dir, srcTaskID)
		if err != nil {
			return ctx, cleanup, fmt.Errorf("load retest egress scope: %w", err)
		}
		pg, dir := s.m.pg, s.m.dir
		info.ResolveScope = func() ([]string, []string) {
			fresh := taskSandboxRunInfo(pg, dir, srcTaskID)
			return fresh.ScopeDomains, fresh.ScopeCIDRs
		}
	}
	info.TaskID = "retest-" + strconv.FormatInt(*r.ConversationID, 10)
	info.TaskDir = filepath.Join(s.m.dir, "tasks", info.TaskID)
	// A retest inherits only the source task's approved egress, never its
	// filesystem grants: those belong to the source task's worker identity.
	info.PinPathGrants = nil
	if s.m != nil && s.m.interceptor != nil {
		info.ReviewPathAccess = s.m.interceptor.Judge
		info.PathAccessReviewCurrent = s.m.interceptor.JudgeConfigCurrentTx
	}
	client := s.sandboxClient
	cleanup = func() {
		// The run context may already be cancelled. Delete stops the worker and
		// removes its proxy/network, preserving the retest's files for inspection.
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := client.Delete(stop, info.TaskID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
			log.Printf("[retest] sandbox cleanup %s: %v", info.TaskID, err)
		}
	}
	return agent.WithSandboxRunInfo(ctx, info), cleanup, nil
}
