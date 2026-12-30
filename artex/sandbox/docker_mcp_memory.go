package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// A lost create may outlive its client. Count it until the container
// appears or the cleanup window expires. Keep the name for a fresh
// ownership check on retry or stop even after the reservation expires.
type pendingMCPCreate struct {
	bytes int64
	until time.Time
}

func (b *DockerBackend) notifyMCPChange() {
	if b.cfg.MCPMemoryBudgetMiB > 0 {
		b.mu.Lock()
		close(b.mcpChanged)
		b.mcpChanged = make(chan struct{})
		b.mu.Unlock()
	}
}

// Docker operations can hold cleanupMu across slow I/O. Wait for setup
// only within the caller's deadline, without leaving a goroutine behind.
func (tc *taskContainers) lockSetup(ctx context.Context) error {
	return lockUntil(ctx, &tc.cleanupMu)
}

// lockUntil takes mu, or returns the error of ctx when that ends first.
func lockUntil(ctx context.Context, mu *sync.Mutex) error {
	if mu.TryLock() {
		return nil
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			if mu.TryLock() {
				return nil
			}
		}
	}
}

// waitMCPMemory enters without locks. Success hands back cleanupMu and
// mcpStarting through creation. Never hold either while waiting for the other.
func (b *DockerBackend) waitMCPMemory(ctx context.Context, tc *taskContainers, epoch uint64, id string, mib int64) (bool, error) {
	if mib < 128 || mib > b.cfg.MCPMemoryBudgetMiB || mib > 32768 {
		return false, fmt.Errorf("%w: invalid MCP limit for memory budget", ErrBadRequest)
	}
	for {
		b.mu.Lock()
		changed := b.mcpChanged
		current := b.tasks[tc.taskID] == tc && tc.mcpEpoch == epoch
		b.mu.Unlock()
		if !current {
			return false, ErrNotFound
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case b.mcpStarting <- struct{}{}:
		}
		fits, reuse, err := b.mcpMemoryFits(ctx, id, mib<<20)
		if err == nil && fits && tc.cleanupMu.TryLock() {
			return reuse, nil
		}
		<-b.mcpStarting
		if err != nil {
			return false, err
		}
		if fits {
			// Another task can use the capacity while this task is busy.
			// Check the inventory again after the contention clears.
			if err := tc.lockSetup(ctx); err != nil {
				return false, err
			}
			tc.cleanupMu.Unlock()
			continue
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-changed:
		case <-time.After(5 * time.Second): // also notice manual removals
		}
	}
}

// Read exactly the requested Docker resource. A redirect could lose the
// label filter or turn a failed inspection into a different container's limit.
func (b *DockerBackend) mcpInventoryGET(ctx context.Context, path string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return 0, err
	}
	resp, err := b.http.Transport.RoundTrip(req)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrDockerUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("MCP memory inventory HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, decodeDockerMemoryJSON(resp.Body, 8<<20, out)
}

type mcpInspect struct {
	ID         string
	Config     struct{ Labels map[string]string }
	HostConfig struct{ Memory, MemorySwap int64 }
}

// A successful create can carry a warning that Docker ignored the limits.
// Verify the exact ID while admission is held, before the first start.
func (b *DockerBackend) verifyMCP(ctx context.Context, id string, labels map[string]string, limit int64) error {
	if len(id) != 64 || !isValidHexToken(id) {
		return fmt.Errorf("invalid MCP container ID")
	}
	var v mcpInspect
	status, err := b.mcpInventoryGET(ctx, "/containers/"+id+"/json", &v)
	if status == http.StatusNotFound {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("inspect MCP container: %w", err)
	}
	if v.ID != id || limit <= 0 || v.HostConfig.Memory != limit || v.HostConfig.MemorySwap != limit {
		return fmt.Errorf("cannot verify MCP container ID and memory limits")
	}
	for key, value := range labels {
		if v.Config.Labels[key] != value {
			return fmt.Errorf("unexpected MCP container label %s", key)
		}
	}
	return nil
}

// Count actual limits including idle sessions, failed removals and containers
// recovered with old profiles. Replacement removes the old ID before creating
// the new one, so only charge the proposed limit for that session.
func (b *DockerBackend) mcpMemoryFits(ctx context.Context, replace string, want int64) (fits, reuse bool, err error) {
	b.mu.Lock()
	pending := maps.Clone(b.mcpPending)
	b.mu.Unlock()
	now := time.Now()
	filters, _ := json.Marshal(map[string][]string{"label": {LabelManagedBy + "=" + ManagedByRunner, LabelComponent + "=" + componentMCP}})
	var list []struct {
		ID     string
		Labels map[string]string
	}
	if _, err := b.mcpInventoryGET(ctx, "/containers/json?all=true&filters="+url.QueryEscape(string(filters)), &list); err != nil {
		return false, false, err
	}
	if list == nil {
		return false, false, fmt.Errorf("cannot list MCP containers for memory budget")
	}
	managed := func(labels map[string]string) bool {
		return labels[LabelManagedBy] == ManagedByRunner && labels[LabelComponent] == componentMCP
	}
	left := (b.cfg.MCPMemoryBudgetMiB << 20) - want
	for _, c := range list {
		if !managed(c.Labels) || len(c.ID) != 64 || !isValidHexToken(c.ID) {
			return false, false, fmt.Errorf("invalid MCP container inventory entry")
		}
		var v mcpInspect
		status, err := b.mcpInventoryGET(ctx, "/containers/"+c.ID+"/json", &v)
		if status == http.StatusNotFound {
			continue // removed between list and inspect
		}
		if err != nil {
			return false, false, err
		}
		if v.ID != c.ID || !managed(v.Config.Labels) || v.HostConfig.Memory <= 0 {
			return false, false, fmt.Errorf("cannot verify MCP container memory limit")
		}
		if len(pending) != 0 {
			// The real limit supersedes the temporary reservation.
			delete(pending, mcpContainerName(v.Config.Labels[LabelTask], v.Config.Labels[labelMCPName]))
		}
		if c.ID == replace {
			reuse = v.HostConfig.Memory == want
			continue
		}
		if v.HostConfig.Memory > left {
			return false, false, nil
		}
		left -= v.HostConfig.Memory
	}
	for _, reservation := range pending {
		if now.Before(reservation.until) {
			if reservation.bytes > left {
				return false, false, nil
			}
			left -= reservation.bytes
		}
	}
	return true, reuse, nil
}
