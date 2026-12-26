package intercept

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
)

type coordinationErrorMarks struct {
	mu     sync.Mutex
	byID   map[string]bool
	byTool map[string][]string
}

type coordinationErrorMarksKey struct{}
type coordinationCallKey struct{}

// WithCoordinationErrorMarks scopes lease-conflict tracking to one captured run.
func WithCoordinationErrorMarks(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, coordinationErrorMarksKey{}, &coordinationErrorMarks{
		byID: make(map[string]bool), byTool: make(map[string][]string),
	})
}

// WithCoordinationCall binds handler errors to a call before the SDK caps output.
func WithCoordinationCall(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, coordinationCallKey{}, id)
}

func markCoordinationError(ctx context.Context, toolName, text string) {
	if ctx == nil || text == "" {
		return
	}
	marks, _ := ctx.Value(coordinationErrorMarksKey{}).(*coordinationErrorMarks)
	if marks == nil {
		return
	}
	marks.mu.Lock()
	defer marks.mu.Unlock()
	if id, _ := ctx.Value(coordinationCallKey{}).(string); id != "" {
		marks.byID[id] = true
	} else {
		// Pre-tool hooks do not receive a call ID.
		marks.byTool[toolName] = append(marks.byTool[toolName], text)
	}
}

// ConsumeCoordinationError consumes a handler mark once, or matches an unscoped
// error by tool and text. Pass an empty tool name to skip the text fallback.
func ConsumeCoordinationError(ctx context.Context, id, toolName, output string) bool {
	if ctx == nil {
		return false
	}
	marks, _ := ctx.Value(coordinationErrorMarksKey{}).(*coordinationErrorMarks)
	if marks == nil {
		return false
	}
	marks.mu.Lock()
	defer marks.mu.Unlock()
	if marks.byID[id] {
		delete(marks.byID, id)
		return true
	}
	if toolName == "" || output == "" {
		return false
	}
	list := marks.byTool[toolName]
	for i, raw := range list {
		if raw == "" || !coordinationOutputMatches(output, raw) {
			continue
		}
		kept := make([]string, 0, len(list)-1)
		kept = append(kept, list[:i]...)
		kept = append(kept, list[i+1:]...)
		if len(kept) == 0 {
			delete(marks.byTool, toolName)
		} else {
			marks.byTool[toolName] = kept
		}
		return true
	}
	return false
}

func coordinationOutputMatches(output, raw string) bool {
	if strings.Contains(output, raw) {
		return true
	}
	quoted, err := json.Marshal(raw)
	if err != nil || len(quoted) < 2 {
		return false
	}
	escaped := string(quoted[1 : len(quoted)-1])
	return escaped != raw && strings.Contains(output, escaped)
}
