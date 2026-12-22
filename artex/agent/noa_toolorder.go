package agent

import (
	"context"
	"strings"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/noa"
)

// noaCompactor preserves NOA's context view and repairs the projected message
// order before a provider sees it.
//
// NOA can replace part of a multi-block assistant message with a synthetic
// summary user message. Reassembly can either emit that summary before the
// tool-result user message, or split one original assistant turn into multiple
// assistant fragments separated by synthetic summary messages (for example
// [tool_use A, long text, tool_use B] becoming [tool_use A], [summary],
// [tool_use B], [tool_result A, tool_result B]). Anthropic rejects both shapes
// because every tool_use must be immediately followed by its tool_result and
// all tool_result blocks must come first in the next user message.
//
// Using the original history passed to View, this wrapper reunites fragments
// from the same original assistant turn, defers any interleaved synthetic
// summaries until after that turn's tool results, and stably partitions
// consecutive user messages so matching tool_result blocks precede other
// content in original order.
type noaCompactor struct {
	harness.Compactor
	view func(context.Context, []llm.Message) []llm.Message
}

func (c *noaCompactor) View(ctx context.Context, msgs []llm.Message) []llm.Message {
	if c == nil || c.view == nil {
		return msgs
	}
	return orderNoaToolResultsWithHistory(c.view(ctx, msgs), msgs)
}

// wrapNoaToolOrder installs the projection repair after noaadapter.Enable. It
// only wraps compactors that already implement harness.ContextView, so NOA's
// optional view path is the only behavior touched.
func wrapNoaToolOrder(opts *agentcore.Options) {
	if opts == nil || opts.Compactor == nil {
		return
	}
	cv, ok := opts.Compactor.(harness.ContextView)
	if !ok {
		return
	}
	opts.Compactor = &noaCompactor{Compactor: opts.Compactor, view: cv.View}
}

// orderNoaToolResults repairs tool_result ordering in a projected view without
// original turn history.
func orderNoaToolResults(msgs []llm.Message) []llm.Message {
	return orderNoaToolResultsWithHistory(msgs, nil)
}

// orderNoaToolResultsWithHistory repairs split assistant turns using orig and
// stably partitions each contiguous user run following a tool_use turn so
// matching tool_result blocks precede any other content. It returns a new
// slice and does not mutate either input slice or any message's Content slice.
func orderNoaToolResultsWithHistory(projected, orig []llm.Message) []llm.Message {
	if len(projected) == 0 {
		return append([]llm.Message(nil), projected...)
	}

	activeOrig := orig
	if idx := llm.LastBoundaryIndex(activeOrig); idx >= 0 {
		activeOrig = activeOrig[idx+1:]
	}
	turnByCallID := indexOrigAssistantTurns(activeOrig)

	out := make([]llm.Message, 0, len(projected))
	for i := 0; i < len(projected); i++ {
		m := projected[i]
		if m.Role != llm.RoleAssistant {
			out = append(out, m)
			continue
		}

		origIdx, hasOrig := assistantOrigTurn(m, turnByCallID)
		if !hasToolUse(m) {
			leadIdx, ok := leadingThinkingTurn(projected, i, activeOrig, turnByCallID)
			if !ok {
				out = append(out, m)
				continue
			}
			origIdx, hasOrig = leadIdx, true
		}

		asstFrags := []llm.Message{m}
		var deferred []llm.Message
		nextIdx := i + 1

		if hasOrig {
			origContent := activeOrig[origIdx].Content
			if nextBlk, ok := matchOrigBlocks(m.Content, origContent, 0); ok {
				origCallIDs := messageToolUseIDs(activeOrig[origIdx])
				for j := nextIdx; j < len(projected); {
					sumStart := j
					for j < len(projected) && isNoaSummaryMessage(projected[j]) {
						j++
					}
					if j == sumStart || j >= len(projected) || projected[j].Role != llm.RoleAssistant {
						break
					}
					frag := projected[j]
					if !fragmentBelongsToTurn(frag, origIdx, turnByCallID) {
						break
					}
					nb, ok := matchOrigBlocks(frag.Content, origContent, nextBlk)
					if !ok {
						break
					}
					if !hasToolUse(frag) && !hasFollowingTurnResult(projected[j+1:], activeOrig[origIdx], nb, origIdx, turnByCallID, origCallIDs) {
						break
					}
					asstFrags = append(asstFrags, frag)
					deferred = append(deferred, projected[sumStart:j]...)
					nextBlk = nb
					nextIdx = j + 1
					j = nextIdx
				}
			}
		}

		asstMsg := mergeAssistantFragments(asstFrags)
		out = append(out, asstMsg)

		callIDs := messageToolUseIDs(asstMsg)
		userStart := nextIdx
		userEnd := userStart
		for userEnd < len(projected) && projected[userEnd].Role == llm.RoleUser {
			userEnd++
		}

		var userRun []llm.Message
		if len(deferred) == 0 {
			userRun = projected[userStart:userEnd]
		} else {
			userRun = make([]llm.Message, 0, len(deferred)+(userEnd-userStart))
			userRun = append(userRun, deferred...)
			userRun = append(userRun, projected[userStart:userEnd]...)
		}
		if len(userRun) > 0 {
			out = append(out, partitionUserToolResults(userRun, callIDs)...)
		}
		i = userEnd - 1
	}
	return out
}

func indexOrigAssistantTurns(orig []llm.Message) map[string]int {
	if len(orig) == 0 {
		return nil
	}
	turns := make(map[string]int)
	for k, m := range orig {
		if m.Role != llm.RoleAssistant {
			continue
		}
		for _, b := range m.Content {
			if b.Type == llm.BlockToolUse && b.ID != "" {
				turns[b.ID] = k
			}
		}
	}
	return turns
}

func assistantOrigTurn(m llm.Message, turnByCallID map[string]int) (int, bool) {
	if len(turnByCallID) == 0 {
		return -1, false
	}
	turn := -1
	for _, b := range m.Content {
		if b.Type != llm.BlockToolUse || b.ID == "" {
			continue
		}
		k, ok := turnByCallID[b.ID]
		if !ok {
			return -1, false
		}
		if turn == -1 {
			turn = k
		} else if turn != k {
			return -1, false
		}
	}
	return turn, turn >= 0
}

// leadingThinkingTurn recognizes a thinking-only assistant fragment separated
// by synthetic NOA summaries from the tool_use fragment of the same original
// assistant turn.
func leadingThinkingTurn(projected []llm.Message, i int, activeOrig []llm.Message, turnByCallID map[string]int) (int, bool) {
	if len(turnByCallID) == 0 || !isThinkingOnly(projected[i]) {
		return -1, false
	}
	j := i + 1
	for j < len(projected) && isNoaSummaryMessage(projected[j]) {
		j++
	}
	if j == i+1 || j >= len(projected) || projected[j].Role != llm.RoleAssistant {
		return -1, false
	}
	origIdx, ok := assistantOrigTurn(projected[j], turnByCallID)
	if !ok {
		return -1, false
	}
	nb, ok := matchOrigBlocks(projected[i].Content, activeOrig[origIdx].Content, 0)
	if !ok {
		return -1, false
	}
	if _, ok := matchOrigBlocks(projected[j].Content, activeOrig[origIdx].Content, nb); !ok {
		return -1, false
	}
	return origIdx, true
}

func fragmentBelongsToTurn(m llm.Message, origIdx int, turnByCallID map[string]int) bool {
	for _, b := range m.Content {
		if b.Type != llm.BlockToolUse || b.ID == "" {
			continue
		}
		k, ok := turnByCallID[b.ID]
		if !ok || k != origIdx {
			return false
		}
	}
	return true
}

// hasFollowingTurnResult checks that a non-tool-use assistant fragment still
// precedes a tool_result belonging to origIdx before any unrelated turn or
// user instruction appears.
func hasFollowingTurnResult(rest []llm.Message, origTurn llm.Message, nextBlk int, origIdx int, turnByCallID map[string]int, origCallIDs map[string]bool) bool {
	if len(origCallIDs) == 0 {
		return false
	}
	for k := 0; k < len(rest); k++ {
		m := rest[k]
		if isNoaSummaryMessage(m) {
			continue
		}
		if m.Role == llm.RoleAssistant {
			if !fragmentBelongsToTurn(m, origIdx, turnByCallID) {
				return false
			}
			nb, ok := matchOrigBlocks(m.Content, origTurn.Content, nextBlk)
			if !ok {
				return false
			}
			nextBlk = nb
			continue
		}
		if m.Role == llm.RoleUser {
			for ; k < len(rest) && rest[k].Role == llm.RoleUser; k++ {
				for _, b := range rest[k].Content {
					if b.Type == llm.BlockToolResult && origCallIDs[b.ToolUseID] {
						return true
					}
				}
			}
			return false
		}
		return false
	}
	return false
}

func matchOrigBlocks(frag, orig []llm.ContentBlock, startBlk int) (int, bool) {
	if len(frag) == 0 {
		return startBlk, false
	}
	pos := startBlk
	for _, b := range frag {
		found := false
		for pos < len(orig) {
			if origBlockMatches(b, orig[pos]) {
				pos++
				found = true
				break
			}
			pos++
		}
		if !found {
			return 0, false
		}
	}
	return pos, true
}

func origBlockMatches(proj, orig llm.ContentBlock) bool {
	if proj.Type != orig.Type {
		return false
	}
	switch proj.Type {
	case llm.BlockToolUse:
		return proj.ID == orig.ID && proj.Name == orig.Name
	case llm.BlockText:
		return proj.Text == orig.Text
	case llm.BlockThinking:
		return proj.Thinking == orig.Thinking && proj.Signature == orig.Signature
	case llm.BlockRedactedThinking:
		return proj.Data == orig.Data
	default:
		return false
	}
}

func mergeAssistantFragments(frags []llm.Message) llm.Message {
	if len(frags) == 1 {
		return frags[0]
	}
	total := 0
	for _, f := range frags {
		total += len(f.Content)
	}
	content := make([]llm.ContentBlock, 0, total)
	for _, f := range frags {
		content = append(content, f.Content...)
	}
	return llm.Message{Role: llm.RoleAssistant, Content: content}
}

// partitionUserToolResults stably partitions all content blocks across a
// contiguous run of user messages so tool_result blocks matching callIDs come
// first in their original relative order, followed by all remaining blocks in
// their original relative order. Already-ordered runs are returned unchanged.
func partitionUserToolResults(userRun []llm.Message, callIDs map[string]bool) []llm.Message {
	if len(userRun) == 0 || len(callIDs) == 0 {
		return userRun
	}
	ordered := true
	seenOther := false
	resultCount := 0
	for _, m := range userRun {
		for _, b := range m.Content {
			if isMatchingToolResult(b, callIDs) {
				resultCount++
				if seenOther {
					ordered = false
				}
			} else {
				seenOther = true
			}
		}
	}
	if ordered || resultCount == 0 {
		return userRun
	}

	if len(userRun) == 1 {
		m := userRun[0]
		content := make([]llm.ContentBlock, 0, len(m.Content))
		for _, b := range m.Content {
			if isMatchingToolResult(b, callIDs) {
				content = append(content, b)
			}
		}
		for _, b := range m.Content {
			if !isMatchingToolResult(b, callIDs) {
				content = append(content, b)
			}
		}
		return []llm.Message{{Role: llm.RoleUser, Content: content}}
	}

	results := make([]llm.ContentBlock, 0, resultCount)
	others := make([]llm.Message, 0, len(userRun))
	for _, m := range userRun {
		var rem []llm.ContentBlock
		hasMatch := false
		for _, b := range m.Content {
			if isMatchingToolResult(b, callIDs) {
				results = append(results, b)
				hasMatch = true
			} else {
				rem = append(rem, b)
			}
		}
		if !hasMatch {
			others = append(others, m)
		} else if len(rem) > 0 {
			others = append(others, llm.Message{Role: llm.RoleUser, Content: rem})
		}
	}

	out := make([]llm.Message, 0, 1+len(others))
	out = append(out, llm.Message{Role: llm.RoleUser, Content: results})
	out = append(out, others...)
	return out
}

func isNoaSummaryMessage(m llm.Message) bool {
	return m.Role == llm.RoleUser &&
		len(m.Content) == 1 &&
		m.Content[0].Type == llm.BlockText &&
		strings.HasPrefix(m.Content[0].Text, noa.SummaryHeader)
}

func isMatchingToolResult(b llm.ContentBlock, callIDs map[string]bool) bool {
	return b.Type == llm.BlockToolResult && callIDs[b.ToolUseID]
}

func messageToolUseIDs(m llm.Message) map[string]bool {
	var ids map[string]bool
	for _, b := range m.Content {
		if b.Type == llm.BlockToolUse && b.ID != "" {
			if ids == nil {
				ids = make(map[string]bool)
			}
			ids[b.ID] = true
		}
	}
	return ids
}

func hasToolUse(m llm.Message) bool {
	for _, b := range m.Content {
		if b.Type == llm.BlockToolUse {
			return true
		}
	}
	return false
}

func hasToolResult(m llm.Message) bool {
	for _, b := range m.Content {
		if b.Type == llm.BlockToolResult {
			return true
		}
	}
	return false
}

func isThinkingOnly(m llm.Message) bool {
	if len(m.Content) == 0 {
		return false
	}
	for _, b := range m.Content {
		if b.Type != llm.BlockThinking && b.Type != llm.BlockRedactedThinking {
			return false
		}
	}
	return true
}
