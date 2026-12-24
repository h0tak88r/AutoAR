package agent

import (
	"log"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// interruptedToolResult is the result Norma records for a call that was still
// running when its run was cancelled.
const interruptedToolResult = "tool execution interrupted"

const interruptedMaxCalls = 10

// interruptedCallsNote tells a resumed worker which tool calls of its previous run
// it has no complete result of. Norma writes a reply to the transcript once all its
// calls have ended, so a run that was cut off leaves no trace of its last calls in
// the conversation it resumes: the worker would send them again without knowing
// that they ran. The recorded activity still has them. It returns "" when nothing
// is missing. A read error only costs the note.
func interruptedCallsNote(ts *db.ExplorationStore, intentID int64, history []llm.Message) string {
	calls, err := interruptedCalls(ts, intentID, history)
	if err != nil {
		log.Printf("[worker] intent #%d: cannot read the interrupted tool calls: %v", intentID, err)
		return ""
	}
	if len(calls) == 0 {
		return ""
	}
	env := newDataEnvelope()
	return "\n\n[Interrupted tool calls (code-owned)]: your previous run was cut off. The calls below were started in it, and did not end or their results are not in the conversation above. " +
		"Before you send again a call that changes something, on the target or in your records, check whether it already took effect. A call that only reads can be run again." +
		env.intro() + "\n\n" + env.wrap("interrupted_calls", "- "+strings.Join(calls, "\n- "))
}

// interruptedCalls describes, oldest first, the recorded calls of an intent that
// are newer than its conversation, and those of the last turn of the conversation
// that were cancelled while they ran. The activity decides which those are: a tool
// that ends just after the cancellation can leave a partial output in the
// conversation, which reads like a result.
func interruptedCalls(ts *db.ExplorationStore, intentID int64, history []llm.Message) ([]string, error) {
	lastTurn := map[string]bool{} // every known call -> whether it is of the last turn with calls
	for _, m := range history {
		if uses := m.ToolUses(); len(uses) > 0 {
			for id := range lastTurn {
				lastTurn[id] = false
			}
			for _, u := range uses {
				lastTurn[u.ID] = true
			}
		}
	}
	var calls []string
	err := eachRecordedCall(ts, intentID, func(c recordedCall) bool {
		last, known := lastTurn[c.useID]
		if known && !last {
			return false // from here on the worker has every result
		}
		if known && c.result != callNoResult {
			return true
		}
		status := " [ended, result lost]"
		switch c.result {
		case callNoResult:
			status = " [no result: it may or may not have taken effect]"
		case callFailed:
			status = " [failed, result lost]"
		}
		calls = append(calls, describeCall(c.name, c.input)+status)
		return len(calls) < interruptedMaxCalls
	})
	slices.Reverse(calls)
	return calls, err
}
