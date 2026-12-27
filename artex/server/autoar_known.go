package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// The action "known" of the tool autoar_records. Three in four checks searched the results of
// earlier ones by hand for what this answers in one call: what this hunt has recorded about a
// host, and what AutoAR has from before.

// Characters of a list of AutoAR's, and of what it has beside it. The library cuts an answer at
// 30,000, and this hunt's own part has up to half of that.
const knownPart, knownBeside = 4500, 2000

func (s *Server) knownRecords(ctx context.Context, t *Task, taskID int64, host, text string, offset int) (actool.Result, error) {
	name := agent.KnownHost(host)
	if host != "" && name == "" {
		return actool.Errorf("autoar_records: host is one host, e.g. app.example.com"), nil
	}
	if name == "" && text == "" {
		return actool.Errorf("autoar_records: known needs a host or a text"), nil
	}
	known, err := agent.KnownAbout(ctx, t.Store, name, text, offset)
	if err != nil {
		return actool.Errorf("autoar_records: " + err.Error()), nil
	}
	out := struct {
		ThisTask agent.Known     `json:"this_task"`
		Before   any             `json:"before,omitempty"`
		Tests    any             `json:"tests,omitempty"`
		Note     json.RawMessage `json:"note,omitempty"`
	}{ThisTask: known}
	if offset <= 0 {
		// What AutoAR cannot say must not hide what the hunt knows.
		ask := func(action string) any {
			var page map[string]json.RawMessage
			if err := s.autoar.callAutoAR(ctx, recordsWait, http.MethodPost, recordsPath, map[string]any{"task": taskID, "created": t.CreatedAt,
				"action": action, "text": text, "host": name, "id": 0, "offset": 0}, &page); err != nil {
				return map[string]string{"error": err.Error()}
			}
			if note := page["note"]; note != nil {
				out.Note = note
				delete(page, "note")
			}
			return shorterPage(page, action)
		}
		out.Before = ask("findings")
		if name != "" {
			out.Tests = ask("tests")
		}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(out); err != nil {
		return actool.Errorf("autoar_records: " + err.Error()), nil
	}
	return actool.Text(b.String()), nil
}

// shorterPage keeps the first rows of a list of AutoAR's, without the findings of this hunt,
// which this_task has, and says where the rest begins.
func shorterPage(page map[string]json.RawMessage, list string) map[string]any {
	out := map[string]any{}
	for k, v := range page {
		out[k] = v
		// What stands under other names has a list of its own, with its total.
		var beside map[string]any
		if json.Unmarshal(v, &beside) != nil {
			continue
		}
		if rows, ok := beside["rows"].([]any); ok {
			size := 0
			for i, row := range rows {
				b, _ := json.Marshal(row)
				if size += len(b); size > knownBeside && i > 0 {
					beside["rows"] = rows[:i]
					break
				}
			}
			out[k] = beside
		}
	}
	var rows []json.RawMessage
	if json.Unmarshal(page[list], &rows) != nil {
		return out
	}
	kept, size := []json.RawMessage{}, 0
	for i, row := range rows {
		var of struct {
			FoundBy string `json:"found_by"`
		}
		if _ = json.Unmarshal(row, &of); of.FoundBy == "this hunt" {
			continue
		}
		if size += len(row); size > knownPart && len(kept) > 0 {
			out["next_offset"] = i
			break
		}
		kept = append(kept, row)
	}
	out[list] = kept
	return out
}
