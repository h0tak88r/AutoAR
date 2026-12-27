package traffic

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What a person records for a hunt in a linked browser is there for the agents of this hunt and
// on its Traffic page, and it is no request of the hunt itself.
func TestRecordedForAHunt(t *testing.T) {
	tr, _ := openTraffic(t)
	large := strings.Repeat("a long page of the shop ", maxInlineBody/24+2) + "at-the-very-end"
	record := func(task int64, path, body string) {
		t.Helper()
		e := ExternalExchange{Method: "GET", URL: "https://shop.example.test" + path, Status: 200, ResponseHeaders: map[string]string{"content-type": "text/plain"}, ResponseBody: body}
		err := tr.RecordLinked(task, e)
		if task == 0 {
			err = tr.RecordExternal(e)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	record(7, "/orders", "order-of-seven")
	record(7, "/large", large)
	record(8, "/other", "order-of-eight")
	record(0, "/nobody", "order-of-nobody")

	ctx := context.Background()
	of := func(task int64, tool, input string) (bool, string) {
		t.Helper()
		return callScopedTrafficTool(t, ctx, scopedTrafficTool(t, tr.ScopedTools(func(context.Context) []int64 { return []int64{task} }), tool), input)
	}
	ids := map[string]string{}
	rows, err := tr.DB().Query(`SELECT url_template, id, task_id FROM exchanges`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var path, id, task string
		if err := rows.Scan(&path, &id, &task); err != nil {
			t.Fatal(err)
		}
		if task != "" {
			t.Errorf("%s counts as a request of hunt %s", path, task)
		}
		ids[path] = id
	}

	for task, want := range map[int64][]string{7: {"/orders", "/large"}, 8: {"/other"}, 9: nil} {
		_, found := of(task, "traffic_search", `{"host":"shop.example.test","limit":10}`)
		_, shape := of(task, "traffic_surface", `{"host":"shop.example.test"}`)
		for path, id := range ids {
			in := strings.Contains(strings.Join(want, " "), path)
			if strings.Contains(found, id) != in || strings.Contains(shape, path) != in {
				t.Errorf("hunt %d, %s: found %s, routes %s", task, path, found, shape)
			}
			if refused, out := of(task, "traffic_get", `{"id":"`+id+`"}`); refused == in {
				t.Errorf("hunt %d reads %s: %s", task, path, out[:min(len(out), 200)])
			}
		}
		if _, n, err := tr.Page(PageQuery{TaskID: strconv.FormatInt(task, 10), RespMin: -1, RespMax: -1}, 0, 10); err != nil || n != len(want) {
			t.Errorf("Traffic of hunt %d: %d rows, %v", task, n, err)
		}
	}
	var hash string
	if err := tr.DB().QueryRow(`SELECT hash FROM blob_refs WHERE exchange_id=?`, ids["/large"]).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	blob, _ := json.Marshal(map[string]any{"hash": hash, "offset": len(large) - 100})
	if refused, out := of(7, "traffic_blob", string(blob)); refused || !strings.Contains(out, "at-the-very-end") {
		t.Errorf("the long body: %s", out)
	}
	if refused, _ := of(8, "traffic_blob", string(blob)); !refused {
		t.Error("another hunt reads the long body")
	}
	if ok, err := tr.ExchangeExistsForTask(ctx, 7, ids["/orders"]); ok || err != nil {
		t.Errorf("it proves a finding of the hunt: %v %v", ok, err)
	}

	// The mark goes with its exchange, and one that takes the same id starts without it.
	if err := tr.insertExchange(ids["/orders"], time.Now().Unix(), "shop.example.test", "GET", "/new", "https://shop.example.test/new", 200, "", 0, 0, "", storedBody{}, "", storedBody{}); err != nil {
		t.Fatal(err)
	}
	if refused, out := of(7, "traffic_get", `{"id":"`+ids["/orders"]+`"}`); !refused {
		t.Errorf("a new exchange has the mark of the old one: %s", out)
	}
	if _, err := tr.DeleteHost("shop.example.test"); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM autoar_recorded`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d marks are left, %v", left, err)
	}
}
