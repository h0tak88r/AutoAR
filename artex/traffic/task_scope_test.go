package traffic

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func scopedTrafficTool(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("missing traffic tool %s", name)
	return nil
}

func callScopedTrafficTool(t *testing.T, ctx context.Context, tool actool.CoreTool, input string) (bool, string) {
	t.Helper()
	res, err := tool.Call(ctx, json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	return res.IsError, res.Flatten()
}

func TestScopedTrafficToolsStayWithinCallerTask(t *testing.T) {
	tr, _ := openTraffic(t)
	insert := func(id, taskID, host, path, body string) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id)
VALUES(?,1,?,'GET',?,?,200,'text/plain',0,?,'',?)`, id, host, path, "https://"+host+path, len(body), taskID); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?, 'HTTP/1.1 200 OK', ?, ?)`,
			id, "GET "+path+" HTTP/1.1\nHost: "+host, []byte{}, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	insert("task11-a", "11", "api.example.test", "/alpha", "alpha-secret-body")
	insert("task22-b", "22", "api.example.test", "/beta", "beta-secret-body")

	scope11 := func(context.Context) []int64 { return []int64{11} }
	tools := tr.ScopedTools(scope11)
	ctx := context.Background()
	search := scopedTrafficTool(t, tools, "traffic_search")
	isErr, out := callScopedTrafficTool(t, ctx, search, `{"host":"api.example.test"}`)
	if isErr || !strings.Contains(out, `"task11-a"`) || strings.Contains(out, `"task22-b"`) {
		t.Fatalf("search scope = err:%v %s", isErr, out)
	}
	get := scopedTrafficTool(t, tools, "traffic_get")
	if isErr, out = callScopedTrafficTool(t, ctx, get, `{"id":"task11-a"}`); isErr || !strings.Contains(out, "alpha-secret-body") {
		t.Fatalf("own get = err:%v %s", isErr, out)
	}
	if isErr, out = callScopedTrafficTool(t, ctx, get, `{"id":"task22-b"}`); !isErr || !strings.Contains(out, "not available in this task") || strings.Contains(out, "beta-secret-body") {
		t.Fatalf("foreign get was not refused: err:%v %s", isErr, out)
	}
	surface := scopedTrafficTool(t, tools, "traffic_surface")
	if isErr, out = callScopedTrafficTool(t, ctx, surface, `{"host":"api.example.test"}`); isErr || strings.Contains(out, "task22-b") || !strings.Contains(out, "task11-a") {
		t.Fatalf("surface leaked foreign traffic: err:%v %s", isErr, out)
	}
	diff := scopedTrafficTool(t, tools, "diff_identity")
	if isErr, out = callScopedTrafficTool(t, ctx, diff, `{"baseline_id":"task11-a","comparison_id":"task22-b"}`); !isErr || !strings.Contains(out, "not available in this task") {
		t.Fatalf("cross-task diff was not refused: err:%v %s", isErr, out)
	}

	noScope := tr.ScopedTools(func(context.Context) []int64 { return nil })
	search = scopedTrafficTool(t, noScope, "traffic_search")
	if isErr, out = callScopedTrafficTool(t, ctx, search, `{"host":"api.example.test"}`); !isErr || !strings.Contains(out, "require a task context") {
		t.Fatalf("missing task context did not fail closed: err:%v %s", isErr, out)
	}
}
