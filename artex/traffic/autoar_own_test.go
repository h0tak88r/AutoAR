package traffic

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

// The result of a command says under which numbers its own requests were recorded, and
// nothing about those of another command.
func TestCommandIsToldItsOwnRequests(t *testing.T) {
	r := newHintRunner(t)
	order := func() { r.send("GET", "/orders/7?full=1", "", 403, "No.") }
	if text := r.bash("curl http://app.test/orders/7", order); text != "" {
		t.Fatalf("ARTEX alone says %q", text)
	}
	r.tr.BashLoopGuard().TellOwnRequests()
	if text := r.bash("ls", nil); text != "" {
		t.Errorf("a command without requests: %q", text)
	}
	const head = "[recorded requests of this command: id for traffic_get, method, path, status]\n"
	other := r.tr.BashLoopGuard().BeginBashCallForIntent("7", 2, nil)
	text := r.bash("curl http://app.test/orders/7", func() {
		order()
		u, _ := url.Parse("http://app.test/of-another-check")
		r.tr.recordViewsWithCall(requestView{method: "GET", url: u, header: http.Header{}}, responseView{status: 200, header: http.Header{}}, nil, "7", other.Token(), 5)
	})
	if theirs := other.Finish(); strings.Count(theirs, "\n") != 1 || !strings.HasSuffix(theirs, " GET /of-another-check 200") {
		t.Errorf("the other command: %q", theirs)
	}
	id, _, _ := strings.Cut(strings.TrimPrefix(text, head), " ")
	if text != head+id+" GET /orders/7?full=1 403" {
		t.Fatalf("one request: %q", text)
	}
	if req, resp, err := r.tr.Get(id); err != nil || !strings.Contains(req, "/orders/7?full=1") || !strings.Contains(resp, "No.") {
		t.Errorf("%q is %q and %q, %v", id, req, resp, err)
	}

	text = r.bash("python3 list.py", func() {
		for i := range 37 {
			r.send("POST", fmt.Sprintf("/v%c", 'a'+i%26)+strings.Repeat("/ü", 200), "a=1", 200, fmt.Sprint("answer ", i))
		}
	})
	lines := strings.Split(text, "\n")
	if len(lines) != 12 || lines[11] != "and 27 more, the last is "+r.lastID() || len(text) > 5000 {
		t.Errorf("37 requests, %d bytes: %q", len(text), text)
	}
	if got := WithoutOwnRequests("two\nlines\n\n" + text + "\n<<<END>>>"); got != "two\nlines\n<<<END>>>" {
		t.Errorf("without them: %q", got)
	}

	// The path shows what the command sent, not what a rule made of it, and the host when
	// there are several.
	text = r.bash("curl -L http://app.test/a http://eu.app.test/b", func() {
		r.send("GET", "/a", "", 302, "")
		u, _ := url.Parse("http://eu.app.test/b")
		r.tr.recordViewsWithCall(requestView{method: "GET", url: u, header: http.Header{}}, responseView{status: 200, header: http.Header{}},
			[]rewrite.TraceLine{{RuleID: 3, Outcome: rewrite.OutcomeApplied}}, "7", r.call.Token(), 5)
	})
	if !strings.Contains(text, " GET app.test/a 302\n") || !strings.HasSuffix(text, " GET eu.app.test/b 200") {
		t.Errorf("two hosts: %q", text)
	}
}
