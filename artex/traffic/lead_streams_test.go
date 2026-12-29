package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The planner's leads of a stream are those of a full scan. The messages are read
// again when there is a new one, and only then.
func TestTaskLeadsReadStreamMessages(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	targets := domains("ws.test", "sse.test")
	_, send := openWS(t, tr, "ws.test", "/live")
	send("s2c hello")
	if got := readLeads(t, tr, 7, targets); len(got) != 0 {
		t.Fatalf("leads %+v", got)
	}
	want := func(when string, leads ...string) {
		t.Helper()
		if got := streamLeads(readLeads(t, tr, 7, targets)); !slices.Equal(got, leads) {
			t.Fatalf("%s: %q, want %q", when, got, leads)
		}
	}
	const key, trace = "secret_leak aws_access_key websocket_s2c/response_body", "error_disclosure python_traceback websocket_s2c/stack_trace"
	send("s2c AKIAIOSFODNN7EXAMPLE")
	want("a key", key)
	sameAsFullScan(t, tr, 7, targets, "a key")
	send("s2c Traceback (most recent call last):")
	want("a trace", trace, key)
	sameAsFullScan(t, tr, 7, targets, "a trace")
	checkSize(t, tr.leads.states[7])

	if _, err := tr.DB().Exec(`UPDATE stream_messages SET payload='hello'`); err != nil {
		t.Fatal(err)
	}
	want("nothing new", trace, key)
	send("s2c bye")
	want("one more message")
	checkSize(t, tr.leads.states[7])

	send("s2c AKIAIOSFODNN7EXAMPLE")
	want("the key again", key)
	if _, err := tr.DeleteHostsExact([]string{"ws.test"}); err != nil {
		t.Fatal(err)
	}
	want("deleted")
}

func TestTaskLeadsStreamBounds(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	targets := domains("many.test", "other.test")
	leads := func(host string) int {
		t.Helper()
		return len(streamLeads(readLeads(t, tr, 7, domains(host))))
	}
	_, send := openWS(t, tr, "many.test", "/oldest")
	send("s2c AKIAIOSFODNN7EXAMPLE")
	for i := range streamSignalExchanges {
		openWS(t, tr, "many.test", fmt.Sprintf("/live/x%d", i))
	}
	if n := leads("many.test"); n != 0 {
		t.Fatalf("stream %d from the newest gave %d leads", streamSignalExchanges+1, n)
	}

	// Each host has a budget for a pass. The next one reads the stream that it left out
	// and the one that it cut short, but not the one that is too long alone.
	const key, full = "s2c AKIAIOSFODNN7EXAMPLE", streamSignalBytes / signalMaxBodyParse
	filler := func(n int) []string {
		return slices.Repeat([]string{"s2c " + strings.Repeat("y", signalMaxBodyParse)}, n)
	}
	_, leftOut := openWS(t, tr, "many.test", "/left-out")
	leftOut(key)
	_, cutShort := openWS(t, tr, "many.test", "/cut-short")
	cutShort(append([]string{key}, filler(1)...)...)
	_, flood := openWS(t, tr, "many.test", "/flood")
	flood(filler(full - 1)...)
	_, tooLong := openWS(t, tr, "other.test", "/too-long")
	tooLong(append([]string{key}, filler(full)...)...)
	if got, unfinished, err := tr.TaskLeads(t.Context(), 7, targets, signalMaxLimit); len(streamLeads(got)) != 0 || unfinished != 1 || err != nil {
		t.Fatalf("the first pass: %q, %d unfinished, %v", streamLeads(got), unfinished, err)
	}
	if got := streamLeads(readLeads(t, tr, 7, targets)); len(got) != 2 {
		t.Fatalf("the second pass: %q", got)
	}
	if _, err := tr.DB().Exec(`UPDATE stream_messages SET payload='', payload_blob='' WHERE payload_blob <> ''`); err != nil {
		t.Fatal(err)
	}
	if got := streamLeads(readLeads(t, tr, 7, targets)); len(got) != 2 {
		t.Fatalf("the long stream was read again without a new message: %q", got)
	}
}

// Streams that are busy enough to take the whole budget at every pass do not keep the
// others of their host from being read. A host is not finished before all are.
func TestTaskLeadsReadStreamsBesideBusyOnes(t *testing.T) {
	t.Parallel()
	big := "s2c " + strings.Repeat("y", signalMaxBodyParse)
	for busy := 1; busy <= 3; busy++ {
		tr, _ := openTraffic(t)
		_, quiet := openWS(t, tr, "ws.test", "/quiet")
		quiet("s2c AKIAIOSFODNN7EXAMPLE")
		var sends []func(...string)
		for i := range busy {
			_, send := openWS(t, tr, "ws.test", fmt.Sprintf("/busy/x%d", i))
			send(slices.Repeat([]string{big}, streamSignalBytes/signalMaxBodyParse)...)
			sends = append(sends, send)
		}
		read := func() (int, int) {
			got, unfinished, err := tr.TaskLeads(t.Context(), 7, domains("ws.test"), signalMaxLimit)
			if err != nil {
				t.Fatal(err)
			}
			return len(streamLeads(got)), unfinished
		}
		for pass := range busy + 2 {
			leads, unfinished := read()
			if (leads == 1) != (pass >= busy) || pass < busy && unfinished != 1 {
				t.Fatalf("%d busy streams, pass %d: %d leads, %d unfinished", busy, pass, leads, unfinished)
			}
			for _, send := range sends {
				send(big)
			}
		}
		for range busy {
			read()
		}
		if leads, unfinished := read(); leads != 1 || unfinished != 0 {
			t.Fatalf("%d streams that were busy: %d leads, %d unfinished", busy, leads, unfinished)
		}
	}
}

// A stream that had to wait has its turn, and then no advantage over the others.
func TestTaskLeadsStreamWaitEnds(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	big := "s2c " + strings.Repeat("y", signalMaxBodyParse)
	_, older := openWS(t, tr, "ws.test", "/older")
	_, newer := openWS(t, tr, "ws.test", "/newer")
	for _, send := range []func(...string){older, newer} {
		send(slices.Repeat([]string{big}, streamSignalBytes/signalMaxBodyParse)...)
	}
	read := func() int {
		got, _, err := tr.TaskLeads(t.Context(), 7, domains("ws.test"), signalMaxLimit)
		if err != nil {
			t.Fatal(err)
		}
		return len(streamLeads(got))
	}
	read() // the newer one takes the budget
	read() // the older one takes it
	older(big)
	newer("s2c AKIAIOSFODNN7EXAMPLE")
	if leads := read(); leads != 1 {
		t.Fatalf("the older stream was read before the newer one: %d leads", leads)
	}
}

// A round that ends while messages are read has the leads of the exchanges, and says
// that it is not finished.
func TestTaskLeadsOutOfTimeInAStream(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	insertRow(t, tr, secretRow(1, "7", "ws.test", "/a"), secretRow(2, "7", "quiet.test", "/b"))
	_, send := openWS(t, tr, "ws.test", "/live")
	send("s2c AKIAIOSFODNN7EXAMPLE")
	targets := domains("ws.test", "quiet.test")
	st, err := tr.leads.state(7)
	if err != nil {
		t.Fatal(err)
	}
	st.setTargets([]leadTarget{{host: "ws.test"}, {host: "quiet.test"}})
	// The state as it is when the rows are parsed and the messages come next.
	if err := st.index(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	for {
		ids, gen := st.nextRows()
		if len(ids) == 0 {
			break
		}
		rows, err := st.parse(t.Context(), ids)
		if err != nil {
			t.Fatal(err)
		}
		st.keep(rows, false, gen)
	}
	for _, tgt := range st.targets {
		res, ready := st.result(tgt, tgt.host, 1, 0, nil)
		if len(res.signals) != 1 || ready != (tgt.host == "quiet.test") {
			t.Fatalf("%s before its messages are read: ready %v, %+v", tgt.host, ready, res.signals)
		}
	}
	if got := readLeads(t, tr, 7, targets); len(got) != 3 {
		t.Fatalf("the next round: %+v", got)
	}
}

// A stored message that is missing hides no other, and is read once it is back.
func TestTaskLeadsReadALostStreamMessageLater(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	_, send := openWS(t, tr, "lost.test", "/live")
	send("s2c Traceback (most recent call last):", "s2c "+strings.Repeat("z", maxStreamInline)+" AKIAIOSFODNN7EXAMPLE")
	blobs, err := filepath.Glob(filepath.Join(tr.dir, "_blobs", "sha256", "*", "*.bin"))
	if err != nil || len(blobs) != 1 {
		t.Fatalf("blobs = %v, %v, want one", blobs, err)
	}
	if err := os.Rename(blobs[0], blobs[0]+".away"); err != nil {
		t.Fatal(err)
	}
	if got := streamLeads(readLeads(t, tr, 7, domains("lost.test"))); len(got) != 1 {
		t.Fatalf("leads without the message: %q", got)
	}
	if err := os.Rename(blobs[0]+".away", blobs[0]); err != nil {
		t.Fatal(err)
	}
	if got := streamLeads(readLeads(t, tr, 7, domains("lost.test"))); len(got) != 2 {
		t.Fatalf("leads with the message back: %q", got)
	}
}

// What stands at the end of a long script is a low lead. The planner lists none, so
// nothing is read or decoded for it.
func TestTaskLeadsLeaveTheEndOfAScript(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	script := strings.Repeat("a", 2*signalMaxBodyParse) + "\n//# sourceMappingURL=app.js.map"
	insertRow(t, tr, leadRow{id: "x-1", task: "7", host: "app.test", path: "/app.js", ts: 1, respHead: "Content-Type: application/javascript\n", respBody: script})
	if got := hostSignals(t, tr, "app.test"); len(got) != 1 || got[0].Kind != "sourcemap_exposed" || got[0].Severity != "low" {
		t.Fatalf("the scan of the tool: %+v", got)
	}
	if got := readLeads(t, tr, 7, domains("app.test")); len(got) != 0 {
		t.Fatalf("the planner: %+v", got)
	}
}
