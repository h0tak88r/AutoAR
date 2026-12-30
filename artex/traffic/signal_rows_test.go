package traffic

import (
	"slices"
	"testing"
)

// A scan that was cut short does not call a route a decoy or untried: the exchange
// that says otherwise can be among the missing ones.
func TestPartialFoldLeavesOutWhatIsReadFromAbsence(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	recordGuessedApp(t, tr, "7")
	recordDeceptionExchange(t, tr, "7", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
	readLeads(t, tr, 7, domains("app.example.test"))
	refs := tr.leads.states[7].hosts[leadWindowKey{host: "app.example.test", port: "80"}].refs
	rows := make([]*signalRow, len(refs))
	for i, r := range refs {
		rows[i] = r.row
	}
	decoys := func(partial bool) (bool, int) {
		fold := foldSignalRows(rows, "", "", partial, nil, nil)
		return slices.ContainsFunc(fold.signals, func(s PassiveSignal) bool { return s.Kind == "SUSPECTED_DECOY_TRAP" }), len(fold.deception.Marks)
	}
	if signal, marks := decoys(false); !signal || marks != len(rows) {
		t.Fatalf("complete: decoy signal %v, %d marks", signal, marks)
	}
	if signal, marks := decoys(true); signal || marks != 0 {
		t.Fatalf("partial: decoy signal %v, %d marks", signal, marks)
	}
}

func TestSignalURLPort(t *testing.T) {
	t.Parallel()
	for u, want := range map[string]string{
		"https://app.test/a": "443", "ws://app.test": "80", "http://app.test:8080/a:1": "8080", "https://[::1]/": "443", "https://[::1]:8443/": "8443",
		"https://alice:hunter2@app.test/a": "443", "https://alice:p@s:s@app.test/": "443", "https://alice:hunter2@app.test:8443?m=a@b:1": "8443",
	} {
		if got := signalURLPort(u); got != want {
			t.Errorf("%s: port %q, want %q", u, got, want)
		}
	}
}

// Two exchanges hold the same lead once.
func TestRowsShareTheirSignals(t *testing.T) {
	t.Parallel()
	a, b := PassiveSignal{Kind: "error_leak", Template: "/a", SampleID: "x-1"}, PassiveSignal{Kind: "error_leak", Template: "/a", SampleID: "x-2"}
	if rowSignal(a) != rowSignal(b) {
		t.Fatal("the lead is kept for each exchange")
	}
}

// A 403 to somebody says that a route checks credentials as much as a 401 does.
func TestForgedJWTOnARouteThatForbids(t *testing.T) {
	t.Parallel()
	forged := "Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.\n"
	for status, want := range map[int]string{401: "high", 403: "high", 404: "low"} {
		tr, _ := openTraffic(t)
		insertRow(t, tr, leadRow{id: "x-1", task: "7", host: "app.test", path: "/admin", ts: 1, reqHead: forged},
			leadRow{id: "x-2", task: "7", host: "app.test", path: "/admin", ts: 2, status: status})
		got := readLeads(t, tr, 7, domains("app.test"))
		i := slices.IndexFunc(got, func(s PassiveSignal) bool { return s.Kind == "weak_jwt" && s.Context == "alg_none" })
		if i < 0 || got[i].Severity != want {
			t.Errorf("status %d: %+v, want severity %s", status, got, want)
		}
	}
}
