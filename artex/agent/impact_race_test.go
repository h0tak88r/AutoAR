package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

type raceAnswer struct {
	status int
	body   string
	head   string // "Name: value"
}

// testBatch is a batch of one repeated request with the ids r-0, r-1 and so on.
func testBatch(method string, perRound int, answers ...raceAnswer) *raceBatch {
	requests := make([]wire.RawHTTPRequest, perRound)
	for i := range requests {
		requests[i] = wire.RawHTTPRequest{Method: method, URL: "https://app.test/redeem"}
	}
	attempts := make([]wire.RawHTTPResult, len(answers))
	for i, a := range answers {
		attempts[i] = wire.RawHTTPResult{ExchangeID: fmt.Sprint("r-", i), StatusCode: a.status, RequestHead: []byte(method + " /redeem HTTP/1.1"), RequestBody: []byte("code=A"), ResponseBody: []byte(a.body)}
		if name, value, ok := strings.Cut(a.head, ": "); ok {
			attempts[i].Headers = []wire.Header{{Name: name, Value: value}}
		}
	}
	return newRaceBatch("7", requests, attempts)
}

// raceCite cites the attempts of a batch as proof.
func raceCite(b *raceBatch, attempts ...int) []citedExchange {
	var out []citedExchange
	for _, i := range attempts {
		x := post(cite("proof", "https://app.test/redeem", b.attempts[i].status, "x"), "code=A")
		x.ID, x.race = b.attempts[i].exchangeID, b
		out = append(out, x)
	}
	return out
}

func TestImpactRace(t *testing.T) {
	t.Parallel()
	ok, no := raceAnswer{status: 200, body: `{"credit":10,"id":41}`}, raceAnswer{status: 409, body: "used"}
	ok2 := raceAnswer{status: 200, body: `{"credit":10,"id":42}`}
	control := func(status int) citedExchange {
		return post(cite("baseline", "https://app.test/redeem", status, "used"), "code=A")
	}
	unknown := post(cite("proof", "https://app.test/redeem", 200, "x"), "code=A")
	other := testBatch("POST", 2, ok, ok2)
	other.attempts[1].request[0]++
	mixed := testBatch("POST", 2, ok, no)
	mixed.attempts[1].request[0]++
	two := testBatch("POST", 5, ok, no, ok, ok2, no)
	for i := range 2 {
		two.attempts[i].request[0]++
	}
	once := raceCite(testBatch("POST", 2, ok, no), 0, 1)
	supporting, inBatch := control(409), control(409)
	otherMethod, otherAddress, otherBody := control(409), control(409), control(409)
	otherMethod.Method, otherAddress.URL, otherBody.Body = "PUT", "https://app.test/redeem?x=1", []byte("code=B")
	supporting.role, inBatch.race = "supporting", testBatch("POST", 2, no, no)
	runImpactTests(t, []impactTest{
		{"accepted twice in a round", "Race condition", impactOK, raceCite(testBatch("POST", 3, ok, ok2, no), 0, 1)},
		{"accepted twice, the control is refused", "Race condition", impactOK, append(raceCite(testBatch("POST", 2, ok, ok2), 0, 1), control(409))},
		{"accepted twice with a redirect", "CWE-362", impactOK, raceCite(testBatch("POST", 3, raceAnswer{303, "", "Location: /done"}, raceAnswer{303, "", "Location: /done"}, no), 0)},
		{"accepted twice, the others are a bad request", "Race condition", impactOK, raceCite(testBatch("POST", 3, ok, ok2, raceAnswer{status: 400}), 0, 1)},
		{"accepted twice, other ids", "Race condition", impactOK, raceCite(testBatch("POST", 3, raceAnswer{status: 200, body: "id a1b2c3d4e5f6"}, raceAnswer{status: 200, body: "id f6e5d4c3b2a1"}, no), 0, 1)},
		{"accepted twice, sent in other pieces", "Race condition", impactOK, raceCite(testBatch("POST", 3, raceAnswer{200, "4\r\npaid\r\n0\r\n\r\n", "Transfer-Encoding: chunked"}, raceAnswer{200, "2\r\npa\r\n2\r\nid\r\n0\r\n\r\n", "Transfer-Encoding: chunked"}, no), 0, 1)},
		{"accepted twice without a refusal", "Race condition", impactDoubt, raceCite(testBatch("POST", 2, ok, ok2), 0, 1)},
		{"the control is accepted", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 2, ok, ok2), 0, 1), control(200))},
		{"the control is asked to log in", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 2, ok, ok2), 0, 1), control(401))},
		{"the refused request is no baseline", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 2, ok, ok2), 0, 1), supporting)},
		{"the control comes from a batch", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 2, ok, ok2), 0, 1), inBatch)},
		{"the control is another request", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 2, ok, ok2), 0, 1), cite("baseline", "https://app.test/redeem", 409, "used"))},
		{"the control has another method", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 2, ok, ok2), 0, 1), otherMethod)},
		{"the control has another address", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 2, ok, ok2), 0, 1), otherAddress)},
		{"the control has another body", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 2, ok, ok2), 0, 1), otherBody)},
		{"the others hit a rate limit", "Race condition", impactDoubt, raceCite(testBatch("POST", 3, ok, ok2, raceAnswer{status: 429}), 0, 1)},
		{"the others took too long", "Race condition", impactDoubt, raceCite(testBatch("POST", 3, ok, ok2, raceAnswer{status: 408}), 0, 1)},
		{"the others fail", "Race condition", impactDoubt, raceCite(testBatch("POST", 3, ok, ok2, raceAnswer{status: 500}), 0, 1)},
		{"twice to the login", "Race condition", impactDoubt, raceCite(testBatch("POST", 3, raceAnswer{302, "", "Location: /login"}, raceAnswer{302, "", "Location: /login"}, no), 0, 1)},
		{"two kinds of success", "Race condition", impactDoubt, raceCite(testBatch("POST", 3, ok, raceAnswer{status: 200, body: "already used"}, no), 0, 1)},
		{"two statuses of success", "Race condition", impactDoubt, raceCite(testBatch("POST", 3, ok, raceAnswer{status: 202, body: ok.body}, no), 0, 1)},
		{"redirects to two pages", "Race condition", impactDoubt, raceCite(testBatch("POST", 3, raceAnswer{303, "", "Location: /done"}, raceAnswer{303, "", "Location: /used"}, no), 0, 1)},
		{"two short words", "Race condition", impactDoubt, raceCite(testBatch("POST", 3, raceAnswer{status: 200, body: "added"}, raceAnswer{status: 200, body: "faded"}, no), 0, 1)},
		{"two answers in an unknown coding", "Race condition", impactDoubt, raceCite(testBatch("POST", 3, raceAnswer{200, "paid", "Content-Encoding: zz"}, raceAnswer{200, "used", "Content-Encoding: zz"}, no), 0, 1)},
		{"reading twice", "Race condition", impactDoubt, raceCite(testBatch("GET", 3, ok, ok2, no), 0, 1)},
		{"reading twice, in small letters", "Race condition", impactDoubt, raceCite(testBatch("get", 3, ok, ok2, no), 0, 1)},
		{"asking twice for the head", "Race condition", impactDoubt, raceCite(testBatch("HEAD", 3, ok, ok2, no), 0, 1)},
		{"asking twice for the options", "Race condition", impactDoubt, raceCite(testBatch("OPTIONS", 3, ok, ok2, no), 0, 1)},
		{"two requests", "Race condition", impactDoubt, append(raceCite(other, 0, 1), control(409))},
		{"once in two rounds", "Race condition", impactRefuse, raceCite(testBatch("POST", 2, no, no, ok, no), 0, 2)},
		{"once in each round", "Race condition", impactDoubt, raceCite(testBatch("POST", 2, ok, no, ok, no), 0, 2)},
		{"once in each of two batches", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 2, ok, no), 0), raceCite(testBatch("POST", 2, ok, no), 0)...)},
		{"once, the lowest and the highest refusal", "Race condition", impactRefuse, raceCite(testBatch("POST", 3, ok, raceAnswer{status: 400}, raceAnswer{status: 499}), 0)},
		{"once, the refused one is another request", "Race condition", impactDoubt, raceCite(mixed, 0)},
		{"never", "Race condition", impactDoubt, raceCite(testBatch("POST", 2, no, no), 0)},
		{"more wrong codes than anyone may try", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 6, no, no, no, no, no, no), 0, 5), control(429))},
		{"once, the others to the login", "Race condition", impactDoubt, raceCite(testBatch("POST", 2, ok, raceAnswer{302, "", "Location: /login"}), 0)},
		{"once, one attempt has no answer", "Race condition", impactDoubt, raceCite(testBatch("POST", 2, ok, raceAnswer{}), 0)},
		{"once, one attempt fails", "Race condition", impactDoubt, raceCite(testBatch("POST", 2, ok, raceAnswer{status: 500}), 0)},
		{"once, and another batch", "Race condition", impactOK, append(raceCite(testBatch("POST", 2, ok, no), 0), raceCite(testBatch("POST", 3, ok, ok2, no), 0)...)},
		{"once, and an unknown batch", "Race condition", impactDoubt, append(raceCite(testBatch("POST", 2, ok, no), 0), unknown)},
		{"an unknown batch, and once", "Race condition", impactDoubt, append([]citedExchange{unknown}, raceCite(testBatch("POST", 2, ok, no), 0)...)},
		{"an unknown batch between two attempts", "Race condition", impactDoubt, []citedExchange{once[0], unknown, once[1]}},
		{"unknown batch", "Race condition", impactDoubt, []citedExchange{unknown}},
		{"another request of the batch was accepted twice", "Race condition", impactDoubt, raceCite(two, 0)},
		{"that request", "Race condition", impactOK, raceCite(two, 2)},
		{"only a baseline", "Race condition", impactDoubt, []citedExchange{control(409)}},
	})
}

// Two requests are the same only when they are sent alike.
func TestNewRaceBatchTellsRequestsApart(t *testing.T) {
	t.Parallel()
	base := func() (wire.RawHTTPRequest, wire.RawHTTPResult) {
		return wire.RawHTTPRequest{Method: "POST", URL: "https://app.test/a"}, wire.RawHTTPResult{StatusCode: 200, RequestHead: []byte("h"), RequestBody: []byte("b")}
	}
	for name, change := range map[string]func(*wire.RawHTTPRequest, *wire.RawHTTPResult){
		"":     func(*wire.RawHTTPRequest, *wire.RawHTTPResult) {},
		"url":  func(r *wire.RawHTTPRequest, _ *wire.RawHTTPResult) { r.URL += "b" },
		"head": func(_ *wire.RawHTTPRequest, a *wire.RawHTTPResult) { a.RequestHead = []byte("x") },
		"body": func(_ *wire.RawHTTPRequest, a *wire.RawHTTPResult) { a.RequestBody = []byte("x") },
	} {
		req, res := base()
		req2, res2 := base()
		change(&req2, &res2)
		b := newRaceBatch("7", []wire.RawHTTPRequest{req, req2}, []wire.RawHTTPResult{res, res2})
		if same := b.attempts[0].request == b.attempts[1].request; same != (name == "") {
			t.Errorf("%q: the same request: %v", name, same)
		}
	}
}

// Two answers that differ only far behind their beginning count as one answer: to
// compare more would hold the tool for seconds.
func TestNewRaceBatchComparesABoundedAnswer(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", maxRaceAnswer)
	for body, same := range map[string]bool{long[1:] + "y": false, long + "y": true} {
		b := testBatch("POST", 2, raceAnswer{status: 200, body: long + "z"}, raceAnswer{status: 200, body: body})
		if got := b.attempts[0].answer == b.attempts[1].answer; got != same {
			t.Errorf("an answer of %d bytes: the same %v, want %v", len(body), got, same)
		}
	}
}

func TestRaceRegistryBounds(t *testing.T) {
	t.Parallel()
	var r raceRegistry
	add := func(task, id string) {
		r.add(&raceBatch{task: task, attempts: []raceAttempt{{exchangeID: id}}})
	}
	add("2", "other")
	for i := range maxRaceBatchesPerTask + 1 {
		add("1", fmt.Sprint(i))
	}
	if r.find("1", "0") != nil || r.find("1", "1") == nil || r.find("1", fmt.Sprint(maxRaceBatchesPerTask)) == nil {
		t.Error("a full task does not drop its oldest batch")
	}
	if r.find("2", "other") == nil || r.find("1", "other") != nil || len(r.batches) != maxRaceBatchesPerTask+1 {
		t.Error("a full task drops or shows the batches of another")
	}
	for i := range maxRaceBatches {
		add(fmt.Sprint("t", i), "x")
	}
	if len(r.batches) != maxRaceBatches || r.find("2", "other") != nil || r.find("t0", "x") == nil {
		t.Errorf("%d batches are kept", len(r.batches))
	}
}

func TestDropRaceBatches(t *testing.T) {
	for _, task := range []string{"990001", "990002"} {
		raceBatches.add(&raceBatch{task: task, attempts: []raceAttempt{{exchangeID: "e"}}})
	}
	DropRaceBatches(990001)
	if raceBatches.find("990001", "e") != nil || raceBatches.find("990002", "e") == nil {
		t.Error("the batches of the wrong task were dropped")
	}
	DropRaceBatches(990002)
}

func TestRaceRegistryConcurrency(t *testing.T) {
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			task := int64(980000 + i%2)
			for n := range 200 {
				raceBatches.add(&raceBatch{task: fmt.Sprint(task), attempts: []raceAttempt{{exchangeID: "e"}}})
				if b := raceBatches.find(fmt.Sprint(task), "e"); b != nil {
					b.wonOnce()
				}
				if n%50 == 0 {
					DropRaceBatches(task)
				}
			}
		})
	}
	wg.Wait()
	DropRaceBatches(980000)
	DropRaceBatches(980001)
}

// The tool fills the registry, and the check of a report finds it there.
func TestRaceHTTPToolRemembersItsBatch(t *testing.T) {
	var used atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if used.Add(1) > 2 {
			w.WriteHeader(http.StatusConflict)
			return
		}
		fmt.Fprint(w, "credited")
	}))
	defer srv.Close()
	const task = 970001
	defer DropRaceBatches(task)
	rec := &fakeWireRecorder{}
	in, _ := json.Marshal(map[string]any{"single": map[string]any{"method": "POST", "url": srv.URL + "/redeem", "body": "code=A"}, "count": 4})
	res, err := NewToolSet(nil, "worker").raceHTTPTool().Call(wireTestContext(fmt.Sprint(task), []string{"127.0.0.1/32"}, rec), in, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("race: %v %s", err, res.Flatten())
	}
	b := raceBatches.find(fmt.Sprint(task), rec.ids[0])
	if b == nil || len(b.attempts) != 4 || raceBatches.find("970002", rec.ids[0]) != nil {
		t.Fatalf("the batch is not known: %+v", b)
	}
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(task)
	x := post(cite("", srv.URL+"/redeem", 200, "credited"), "code=A").AccessExchange
	x.ID = rec.ids[0]
	ts.SetFindingRecorder(exchangeRecorder{x: x})
	if v := ts.checkFindingImpact(t.Context(), db.RecordFindingInput{VulnClass: "Race condition", Name: "x"}, []db.TrafficRef{{TrafficID: x.ID, Role: "proof"}}); v != (impactVerdict{}) {
		t.Errorf("the check does not find the batch: %+v", v)
	}
	if v := judgeRace([]citedExchange{{role: "proof", AccessExchange: traffic.AccessExchange{ID: rec.ids[0]}, race: b}}); v != (impactVerdict{}) {
		t.Errorf("two accepted attempts of four: %+v %+v", v, b.attempts)
	}
}
