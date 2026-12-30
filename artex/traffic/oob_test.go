package traffic

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/oob"
)

func TestOBBCorrelationEndToEndAndTaskIsolation(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	store, err := oob.NewStore("http://callback.example.test")
	if err != nil {
		t.Fatal(err)
	}
	tr.SetOOBStore(store)
	probe42, err := store.Allocate("42", 7, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	host, _, err := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	client42 := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "42", false))
	resp, err := client42.Get(target.URL + "/spa/search?q=" + probe42.Token)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	// Task 43 carries task 42's token in its body; it must not bind or borrow it.
	client43 := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "43", false))
	resp, err = client43.Post(target.URL+"/spa/other", "application/x-www-form-urlencoded", strings.NewReader("x="+probe42.Token))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	origin42, err := waitExchangeID(tr, "42", "%/spa/search%")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := waitExchangeID(tr, "43", "%/spa/other%"); err != nil {
		t.Fatal(err)
	}

	cb, err := oob.Start(store, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	callbackURL := "http://" + cb.Addr() + "/oob/" + probe42.Token + "/hit?secret=TOPSECRET"
	resp, err = http.Get(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("callback status = %d", resp.StatusCode)
	}
	var interactionOrigin string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		evs := store.Interactions("42")
		if len(evs) == 1 && evs[0].OriginExchangeID != "" {
			interactionOrigin = evs[0].OriginExchangeID
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if interactionOrigin != origin42 {
		t.Fatalf("callback origin = %q, want emitting exchange %q", interactionOrigin, origin42)
	}
	if got := store.Interactions("43"); len(got) != 0 {
		t.Fatalf("task 43 observed task 42 callback: %+v", got)
	}

	rep, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: host, Limit: 50}, []int64{42})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, sig := range rep.Signals {
		if sig.Kind != "OOB_INTERACTION_CONFIRMED" {
			continue
		}
		found = true
		if sig.Severity != "high" || sig.SampleID != origin42 || !strings.Contains(sig.Detail, "origin_exchange_id="+origin42) {
			t.Fatalf("OOB signal = %+v", sig)
		}
		if strings.Contains(sig.Detail, probe42.Token) || strings.Contains(sig.Detail, "TOPSECRET") {
			t.Fatalf("callback secret leaked in OOB signal: %+v", sig)
		}
		if strings.Contains(sig.Detail, "203.0.113.9") {
			t.Fatalf("raw remote IP leaked in OOB signal: %+v", sig)
		}
	}
	if !found {
		t.Fatalf("missing OOB signal in report: %+v", rep)
	}
	foreign, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: host, Limit: 50}, []int64{43})
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range foreign.Signals {
		if sig.Kind == "OOB_INTERACTION_CONFIRMED" {
			t.Fatalf("task 43 saw task 42 OOB signal: %+v", sig)
		}
	}
}

func TestOOBPassiveSignalsSanitizeKeyUseOriginHostAndReportAmbiguity(t *testing.T) {
	st, err := oob.NewStore("http://callback.example.test")
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.Allocate("42", 1, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	if !st.IndexOutgoing("42", "ex-1", "POST", "https://app.example.test/reset/resetcode", "app.example.test:443", "/reset/resetcode", nil, []byte(p.Token)) {
		t.Fatal("origin exchange not indexed")
	}
	if _, ok := st.RecordCallback(p.Token, "GET", "/oob/"+p.Token+"/hit", "203.0.113.9:1234"); !ok {
		t.Fatal("callback not recorded")
	}
	sigs := oobPassiveSignals(st, []int64{42}, "example.test", "", true, "example.test")
	if len(sigs) != 1 {
		t.Fatalf("oob signals = %+v", sigs)
	}
	sig := sigs[0]
	if sig.Host != "app.example.test" || !strings.Contains(sig.Key, "|app.example.test|") {
		t.Fatalf("signal host/key did not keep the emitting subdomain: %+v", sig)
	}
	if strings.Contains(sig.Key, "resetcode") || strings.Contains(sig.Template, "resetcode") {
		t.Fatalf("sensitive template leaked in key/template: %+v", sig)
	}
	if sig.SampleID != "ex-1" || !strings.Contains(sig.Detail, "origin_exchange_id=ex-1") {
		t.Fatalf("unambiguous signal = %+v", sig)
	}

	if !st.IndexOutgoing("42", "ex-2", "POST", "https://app.example.test/reset/resetcode", "app.example.test:443", "/reset/resetcode", nil, []byte(p.Token)) {
		t.Fatal("reuse did not mark ambiguity")
	}
	sigs = oobPassiveSignals(st, []int64{42}, "example.test", "", true, "example.test")
	if len(sigs) != 1 {
		t.Fatalf("ambiguous oob signals = %+v", sigs)
	}
	sig = sigs[0]
	if sig.SampleID != "" || strings.Contains(sig.Detail, "origin_exchange_id=") || !strings.Contains(sig.Detail, "origin_ambiguous=true") {
		t.Fatalf("ambiguous signal still named one emitter: %+v", sig)
	}
	if !strings.Contains(sig.Key, "|ambiguous") {
		t.Fatalf("ambiguous key = %q", sig.Key)
	}
}

func TestOOBPassiveSignalsIncludeProtocolAndDNSQueryType(t *testing.T) {
	st, err := oob.NewStoreWithOptions(oob.StoreOptions{
		PublicBaseURL: "http://callback.example.test",
		DNSDomain:     "oob.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	pHTTP, err := st.Allocate("42", 1, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	pDNS, err := st.Allocate("42", 2, "xxe")
	if err != nil {
		t.Fatal(err)
	}
	if !st.IndexOutgoing("42", "ex-http", "POST", "https://app.example.test/fetch", "app.example.test:443", "/fetch", nil, []byte(pHTTP.Token)) {
		t.Fatal("HTTP origin exchange not indexed")
	}
	if !st.IndexOutgoing("42", "ex-dns", "POST", "https://app.example.test/xml", "app.example.test:443", "/xml", nil, []byte(pDNS.CallbackDomain)) {
		t.Fatal("DNS origin exchange not indexed")
	}
	if _, ok := st.RecordCallback(pHTTP.Token, "GET", "/oob/"+pHTTP.Token+"/hit", "203.0.113.9:1234"); !ok {
		t.Fatal("HTTP callback not recorded")
	}
	if _, ok := st.RecordDNSCallback(oob.DNSToken(pDNS.Token), "A", "topsecret."+pDNS.CallbackDomain, "203.0.113.10:5353"); !ok {
		t.Fatal("DNS callback not recorded")
	}

	sigs := oobPassiveSignals(st, []int64{42}, "example.test", "", true, "example.test")
	if len(sigs) != 2 {
		t.Fatalf("expected 2 passive signals, got %+v", sigs)
	}
	byOrigin := map[string]PassiveSignal{}
	for _, s := range sigs {
		byOrigin[s.SampleID] = s
	}

	httpSig, ok := byOrigin["ex-http"]
	if !ok {
		t.Fatalf("missing HTTP passive signal: %+v", sigs)
	}
	for _, want := range []string{"origin_exchange_id=ex-http", "protocol=http", "callback_method=GET", "callback_path=/oob/[token]/hit", "remote_ip="} {
		if !strings.Contains(httpSig.Detail, want) {
			t.Fatalf("HTTP signal detail missing %q: %q", want, httpSig.Detail)
		}
	}
	if strings.Contains(httpSig.Detail, "qtype=") {
		t.Fatalf("HTTP signal unexpectedly included qtype: %q", httpSig.Detail)
	}

	dnsSig, ok := byOrigin["ex-dns"]
	if !ok {
		t.Fatalf("missing DNS passive signal: %+v", sigs)
	}
	for _, want := range []string{"origin_exchange_id=ex-dns", "protocol=dns", "qtype=A", "callback_method=DNS:A", "callback_path=[sub].[token].oob.example.test", "remote_ip="} {
		if !strings.Contains(dnsSig.Detail, want) {
			t.Fatalf("DNS signal detail missing %q: %q", want, dnsSig.Detail)
		}
	}
	for _, leaked := range []string{"topsecret", pDNS.Token, oob.DNSToken(pDNS.Token), "203.0.113.10"} {
		if strings.Contains(dnsSig.Detail, leaked) {
			t.Fatalf("DNS signal leaked %q: %q", leaked, dnsSig.Detail)
		}
	}
}

func waitExchangeID(tr *Traffic, taskID, like string) (string, error) {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var id string
		err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE task_id=? AND url LIKE ? ORDER BY ts DESC LIMIT 1`, taskID, like).Scan(&id)
		if err == nil && id != "" {
			return id, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	var id string
	err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE task_id=? AND url LIKE ? ORDER BY ts DESC LIMIT 1`, taskID, like).Scan(&id)
	if err == nil && id != "" {
		return id, nil
	}
	return "", err
}
