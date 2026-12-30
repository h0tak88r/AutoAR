package server

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/oob"
	actool "github.com/Autumn-27/norma/tool"
)

func TestOOBProbeToolDisabledByDefault(t *testing.T) {
	t.Parallel()
	s := &Server{m: &Manager{}}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 77, IntentID: 5})
	in, _ := json.Marshal(map[string]any{"label": "ssrf"})
	res, err := s.oobProbeTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "disabled") {
		t.Fatalf("disabled oob_probe result = isError=%v %q", res.IsError, res.Flatten())
	}
}

func TestOOBProbeToolAllocatesTaskAndIntentScopedCallback(t *testing.T) {
	t.Parallel()
	store, err := oob.NewStore("https://oob.example.test")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{oob: &oobLink{store: store}}}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 77, IntentID: 5})
	in, _ := json.Marshal(map[string]any{"label": "ssrf"})
	res, err := s.oobProbeTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("oob_probe failed: %s", res.Flatten())
	}
	var out struct {
		Token       string `json:"token"`
		CallbackURL string `json:"callback_url"`
		Label       string `json:"label"`
		IntentID    int64  `json:"intent_id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output JSON: %v %q", err, res.Flatten())
	}
	if !strings.HasPrefix(out.Token, "oob_") || out.CallbackURL != "https://oob.example.test/oob/"+out.Token ||
		out.Label != "ssrf" || out.IntentID != 5 {
		t.Fatalf("oob_probe output = %+v", out)
	}
	if _, ok := store.RecordCallback(out.Token, "GET", "/oob/"+out.Token+"/hit", "203.0.113.5:1234"); !ok {
		t.Fatal("allocated token was not valid in its task scope")
	}
	if got := store.Interactions("78"); len(got) != 0 {
		t.Fatalf("task 78 observed task 77 probe: %+v", got)
	}
}

// Deleting or archiving a task must give its probe slots back.
func TestForgetTaskReleasesOOBProbes(t *testing.T) {
	store, err := oob.NewStore("https://oob.example.test")
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{tasks: map[string]*Task{}, oob: &oobLink{store: store}}
	gone, err := store.Allocate("77", 5, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	kept, err := store.Allocate("78", 5, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	m.forgetTask("77", 77)
	if store.ValidToken(gone.Token) || !store.ValidToken(kept.Token) {
		t.Fatalf("after deleting task 77: its token valid = %v, the token of task 78 valid = %v",
			store.ValidToken(gone.Token), store.ValidToken(kept.Token))
	}
}

func TestOOBCheckToolDisabledByDefaultAndRequiresTaskContext(t *testing.T) {
	t.Parallel()
	s := &Server{m: &Manager{}}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 77, IntentID: 5})
	res, err := s.oobCheckTool().Call(ctx, json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "disabled") {
		t.Fatalf("disabled oob_check result = isError=%v %q", res.IsError, res.Flatten())
	}

	store, err := oob.NewStoreWithOptions(oob.StoreOptions{DNSDomain: "oob.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	sEnabled := &Server{m: &Manager{oob: &oobLink{store: store}}}
	resNoTask, err := sEnabled.oobCheckTool().Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !resNoTask.IsError || !strings.Contains(resNoTask.Flatten(), "task context") {
		t.Fatalf("missing task context oob_check result = isError=%v %q", resNoTask.IsError, resNoTask.Flatten())
	}
}

func sendSimpleUDPQuery(t *testing.T, addr, qname string) {
	t.Helper()
	pkt := make([]byte, 12, 128)
	binary.BigEndian.PutUint16(pkt[0:2], 0x4242)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	for _, label := range strings.Split(strings.Trim(qname, "."), ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0, 0, 1, 0, 1) // QTYPE=A, QCLASS=IN
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	buf := make([]byte, 512)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("read udp: %v", err)
	}
}

func TestOOBEndToEndMultiProtocolProbeCallbacksCheckAndTaskIsolation(t *testing.T) {
	t.Setenv(oob.EnvMode, "on")
	t.Setenv(oob.EnvHTTPAddr, "127.0.0.1:0")
	t.Setenv(oob.EnvPublicBaseURL, "https://oob.example.test")
	t.Setenv(oob.EnvDNSAddr, "127.0.0.1:0")
	t.Setenv(oob.EnvDNSDomain, "oob.example.test")
	t.Setenv(oob.EnvDNSAnswerIP, "")

	m := &Manager{tasks: map[string]*Task{}}
	m.initOOB()
	if m.oob == nil || m.oob.store == nil || m.oob.listener == nil || m.oob.dnsListener == nil {
		t.Fatalf("expected both HTTP and DNS listeners to start, got %+v", m.oob)
	}
	defer m.oob.close()

	s := &Server{m: m}
	ctx77 := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 77, IntentID: 11})
	ctx78 := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 78, IntentID: 12})

	// Task 77 allocates a multi-protocol probe.
	probeRes, err := s.oobProbeTool().Call(ctx77, json.RawMessage(`{"label":"blind-ssrf"}`), &actool.ToolContext{})
	if err != nil || probeRes.IsError {
		t.Fatalf("oob_probe failed: err=%v res=%q", err, probeRes.Flatten())
	}
	var p77 struct {
		Token            string   `json:"token"`
		CallbackURL      string   `json:"callback_url"`
		CallbackDomain   string   `json:"callback_domain"`
		Label            string   `json:"label"`
		IntentID         int64    `json:"intent_id"`
		ProtocolsEnabled []string `json:"protocols_enabled"`
	}
	if err := json.Unmarshal([]byte(probeRes.Flatten()), &p77); err != nil {
		t.Fatal(err)
	}
	if p77.CallbackURL != "https://oob.example.test/oob/"+p77.Token ||
		p77.CallbackDomain != oob.DNSToken(p77.Token)+".oob.example.test" ||
		strings.Join(p77.ProtocolsEnabled, ",") != "dns,http" {
		t.Fatalf("unexpected oob_probe multi-protocol output: %+v", p77)
	}

	// Outgoing request from Task 77 embeds the DNS callback domain.
	if !m.oob.store.IndexOutgoing("77", "ex-77-1", "POST", "https://target.test/webhook", "target.test:443", "/webhook", nil, []byte("http://"+p77.CallbackDomain)) {
		t.Fatal("failed to correlate outgoing DNS domain")
	}

	// Real DNS callback (with secret exfil sublabel) + real HTTP callback.
	sendSimpleUDPQuery(t, m.oob.dnsListener.Addr(), "secret-leak."+p77.CallbackDomain)
	httpResp, err := http.Get("http://" + m.oob.listener.Addr() + "/oob/" + p77.Token + "/hit?token=secret123")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, httpResp.Body)
	httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusNoContent {
		t.Fatalf("HTTP callback status = %d, want 204", httpResp.StatusCode)
	}

	// Task 77 inspects correlated callbacks via oob_check (filtered by DNS token form).
	checkIn, _ := json.Marshal(map[string]any{"token": oob.DNSToken(p77.Token)})
	checkRes, err := s.oobCheckTool().Call(ctx77, checkIn, &actool.ToolContext{})
	if err != nil || checkRes.IsError {
		t.Fatalf("oob_check failed: err=%v res=%q", err, checkRes.Flatten())
	}
	var chk struct {
		ProtocolsEnabled []string           `json:"protocols_enabled"`
		ProbeCount       int                `json:"probe_count"`
		InteractionCount int                `json:"interaction_count"`
		Truncated        bool               `json:"truncated"`
		Probes           []oob.Probe        `json:"probes"`
		Interactions     []oob.Interaction  `json:"interactions"`
		ConfirmedOrigins []oob.OriginSignal `json:"confirmed_origins"`
	}
	if err := json.Unmarshal([]byte(checkRes.Flatten()), &chk); err != nil {
		t.Fatal(err)
	}
	if chk.ProbeCount != 1 || chk.InteractionCount != 2 || chk.Truncated || len(chk.Probes) != 1 || chk.Probes[0].InteractionCount != 2 {
		t.Fatalf("unexpected oob_check counts: %+v", chk)
	}
	if len(chk.ConfirmedOrigins) != 1 || chk.ConfirmedOrigins[0].OriginExchangeID != "ex-77-1" ||
		strings.Join(chk.ConfirmedOrigins[0].Protocols, ",") != "dns,http" || chk.ConfirmedOrigins[0].Count != 2 {
		t.Fatalf("unexpected confirmed_origins: %+v", chk.ConfirmedOrigins)
	}
	if strings.Contains(checkRes.Flatten(), "secret-leak") || strings.Contains(checkRes.Flatten(), "secret123") {
		t.Fatalf("oob_check leaked callback secrets: %s", checkRes.Flatten())
	}

	// Strict cross-task isolation: Task 78 cannot read Task 77's callbacks even with the exact token.
	for _, args := range []string{`{}`, string(checkIn)} {
		foreignRes, err := s.oobCheckTool().Call(ctx78, json.RawMessage(args), &actool.ToolContext{})
		if err != nil || foreignRes.IsError {
			t.Fatalf("task 78 oob_check(%s) failed: err=%v res=%q", args, err, foreignRes.Flatten())
		}
		var foreign struct {
			ProbeCount       int                `json:"probe_count"`
			InteractionCount int                `json:"interaction_count"`
			Probes           []oob.Probe        `json:"probes"`
			Interactions     []oob.Interaction  `json:"interactions"`
			ConfirmedOrigins []oob.OriginSignal `json:"confirmed_origins"`
		}
		if err := json.Unmarshal([]byte(foreignRes.Flatten()), &foreign); err != nil {
			t.Fatal(err)
		}
		if foreign.ProbeCount != 0 || foreign.InteractionCount != 0 || len(foreign.Probes) != 0 || len(foreign.Interactions) != 0 || len(foreign.ConfirmedOrigins) != 0 {
			t.Fatalf("task 78 saw task 77 OOB state via args=%s: %+v", args, foreign)
		}
	}

	// Verify limit clamping & truncation.
	for range 3 {
		if _, err := m.oob.store.Allocate("77", 11, "extra"); err != nil {
			t.Fatal(err)
		}
	}
	limRes, err := s.oobCheckTool().Call(ctx77, json.RawMessage(`{"limit":1}`), &actool.ToolContext{})
	if err != nil || limRes.IsError {
		t.Fatalf("oob_check limit=1 failed: %v %q", err, limRes.Flatten())
	}
	var limChk struct {
		ProbeCount       int               `json:"probe_count"`
		InteractionCount int               `json:"interaction_count"`
		Truncated        bool              `json:"truncated"`
		Probes           []oob.Probe       `json:"probes"`
		Interactions     []oob.Interaction `json:"interactions"`
	}
	if err := json.Unmarshal([]byte(limRes.Flatten()), &limChk); err != nil {
		t.Fatal(err)
	}
	if limChk.ProbeCount != 4 || limChk.InteractionCount != 2 || !limChk.Truncated || len(limChk.Probes) != 1 || len(limChk.Interactions) != 1 {
		t.Fatalf("unexpected limit=1 result: %+v", limChk)
	}
}

func TestOOBProbeToolDNSOnlyOmitsCallbackURL(t *testing.T) {
	t.Parallel()
	store, err := oob.NewStoreWithOptions(oob.StoreOptions{DNSDomain: "oob.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{oob: &oobLink{store: store}}}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 91, IntentID: 3})
	res, err := s.oobProbeTool().Call(ctx, json.RawMessage(`{"label":"dns-only"}`), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("DNS-only oob_probe failed: err=%v res=%q", err, res.Flatten())
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &raw); err != nil {
		t.Fatal(err)
	}
	if _, hasURL := raw["callback_url"]; hasURL {
		t.Fatalf("DNS-only oob_probe must omit callback_url, got %v", raw)
	}
	if dom, _ := raw["callback_domain"].(string); !strings.HasSuffix(dom, ".oob.example.test") {
		t.Fatalf("DNS-only oob_probe callback_domain = %q", dom)
	}
}

func TestInitOOBPartialFailureDoesNotLeakListeners(t *testing.T) {
	t.Setenv(oob.EnvMode, "on")
	t.Setenv(oob.EnvHTTPAddr, "127.0.0.1:0")
	t.Setenv(oob.EnvPublicBaseURL, "https://oob.example.test")
	t.Setenv(oob.EnvDNSAddr, "127.0.0.1:5353")
	t.Setenv(oob.EnvDNSDomain, "") // invalid partial DNS config
	t.Setenv(oob.EnvDNSAnswerIP, "")

	m := &Manager{tasks: map[string]*Task{}}
	m.initOOB()
	if m.oob != nil {
		m.oob.close()
		t.Fatalf("expected initOOB to fail closed on partial DNS config, got %+v", m.oob)
	}
}
