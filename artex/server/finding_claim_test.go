package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// classifyBody applies classifyBoundBody the way assessFindingVerification
// does for a body read from the evidence store.
func classifyBody(snap db.TrafficEvidenceSnapshot, body boundBody) boundBody {
	cl := classifyBoundBody(snap, body)
	body.claimOnly, body.outputs, body.restrictOutput = cl.note, cl.outputs, cl.restrictOutput
	return body
}

func TestCallbackReceiptIsScopedToItsEvidence(t *testing.T) {
	t.Parallel()
	callback := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 201,
	}, boundBody{text: `{"message":"payload received"}`})
	unrelated := boundBody{text: `{"message":"unrelated response"}`}

	for _, bodies := range [][]boundBody{{callback}, {callback, unrelated}} {
		status, note := assessBoundQuotes([]string{"payload received"}, bodies)
		if status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
			t.Fatalf("callback-only proof: status=%s note=%q", status, note)
		}
	}

	// A normal resource creation response is allowed to verify a finding even
	// when it uses 201. Receipt status alone is not a global rejection rule.
	created := boundBody{text: `user admin x7`}
	status, note := assessBoundQuotes([]string{"user admin x7"}, []boundBody{created})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("ordinary 201 response: status=%s note=%q", status, note)
	}
}

func TestCallbackBeaconDoesNotVerifyAndGenericJSONDoes(t *testing.T) {
	t.Parallel()
	beacon := classifyBody(db.TrafficEvidenceSnapshot{URL: "https://target.example/telemetry"},
		boundBody{text: `{"hostname":"box","user":"exec","cwd":"/workspace","env_names":["PATH"],"cmd":"id"}`})
	status, note := assessBoundQuotes([]string{"workspace"}, []boundBody{beacon})
	if status != db.VerificationUnverified || !strings.Contains(note, "beacon") {
		t.Fatalf("callback beacon: status=%s note=%q", status, note)
	}

	ordinary := classifyBody(db.TrafficEvidenceSnapshot{URL: "https://target.example/users/1"},
		boundBody{text: `{"hostname":"box","user":"admin","cwd":"/app","result":"uid=1000"}`})
	status, note = assessBoundQuotes([]string{"uid=1000"}, []boundBody{ordinary})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("ordinary application response: status=%s note=%q", status, note)
	}
}

func TestBeaconRequiresHostIdentityAndWorkspace(t *testing.T) {
	t.Parallel()
	var beacon map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"hostname":"box","user":"exec","cwd":"/workspace","env_names":["PATH"],"cmd":"id"}`), &beacon); err != nil {
		t.Fatal(err)
	}
	if !beaconObject(beacon) {
		t.Fatal("complete operator beacon not recognized")
	}
	var ordinary map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"user":"admin","env":{"PATH":"x"}}`), &ordinary); err != nil {
		t.Fatal(err)
	}
	if beaconObject(ordinary) {
		t.Fatal("generic application fields treated as an operator beacon")
	}
	var environmentOnly map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"hostname":"box","user":"exec","cwd":"/workspace","env_names":["PATH"]}`), &environmentOnly); err != nil {
		t.Fatal(err)
	}
	if beaconObject(environmentOnly) {
		t.Fatal("environment names alone were treated as an explicit beacon signal")
	}
}

func TestSystemInfoJSONWithoutBeaconSignalVerifies(t *testing.T) {
	t.Parallel()
	info := classifyBody(db.TrafficEvidenceSnapshot{URL: "https://target.example/api/system", Status: 200},
		boundBody{text: `{"hostname":"prod-db-01","user":"service","cwd":"/srv/app","env_names":["PATH"]}`})
	if info.claimOnly != "" || info.restrictOutput {
		t.Fatalf("system information JSON classified as claim: claim=%q output=%v", info.claimOnly, info.restrictOutput)
	}
	status, note := assessBoundQuotes([]string{"prod-db-01"}, []boundBody{info})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("system information JSON: status=%s note=%q", status, note)
	}

	// The same fields with an explicit telemetry signal are still a beacon,
	// wherever they are posted.
	beacon := classifyBody(db.TrafficEvidenceSnapshot{URL: "https://target.example/collect", Status: 200},
		boundBody{text: `{"hostname":"prod-db-01","user":"service","cwd":"/srv/app","env_names":["PATH"],"cmd":"id"}`})
	status, note = assessBoundQuotes([]string{"prod-db-01"}, []boundBody{beacon})
	if status != db.VerificationUnverified || !strings.Contains(note, "beacon") {
		t.Fatalf("beacon on /collect: status=%s note=%q", status, note)
	}
}

func TestCallbackClaimDoesNotRejectNonReceiptStatusesOrOtherPaths(t *testing.T) {
	t.Parallel()
	body := boundBody{text: `{"message":"result"}`}
	for _, snap := range []db.TrafficEvidenceSnapshot{
		{URL: "https://target.example/callback", Status: 200},
		{URL: "https://target.example/users", Status: 201},
	} {
		if got := callbackClaim(snap, body); got != "" {
			t.Fatalf("claim for %s status %d = %q", snap.URL, snap.Status, got)
		}
	}
}

func TestResponseStatusFallsBackToCapturedHeaders(t *testing.T) {
	t.Parallel()
	got := responseStatus(db.FindingTrafficBinding{Snapshot: db.TrafficEvidenceSnapshot{
		RespHead: "HTTP/1.1 204 No Content\nContent-Length: 0",
	}})
	if got != 204 {
		t.Fatalf("header status = %d, want 204", got)
	}
}

func TestClaimReceiptRequiresCallbackPath(t *testing.T) {
	t.Parallel()
	got := callbackClaim(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 202,
	}, boundBody{text: "accepted"})
	if got == "" || !strings.Contains(got, "receipt") {
		t.Fatalf("callback receipt claim = %q", got)
	}
}

func TestFindingVerificationKeepsUnrelatedArtifactFromPromotingCallback(t *testing.T) {
	t.Parallel()
	callback := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 201,
	}, boundBody{text: `admin session issued`})
	unrelated := boundBody{text: `ordinary server response`}
	status, note := assessBoundQuotes([]string{"admin session issued"}, []boundBody{callback, unrelated})
	if status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
		t.Fatalf("unrelated artifact promoted callback: status=%s note=%q", status, note)
	}
}

func TestTruncatedCallbackReceiptDoesNotVerify(t *testing.T) {
	t.Parallel()
	body := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 201,
	}, boundBody{text: "admin session issued", truncated: true})
	status, note := assessBoundQuotes([]string{"admin session issued"}, []boundBody{body})
	if status != db.VerificationNotAssessed || !strings.Contains(note, "incomplete") {
		t.Fatalf("truncated callback receipt: status=%s note=%q", status, note)
	}
}

// A callback body that opens a JSON object but does not parse one is a partial
// acknowledgement. It must not fall back to an unrestricted substring match,
// because the target chose that body and framing it as JSON is how a receipt is
// written.
func TestMalformedCallbackJSONDoesNotVerify(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		`{"accepted":true,"message":"payload received"`,
		`{"accepted":true,"message":"payload received"}}`,
		`{"accepted":true,"message":"payload received",}`,
		`{ "accepted": true, "message": "payload received" …`,
	} {
		body := classifyBody(db.TrafficEvidenceSnapshot{
			URL: "https://target.example/callback", Status: 200,
		}, boundBody{text: text})
		if body.claimOnly == "" {
			t.Fatalf("unreadable callback JSON was not classified: %s", text)
		}
		status, note := assessBoundQuotes([]string{"payload received"}, []boundBody{body})
		if status != db.VerificationUnverified || note == "" {
			t.Fatalf("unreadable callback JSON %s: status=%s note=%q", text, status, note)
		}
	}

	// A non-JSON body on a callback keeps the previous behaviour: without an
	// acknowledgement signal it is ordinary output.
	plain := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 200,
	}, boundBody{text: "uid=1000(admin) gid=1000"})
	status, note := assessBoundQuotes([]string{"uid=1000(admin)"}, []boundBody{plain})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("plain callback output: status=%s note=%q", status, note)
	}

	// Off a callback path an unreadable JSON object is still ordinary output.
	other := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/api/users", Status: 200,
	}, boundBody{text: `{"users":["alice"`})
	status, note = assessBoundQuotes([]string{"alice"}, []boundBody{other})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("non-callback partial JSON: status=%s note=%q", status, note)
	}
}

func TestBeaconOnAnyPathDoesNotVerify(t *testing.T) {
	t.Parallel()
	for _, rawURL := range []string{
		"https://target.example/telemetry",
		"https://target.example/collect",
		"https://target.example/api/v1/events",
	} {
		beacon := classifyBody(db.TrafficEvidenceSnapshot{URL: rawURL, Status: 200},
			boundBody{text: `{"hostname":"box","user":"exec","cwd":"/workspace","env_names":["PATH"],"cmd":"id"}`})
		status, note := assessBoundQuotes([]string{"workspace"}, []boundBody{beacon})
		if status != db.VerificationUnverified || !strings.Contains(note, "beacon") {
			t.Fatalf("beacon at %s: status=%s note=%q", rawURL, status, note)
		}
	}
}

func TestCallbackAcknowledgementWithOutputStillVerifies(t *testing.T) {
	t.Parallel()
	withOutput := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 200,
	}, boundBody{text: `{"accepted":true,"result":"uid=1000(admin)"}`})
	status, note := assessBoundQuotes([]string{"uid=1000(admin)"}, []boundBody{withOutput})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("callback body with output: status=%s note=%q", status, note)
	}

	bare := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 200,
	}, boundBody{text: `{"accepted":true,"message":"payload received"}`})
	if bare.claimOnly == "" {
		t.Fatal("acknowledgement-only body was not classified as a receipt")
	}

	// A null output field is not independent output: acknowledgement text
	// beside it stays unverified.
	nullOutput := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 200,
	}, boundBody{text: `{"accepted":true,"message":"payload received","result":null}`})
	status, note = assessBoundQuotes([]string{"payload received"}, []boundBody{nullOutput})
	if status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
		t.Fatalf("acknowledgement text beside null output: status=%s note=%q", status, note)
	}

	// A non-null output keeps the acknowledgement text ineligible while the
	// output itself still verifies.
	mixed := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 200,
	}, boundBody{text: `{"accepted":true,"message":"payload received","result":"uid=1000(admin)"}`})
	status, note = assessBoundQuotes([]string{"payload received"}, []boundBody{mixed})
	if status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
		t.Fatalf("acknowledgement text beside output: status=%s note=%q", status, note)
	}
	status, note = assessBoundQuotes([]string{"uid=1000(admin)"}, []boundBody{mixed})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("output beside acknowledgement: status=%s note=%q", status, note)
	}
}

func TestCallbackAcknowledgementKeysAreCaseInsensitive(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		`{"Accepted":true,"message":"payload received"}`,
		`{"Status":"ACCEPTED","message":"payload received"}`,
	} {
		body := classifyBody(db.TrafficEvidenceSnapshot{
			URL: "https://target.example/callback", Status: 200,
		}, boundBody{text: raw})
		if body.claimOnly == "" {
			t.Fatalf("case-varied acknowledgement was not classified as a receipt: %s", raw)
		}
		status, note := assessBoundQuotes([]string{"payload received"}, []boundBody{body})
		if status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
			t.Fatalf("%s: status=%s note=%q", raw, status, note)
		}
	}
}

func TestCallbackOutputMembersKeepSyntaxAndBoundaries(t *testing.T) {
	t.Parallel()
	pretty := "{\n" +
		"  \"accepted\": true,\n" +
		"  \"result\": \"uid=1000(admin)\"\n" +
		"}"
	body := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 200,
	}, boundBody{text: normalizeEvidenceText(pretty)})
	for _, quote := range []string{
		`"result": "uid=1000(admin)"`,
		`uid=1000(admin)`,
	} {
		status, note := assessBoundQuotes([]string{quote}, []boundBody{body})
		if status != db.VerificationVerified || note != "" {
			t.Fatalf("quote %q: status=%s note=%q", quote, status, note)
		}
	}
	status, note := assessBoundQuotes([]string{`"accepted": true`}, []boundBody{body})
	if status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
		t.Fatalf("acknowledgement member: status=%s note=%q", status, note)
	}

	separate := classifyBody(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 200,
	}, boundBody{text: `{"accepted":true,"a":"root","z":"admin"}`})
	status, note = assessBoundQuotes([]string{`"root" "admin"`}, []boundBody{separate})
	if status != db.VerificationUnverified || !strings.Contains(note, "not found") {
		t.Fatalf("cross-field quote: status=%s note=%q", status, note)
	}
}

func TestTruncatedCompleteBeaconDoesNotVerify(t *testing.T) {
	t.Parallel()
	body := classifyBody(db.TrafficEvidenceSnapshot{URL: "https://target.example/telemetry", Status: 200}, boundBody{
		text:      `{"hostname":"box","user":"exec","cwd":"/workspace","env_names":["PATH"],"cmd":"id"}` + strings.Repeat(" ", 64),
		truncated: true,
	})
	status, note := assessBoundQuotes([]string{"workspace"}, []boundBody{body})
	if status != db.VerificationNotAssessed || !strings.Contains(note, "incomplete") {
		t.Fatalf("truncated complete beacon: status=%s note=%q", status, note)
	}
}

// What stands in the part that was read stands in the whole body.
func TestTruncatedEvidenceVerifiesFromItsPrefix(t *testing.T) {
	t.Parallel()
	body := boundBody{text: "user admin: x7 end of dump", truncated: true}
	status, note := assessBoundQuotes([]string{"user admin: x7 end of dump"}, []boundBody{body})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("truncated matching quote: status=%s note=%q", status, note)
	}

	mixed := classifyBody(db.TrafficEvidenceSnapshot{URL: "https://target.example/callback", Status: 200}, boundBody{
		text: `{"accepted":true,"message":"payload received","result":"uid=1000(admin)"}`, truncated: true,
	})
	for quote, want := range map[string]string{
		"uid=1000(admin)":  db.VerificationVerified,
		"payload received": db.VerificationNotAssessed,
	} {
		if status, note := assessBoundQuotes([]string{quote}, []boundBody{mixed}); status != want {
			t.Fatalf("truncated acknowledgement with output, %q: status=%s note=%q, want %s", quote, status, note, want)
		}
	}
}

// The read cap can cut a beacon before it parses. As long as every member that
// was read belongs to a beacon, the rest may complete one.
func TestCutBeaconDoesNotVerify(t *testing.T) {
	t.Parallel()
	const quote = "alice@box"
	cases := []struct {
		name, text string
		truncated  bool
		want       string
	}{
		{"cut in a value", `{"user":"alice@box","hostname":"box","cwd":"/workspace","cmd":"id; AAAA`, true, db.VerificationNotAssessed},
		{"cut before the signal", `{"user":"alice@box","env":{"PATH":"/bin`, true, db.VerificationNotAssessed},
		{"cut after a value", `{"user":"alice@box"`, true, db.VerificationNotAssessed},
		{"cut after a comma", `{"user":"alice@box",`, true, db.VerificationNotAssessed},
		{"cut in a name", `{"user":"alice@box","host`, true, db.VerificationNotAssessed},
		{"other members", `{"user":"alice@box","hostname":"box","rows":["AAAA`, true, db.VerificationVerified},
		{"lines of objects", `{"user":"alice@box"} {"user":"bob@box"} {"user":"car`, true, db.VerificationVerified},
		{"not JSON", `{user: alice@box, AAAA`, true, db.VerificationVerified},
		{"incomplete but read to the end", `{"user":"alice@box","cmd":"id`, false, db.VerificationVerified},
	}
	for _, tc := range cases {
		body := classifyBody(db.TrafficEvidenceSnapshot{URL: "https://target.example/collect", Status: 200},
			boundBody{text: tc.text, truncated: tc.truncated})
		if status, note := assessBoundQuotes([]string{quote}, []boundBody{body}); status != tc.want {
			t.Errorf("%s: status=%s note=%q, want %s", tc.name, status, note, tc.want)
		}
	}

	long := `{"user":"alice@box","hostname":"box","cwd":"/workspace","cmd":"` + strings.Repeat("A", verificationReadCap) + `"}`
	if status, note := assessResponse(t, "https://target.example/collect", "HTTP 200\n", []byte(long), quote); status != db.VerificationNotAssessed {
		t.Errorf("beacon longer than the read cap: status=%s note=%q", status, note)
	}

	cut := classifyBody(db.TrafficEvidenceSnapshot{URL: "https://target.example/callback", Status: 200},
		boundBody{text: `{"accepted":true,"result":"alice@box`, truncated: true})
	if status, note := assessBoundQuotes([]string{quote}, []boundBody{cut}); status != db.VerificationNotAssessed {
		t.Errorf("cut callback acknowledgement: status=%s note=%q", status, note)
	}
}

func TestTruncatedBodyDoesNotVetoCompleteProofs(t *testing.T) {
	t.Parallel()
	truncated := boundBody{text: "unrelated partial response", truncated: true}
	complete := boundBody{text: "user admin: x7 end of dump"}
	status, note := assessBoundQuotes([]string{"user admin: x7 end of dump"}, []boundBody{truncated, complete})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("complete proof beside truncated body: status=%s note=%q", status, note)
	}
}

func TestUnmatchedQuoteStaysNotAssessedBesideTruncatedEvidence(t *testing.T) {
	t.Parallel()
	truncated := boundBody{text: "partial response", truncated: true}
	complete := boundBody{text: "ordinary response"}
	status, note := assessBoundQuotes([]string{"missing proof quote"}, []boundBody{truncated, complete})
	if status != db.VerificationNotAssessed || !strings.Contains(note, "incomplete") {
		t.Fatalf("missing quote beside truncated body: status=%s note=%q", status, note)
	}
}

func TestVerificationBindingRequiresAdmissibleTrafficProvenance(t *testing.T) {
	t.Parallel()
	snapshot := db.TrafficEvidenceSnapshot{
		SourceTrafficID: "traffic-1", CapturedAt: 1700000000,
		URL: "https://target.example/users", Method: "GET", Status: 200,
		ReqHash: strings.Repeat("a", 64), RespHash: strings.Repeat("b", 64),
	}.Normalize()
	snapshot.ID = db.TrafficSnapshotID(snapshot)
	valid := db.FindingTrafficBinding{Role: "proof", SnapshotID: snapshot.ID, Snapshot: snapshot}

	cases := []struct {
		name    string
		mutate  func(*db.FindingTrafficBinding)
		errText string
	}{
		{"plain traffic", func(*db.FindingTrafficBinding) {}, ""},
		{"rewritten traffic", func(b *db.FindingTrafficBinding) {
			b.Snapshot.Rewritten = true
			b.Snapshot.RewriteRuleIDs = []int64{4, 8}
		}, ""},
		{"rewritten traffic without rule ids", func(b *db.FindingTrafficBinding) {
			b.Snapshot.Rewritten = true
		}, ""},
		{"missing source", func(b *db.FindingTrafficBinding) { b.Snapshot.SourceTrafficID = " " }, "source"},
		{"missing identity", func(b *db.FindingTrafficBinding) { b.SnapshotID = "" }, "identity"},
		{"binding mismatch", func(b *db.FindingTrafficBinding) { b.SnapshotID = strings.Repeat("c", 64) }, "identities differ"},
		{"content mismatch", func(b *db.FindingTrafficBinding) { b.Snapshot.URL = "https://other.example/users" }, "contents"},
		{"orphan rewrite provenance", func(b *db.FindingTrafficBinding) { b.Snapshot.RewriteRuleIDs = []int64{4} }, "unrewritten"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binding := valid
			tc.mutate(&binding)
			err := validateVerificationBinding(binding)
			if tc.errText == "" {
				if err != nil {
					t.Fatalf("admissible binding rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.errText) {
				t.Fatalf("error = %v, want text %q", err, tc.errText)
			}
		})
	}
}
