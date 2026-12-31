package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// seedStreamFlow writes a stream that has ended as the recorder leaves it: a
// recorded length, no response body, and the messages apart. Each message
// starts with its direction, "c2s " or "s2c ".
func seedStreamFlow(t *testing.T, s *Server, taskID int64, id, contentType, respHead, reqBody string, messages ...string) {
	t.Helper()
	status, kind := 200, 0
	if contentType == "websocket" {
		status, kind = 101, 1
	}
	tx, err := s.m.traffic.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	sent, received := len(reqBody), 0
	for i, m := range messages {
		direction, payload := m[:3], m[4:]
		if direction == "c2s" {
			sent += len(payload)
		} else {
			received += len(payload)
		}
		exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES(?,?,1,?,?,?,?)`, id, i+1, direction, kind, len(payload), []byte(payload))
	}
	exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1,'evidence.local','GET','/live','http://evidence.local/live',?,?,?,?,'',?)`,
		id, status, contentType, sent, received, fmt.Sprint(taskID))
	exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body) VALUES(?,'GET /live HTTP/1.1',?,?)`, id, respHead, []byte(reqBody))
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// A quote of a received message verifies the finding from the bind to the
// report. What the client sent is no word of the target.
func TestVerificationQuotesFromStreamMessages(t *testing.T) {
	const wsHead, sseHead = "HTTP/1.1 101 Switching Protocols\n", "HTTP 200\nContent-Type: text/event-stream\n"
	// Together more than one side of a snapshot holds, so the oldest go.
	long := []string{"s2c the oldest answer of all"}
	for range 1100 {
		long = append(long, "s2c "+strings.Repeat("z", 4096))
	}
	long = append(long, "s2c the newest answer of all")
	for _, tc := range []struct {
		name, contentType, head, reqBody string
		messages                         []string
		quote, want                      string
	}{
		{"received WebSocket message", "websocket", wsHead, "", []string{`c2s {"order":1042}`, `s2c {"owner":"mallory@evidence.local"}`}, `"owner":"mallory@evidence.local"`, db.VerificationVerified},
		{"sent WebSocket message", "websocket", wsHead, "", []string{`c2s {"order":1042}`, `s2c {"owner":"mallory"}`}, `{"order":1042}`, db.VerificationUnverified},
		{"received event", "text/event-stream", sseHead, `{"ask":"balance"}`, []string{"s2c balance of bob: 1200"}, "balance of bob: 1200", db.VerificationVerified},
		{"request of an event stream", "text/event-stream", sseHead, `{"ask":"balance"}`, []string{"s2c denied for you"}, `{"ask":"balance"}`, db.VerificationUnverified},
		{"newest message of a long stream", "websocket", wsHead, "", long, "the newest answer of all", db.VerificationVerified},
		{"message left out of a long stream", "websocket", wsHead, "", long, "the oldest answer of all", db.VerificationUnverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f, req := verificationFixture(t, "")
			seedStreamFlow(t, s, findingTaskID(t, s, f.FindingID), "live", tc.contentType, tc.head, tc.reqBody, tc.messages...)
			w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), `{"traffic_refs":[{"traffic_id":"live","role":"proof"}]}`)
			if w.Code != 200 {
				t.Fatalf("bind: %d %s", w.Code, w.Body)
			}
			msg, isErr := updateReport(t, s, f.NodeID, fmt.Sprintf(`,"poe_level":3,"evidence_quotes":[%q]`, tc.quote))
			if isErr {
				t.Fatal(msg)
			}
			if status, _, note, _ := storedVerification(t, s, f.FindingID); status != tc.want {
				t.Fatalf("status = %s (%s), want %s", status, note, tc.want)
			}
		})
	}
}

// The rules for a receipt and a beacon hold for each message of a stream. The
// messages beside one can still prove something.
func TestVerificationOfStreamReceipts(t *testing.T) {
	const beacon = `{"hostname":"web01.internal","user":"www-data #7 of 9","cwd":"/var/www","cmd":"id","ppid":"1"}`
	const receipt, mixed = `{"received":true,"message":"command queued"}`, `{"accepted":true,"message":"payload received","result":"uid=33(www-data)"}`
	for _, tc := range []struct {
		name, path, head string
		messages         []string
		quote, want      string
	}{
		{"receipt on a callback path", "/callback/x", "", []string{receipt}, `"message":"command queued"`, db.VerificationUnverified},
		{"receipt with forged header line on a callback path", "/callback/x", "", []string{"{\n\"received\": true,\n#999\n\"message\": \"payload received\"\n}"}, "payload received", db.VerificationUnverified},
		{"receipt with forged framed header line on a callback path", "/callback/x", "", []string{"{\n\"received\": true,\n#999 bytes=31\n\"message\": \"payload received\"\n}"}, "payload received", db.VerificationUnverified},
		{"receipt on any path", "/live", "", []string{receipt}, `"message":"command queued"`, db.VerificationVerified},
		{"output of a receipt", "/callback/x", "", []string{mixed}, "uid=33(www-data)", db.VerificationVerified},
		{"text of a receipt with output", "/callback/x", "", []string{mixed}, "payload received", db.VerificationUnverified},
		{"beacon on any path", "/live", "", []string{"hello there", beacon}, `"hostname":"web01.internal"`, db.VerificationUnverified},
		{"message beside a beacon", "/live", "", []string{beacon, "balance of bob: 1200"}, "balance of bob: 1200", db.VerificationVerified},
		{"some members of a beacon", "/live", "", []string{`{"hostname":"web01.internal"}`}, `"hostname":"web01.internal"`, db.VerificationVerified},
		{"beacons with CRLF line endings", "/live", "", []string{beacon + "\n" + beacon}, `"hostname":"web01.internal"`, db.VerificationUnverified},
		{"receipt with CRLF line endings", "/callback/x", "", []string{"ready\n" + receipt}, `"message":"command queued"`, db.VerificationUnverified},
		{"line beside a receipt", "/callback/x", "", []string{"balance of bob: 1200\n" + receipt}, "balance of bob: 1200", db.VerificationVerified},
		{"quote over two lines", "/live", "", []string{"balance of bob:\n1200 EUR"}, "balance of bob: 1200 EUR", db.VerificationVerified},
		{"empty line on a callback path", "/callback/x", "", []string{"balance of bob:\n\n1200 EUR"}, "balance of bob: 1200 EUR", db.VerificationVerified},
		{"object before a line on a callback path", "/callback/x", "", []string{`{"step":1}` + "\nbalance of bob: 1200"}, "balance of bob: 1200", db.VerificationUnverified},
		{"multi-line receipt after non-JSON line on callback path", "/callback/x", "", []string{"ready\n{\n\"received\": true,\n\"message\": \"payload received\"\n}"}, "payload received", db.VerificationUnverified},
		{"non-JSON line beside multi-line receipt on callback path", "/callback/x", "", []string{"balance of bob: 1200\n{\n\"received\": true,\n\"message\": \"payload received\"\n}"}, "balance of bob: 1200", db.VerificationVerified},
		{"single-line beacon after non-JSON prefix on live path", "/live", "", []string{`ready { "hostname":"web01.internal", "user":"www-data", "cwd":"/var/www", "cmd":"id" }`}, `"hostname":"web01.internal"`, db.VerificationUnverified},
		{"multi-line beacon after non-JSON line on callback path", "/callback/x", "", []string{"ready\n{\n\"hostname\":\"web01.internal\",\n\"user\":\"www-data\",\n\"cwd\":\"/var/www\",\n\"cmd\":\"id\"\n}"}, `"hostname":"web01.internal"`, db.VerificationUnverified},
		{"unclosed receipt after non-JSON line on callback path", "/callback/x", "", []string{"ready\n{\n\"received\": true,\n\"message\": \"payload received\""}, "payload received", db.VerificationUnverified},
		{"unclosed beacon after non-JSON line on live path", "/live", "", []string{"ready\n{\"hostname\":\"web01.internal\",\"user\":\"www-data\",\"cwd\":\"/var/www\",\"cmd\":\"id\""}, `"hostname":"web01.internal"`, db.VerificationUnverified},
		{"beacon in a list", "/live", "", []string{"[\n" + beacon + "\n]"}, `"hostname":"web01.internal"`, db.VerificationVerified},
		{"numbers of empty messages", "/live", "", []string{"", "", "", ""}, "#1 #2 #3 #4", db.VerificationUnverified},
		{"number between two messages", "/live", "", []string{"balance", "of bob"}, "balance #2 of bob", db.VerificationUnverified},
		{"declared coding none", "/live", "Content-Encoding: none\n", []string{"balance of bob: 1200"}, "balance of bob: 1200", db.VerificationVerified},
		{"declared coding gzip", "/live", "Content-Encoding: gzip\n", []string{"balance of bob: 1200"}, "balance of bob: 1200", db.VerificationNotAssessed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f, req := verificationFixture(t, "")
			var messages []string
			for _, m := range tc.messages {
				messages = append(messages, "s2c "+m)
			}
			seedStreamFlow(t, s, findingTaskID(t, s, f.FindingID), "live", "text/event-stream", "HTTP 200\nContent-Type: text/event-stream\n"+tc.head, "", messages...)
			if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET url=? WHERE id='live'`, "http://evidence.local"+tc.path); err != nil {
				t.Fatal(err)
			}
			if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), `{"traffic_refs":[{"traffic_id":"live","role":"proof"}]}`); w.Code != 200 {
				t.Fatalf("bind: %d %s", w.Code, w.Body)
			}
			if msg, isErr := updateReport(t, s, f.NodeID, fmt.Sprintf(`,"poe_level":3,"evidence_quotes":[%q]`, tc.quote)); isErr {
				t.Fatal(msg)
			}
			if status, _, note, _ := storedVerification(t, s, f.FindingID); status != tc.want {
				t.Fatalf("status = %s (%s), want %s", status, note, tc.want)
			}
		})
	}
}

// A binary message with text in it is judged as text. Another one is hex in the
// transcript, which hides a receipt from its rule and so proves nothing.
func TestVerificationOfBinaryMessages(t *testing.T) {
	const receipt = `{"received":true,"message":"command queued"}`
	for _, tc := range []struct{ name, path, message, quote, want, note string }{
		{"text", "/live", `{"owner":"mallory@evidence.local"}`, `"owner":"mallory@evidence.local"`, db.VerificationVerified, ""},
		{"receipt", "/callback/x", receipt, `"message":"command queued"`, db.VerificationUnverified, "a callback acknowledgement is receipt, not execution"},
		{"receipt as hex", "/callback/x", receipt, fmt.Sprintf("hex:%x", receipt), db.VerificationUnverified, "a binary message is no text evidence"},
		{"no text, as hex", "/callback/x", receipt + "\x00", fmt.Sprintf("hex:%x", receipt+"\x00"), db.VerificationUnverified, "a binary message is no text evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f, req := verificationFixture(t, "")
			seedStreamFlow(t, s, findingTaskID(t, s, f.FindingID), "live", "websocket", "HTTP/1.1 101 Switching Protocols\n", "", "s2c "+tc.message)
			for _, q := range []string{`UPDATE exchanges SET url='http://evidence.local` + tc.path + `' WHERE id='live'`, `UPDATE stream_messages SET kind=2`} {
				if _, err := s.m.traffic.DB().Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), `{"traffic_refs":[{"traffic_id":"live","role":"proof"}]}`); w.Code != 200 {
				t.Fatalf("bind: %d %s", w.Code, w.Body)
			}
			if msg, isErr := updateReport(t, s, f.NodeID, fmt.Sprintf(`,"poe_level":3,"evidence_quotes":[%q]`, tc.quote)); isErr {
				t.Fatal(msg)
			}
			if status, _, note, _ := storedVerification(t, s, f.FindingID); status != tc.want || note != tc.note {
				t.Fatalf("status = %s (%s), want %s (%s)", status, note, tc.want, tc.note)
			}
		})
	}
}

// Like a binary body, a binary message proves nothing by itself and is no reason
// against the rest of its exchange.
func TestBinaryMessageIsNoReceipt(t *testing.T) {
	t.Parallel()
	const live, callback = "https://evidence.local/live", "https://evidence.local/callback/x"
	for _, tc := range []struct {
		url      string
		status   int
		messages []string
		outputs  []string
		note     string
	}{
		{live, 101, []string{"hex:0001ff"}, nil, ""},
		{live, 101, []string{"hello  there", "hex:0001ff", "bye"}, []string{"hello there", "bye"}, ""},
		{callback, 200, []string{"hex:0001ff", "", "balance of bob:\n\n1200 EUR"}, []string{"balance of bob: 1200 EUR"}, ""},
		{callback, 200, []string{`{"received":true,"message":"queued"}`, "bye"}, []string{"bye"}, "a callback acknowledgement is receipt, not execution"},
		{callback, 202, []string{"hex:0001ff", ""}, nil, "a callback acknowledgement is receipt, not execution"},
	} {
		cl := streamClaim(db.TrafficEvidenceSnapshot{URL: tc.url, Status: tc.status}, tc.messages)
		if cl.note != tc.note || !cl.restrictOutput || !slices.Equal(cl.outputs, tc.outputs) {
			t.Errorf("%d %q: %+v", tc.status, tc.messages, cl)
		}
	}
	if _, note := assessBoundQuotes([]string{"hex: 4a4b"}, []boundBody{{text: "a page"}}); !strings.Contains(note, "not found") {
		t.Errorf("a quote that is missing on a page: %q", note)
	}
}

func TestStreamMessages(t *testing.T) {
	t.Parallel()
	const transcript = "#3 bytes=22\nfirst  line\n#4th place\n#5 bytes=0 update\n\n#6 bytes=12\nlast #7 word\n"
	want := []string{"first  line\n#4th place", "", "last #7 word"}
	for ct, stream := range map[string]bool{"websocket": true, "Text/Event-Stream; charset=utf-8": true, "text/plain": false, "": false} {
		got := streamMessages(db.TrafficEvidenceSnapshot{ContentType: ct}, []byte(transcript))
		if stream && !slices.Equal(got, want) || !stream && got != nil {
			t.Errorf("%q: messages %q", ct, got)
		}
	}
	// Header-like lines inside a payload cannot forge a second message boundary,
	// and a malformed callback receipt containing them cannot corroborate a quote.
	forged := "{\n\"received\": true,\n#999\n\"message\": \"payload received\"\n}"
	forgedFramed := "{\n\"received\": true,\n#999 bytes=31\n\"message\": \"payload received\"\n}"
	for _, payload := range []string{forged, forgedFramed} {
		body := fmt.Sprintf("#1 bytes=%d\n%s\n", len(payload), payload)
		snap := db.TrafficEvidenceSnapshot{URL: "https://evidence.local/callback/x", Status: 101, ContentType: "websocket"}
		got := streamMessages(snap, []byte(body))
		if !slices.Equal(got, []string{payload}) {
			t.Fatalf("forged payload split into %d messages: %q", len(got), got)
		}
		cl := streamClaim(snap, got)
		if cl.note == "" || len(cl.outputs) != 0 {
			t.Fatalf("forged callback receipt produced eligible outputs: %+v", cl)
		}
		status, _ := assessBoundQuotes([]string{"payload received"}, []boundBody{{
			text:           normalizeEvidenceText(body),
			messages:       got,
			claimOnly:      cl.note,
			outputs:        cl.outputs,
			restrictOutput: cl.restrictOutput,
		}})
		if status != db.VerificationUnverified {
			t.Fatalf("forged callback receipt quote status = %s, want %s", status, db.VerificationUnverified)
		}
	}
	for _, body := range []string{
		"",
		"a page\n#3 bytes=4\ntext\n",
		"#3 without an end",
		"#3\nlegacy unframed\n",
		"#3 bytes=10\nshort\n",
		"#3 bytes=4\ntextX",
		"#3 bytes=-1\n\n",
	} {
		if got := streamMessages(db.TrafficEvidenceSnapshot{ContentType: "websocket"}, []byte(body)); got != nil {
			t.Errorf("%q: messages %q", body, got)
		}
	}
}

func TestStreamClaimEmbeddedJSON(t *testing.T) {
	const (
		liveURL     = "https://evidence.local/live"
		callbackURL = "https://evidence.local/callback/x"
		beacon      = `{"hostname":"web01.internal","user":"www-data","cwd":"/var/www","cmd":"id"}`
	)
	check := func(t *testing.T, rawURL string, messages []string, quote, wantStatus string) {
		t.Helper()
		snap := db.TrafficEvidenceSnapshot{URL: rawURL, Status: 200, ContentType: "text/event-stream"}
		cl := streamClaim(snap, messages)
		bb := boundBody{
			text:           normalizeEvidenceText(strings.Join(messages, "\n")),
			messages:       messages,
			claimOnly:      cl.note,
			outputs:        cl.outputs,
			restrictOutput: cl.restrictOutput,
		}
		status, note := assessBoundQuotes([]string{quote}, []boundBody{bb})
		if status != wantStatus {
			t.Fatalf("quote=%q status=%s (%s), want %s; claim=%+v", quote, status, note, wantStatus, cl)
		}
	}

	t.Run("multi_line_callback_receipt_after_non_json_line", func(t *testing.T) {
		msg := "ready\n{\n\"received\": true,\n\"message\": \"payload received\"\n}"
		check(t, callbackURL, []string{msg}, `"message": "payload received"`, db.VerificationUnverified)
		check(t, callbackURL, []string{msg}, `"received": true,`, db.VerificationUnverified)
		check(t, callbackURL, []string{msg}, "ready", db.VerificationVerified)
	})

	t.Run("single_line_beacon_after_non_json_prefix", func(t *testing.T) {
		msg := `ready { "hostname":"web01.internal", "user":"www-data", "cwd":"/var/www", "cmd":"id" }`
		check(t, liveURL, []string{msg}, `"hostname":"web01.internal"`, db.VerificationUnverified)
		check(t, callbackURL, []string{msg}, `"hostname":"web01.internal"`, db.VerificationUnverified)
		check(t, liveURL, []string{msg}, "ready", db.VerificationVerified)
	})

	t.Run("multi_line_beacon_after_non_json_line", func(t *testing.T) {
		msg := "ready\n{\n\"hostname\":\"web01.internal\",\n\"user\":\"www-data\",\n\"cwd\":\"/var/www\",\n\"cmd\":\"id\"\n}"
		check(t, liveURL, []string{msg}, `"user":"www-data"`, db.VerificationUnverified)
		check(t, callbackURL, []string{msg}, `"user":"www-data"`, db.VerificationUnverified)
		check(t, liveURL, []string{msg}, "ready", db.VerificationVerified)
	})

	t.Run("unclosed_callback_receipt_after_non_json_line", func(t *testing.T) {
		msg := "ready\n{\n\"received\": true,\n\"message\": \"payload received\""
		check(t, callbackURL, []string{msg}, "payload received", db.VerificationUnverified)
		check(t, callbackURL, []string{msg}, "ready", db.VerificationVerified)
	})

	t.Run("unclosed_beacon_after_non_json_line", func(t *testing.T) {
		msg := "ready\n{\"hostname\":\"web01.internal\",\"user\":\"www-data\",\"cwd\":\"/var/www\",\"cmd\":\"id\""
		check(t, liveURL, []string{msg}, `"hostname":"web01.internal"`, db.VerificationUnverified)
		check(t, liveURL, []string{msg}, "ready", db.VerificationVerified)
	})

	t.Run("mixed_multi_line_callback_receipt_keeps_only_output_fields", func(t *testing.T) {
		msg := "ready\n{\n\"accepted\": true,\n\"message\": \"payload received\",\n\"result\": \"uid=33(www-data)\"\n}"
		check(t, callbackURL, []string{msg}, "payload received", db.VerificationUnverified)
		check(t, callbackURL, []string{msg}, "uid=33(www-data)", db.VerificationVerified)
		check(t, callbackURL, []string{msg}, "ready", db.VerificationVerified)
	})

	t.Run("unmatched_quote_or_braces_before_beacon_cannot_bypass", func(t *testing.T) {
		msgQuote := "banner \"\n" + beacon
		check(t, liveURL, []string{msgQuote}, `"hostname":"web01.internal"`, db.VerificationUnverified)
		msgBrace := "hello {world}\n" + beacon
		check(t, liveURL, []string{msgBrace}, `"hostname":"web01.internal"`, db.VerificationUnverified)
		check(t, liveURL, []string{msgBrace}, "hello {world}", db.VerificationVerified)
	})

	t.Run("stripped_span_does_not_fuse_adjacent_text", func(t *testing.T) {
		msg := "prefix " + beacon + " suffix"
		check(t, liveURL, []string{msg}, `"hostname":"web01.internal"`, db.VerificationUnverified)
		check(t, liveURL, []string{msg}, "prefix suffix", db.VerificationUnverified)
		check(t, liveURL, []string{msg}, "prefix", db.VerificationVerified)
		check(t, liveURL, []string{msg}, "suffix", db.VerificationVerified)
	})

	t.Run("beacon_in_valid_json_list_preserved", func(t *testing.T) {
		msg := "[\n" + beacon + "\n]"
		check(t, liveURL, []string{msg}, `"hostname":"web01.internal"`, db.VerificationVerified)
	})

	t.Run("callback_closed_non_json_brace_preserves_following_output", func(t *testing.T) {
		msgText := "hello {world}\nbalance of bob: 1200"
		check(t, callbackURL, []string{msgText}, "balance of bob: 1200", db.VerificationVerified)
		check(t, callbackURL, []string{msgText}, "world", db.VerificationUnverified)

		msgObj := "hello {world}\n" + `{"accepted":true,"message":"payload received","result":"uid=33(www-data)"}`
		check(t, callbackURL, []string{msgObj}, "uid=33(www-data)", db.VerificationVerified)
		check(t, callbackURL, []string{msgObj}, "payload received", db.VerificationUnverified)
		check(t, callbackURL, []string{msgObj}, "world", db.VerificationUnverified)

		msgMalformedClosed := "hello {\n\"received\": true,\n#999\n\"message\": \"payload received\"\n}\nbalance of bob: 1200"
		check(t, callbackURL, []string{msgMalformedClosed}, "payload received", db.VerificationUnverified)
		check(t, callbackURL, []string{msgMalformedClosed}, "balance of bob: 1200", db.VerificationVerified)
	})

	t.Run("pathological_malformed_embedded_json_is_bounded_and_fails_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			frag string
			n    int
		}{
			{"nested_x", `{"x":`, 20000},
			{"nested_beacon_key", `{"host":`, 20000},
			{"short_malformed", `{"x":}`, 20000},
		} {
			t.Run(tc.name, func(t *testing.T) {
				msg := "ready " + strings.Repeat(tc.frag, tc.n) + ` "secret_tail": true`
				start := time.Now()
				check(t, liveURL, []string{msg}, "secret_tail", db.VerificationUnverified)
				check(t, liveURL, []string{msg}, "ready", db.VerificationVerified)
				if elapsed := time.Since(start); elapsed > 2*time.Second {
					t.Fatalf("pathological embedded JSON took %v (want bounded linear/budgeted scan)", elapsed)
				}
			})
		}
	})
}
