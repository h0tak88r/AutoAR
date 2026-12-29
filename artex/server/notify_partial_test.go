package server

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// smtpRejecting accepts mail for everyone except the address rejected, and
// returns its port and a channel with the number of messages it took.
func smtpRejecting(t *testing.T, rejected string) (int, chan int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan int, 10)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			fmt.Fprint(conn, "220 fake\r\n")
			inData := false
			for sc := bufio.NewScanner(conn); sc.Scan(); {
				line := sc.Text()
				switch {
				case inData && line != ".":
				case inData:
					inData = false
					accepted <- 1
					fmt.Fprint(conn, "250 queued\r\n")
				case line == "DATA":
					inData = true
					fmt.Fprint(conn, "354 go on\r\n")
				case strings.Contains(line, rejected):
					fmt.Fprint(conn, "550 5.1.1 User unknown\r\n")
				default:
					fmt.Fprint(conn, "250 OK\r\n")
				}
				if line == "QUIT" {
					break
				}
			}
			conn.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, accepted
}

// One dead mailbox: the finding still goes out once, the history names the
// mailbox, and the channel test reports it.
func TestNotifyEmailWithRejectedRecipient(t *testing.T) {
	f := newNotifyFixture(t)
	port, accepted := smtpRejecting(t, "gone@example.com")
	chID := f.createChannel(t, map[string]any{
		"name": "mail",
		"kind": notify.KindEmail,
		"config": map[string]any{
			"host": "127.0.0.1", "port": port, "from": "artex@example.com",
			"to": []string{"gone@example.com", "team@example.com"},
		},
	})
	f.record(t, "SQL injection", "high")
	f.deliver(t, chID, "")
	f.deliver(t, chID, "")

	var state, note string
	if err := f.pg.QueryRow(`SELECT state, last_error FROM notification_deliveries WHERE channel_id=$1`, chID).Scan(&state, &note); err != nil {
		t.Fatal(err)
	}
	if state != db.NotifyStateSent || !strings.HasPrefix(note, "sent, except: recipient gone@example.com") || len(accepted) != 1 {
		t.Fatalf("state=%s note=%q messages=%d", state, note, len(accepted))
	}

	r := f.request("POST", fmt.Sprintf("/api/notify/channels/%d/test", chID), "")
	if r.Code != 502 || !strings.Contains(r.Body.String(), "gone@example.com") {
		t.Fatalf("channel test must name the rejected recipient: %d %s", r.Code, r.Body)
	}
}

// Error text PostgreSQL refuses must not keep the result from being recorded:
// the delivery would be sent again.
func TestNotifyRecordsUnstorableErrorText(t *testing.T) {
	f := newNotifyFixture(t)
	port, accepted := smtpRejecting(t, "gone\x00@example.com")
	gbk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("\xb4\xed\xce\xf3")) // "error" in GBK
	}))
	defer gbk.Close()
	mail := f.createChannel(t, map[string]any{
		"name": "NUL in an address", "kind": notify.KindEmail,
		"config": map[string]any{
			"host": "127.0.0.1", "port": port, "from": "artex@example.com",
			"to": []string{"gone\x00@example.com", "team@example.com"},
		},
	})
	hook := f.createChannel(t, map[string]any{
		"name": "GBK reply", "kind": notify.KindWebhook, "config": map[string]any{"url": gbk.URL},
	})
	f.record(t, "SQL injection", "high")
	for id, want := range map[int64]string{mail: db.NotifyStateSent, hook: db.NotifyStateFailed} {
		f.deliver(t, id, "")
		var state, text string
		if err := f.pg.QueryRow(`SELECT state, last_error FROM notification_deliveries WHERE channel_id=$1`, id).Scan(&state, &text); err != nil {
			t.Fatal(err)
		}
		if state != want || text == "" {
			t.Errorf("channel %d: state=%s error=%q, want %s with an error", id, state, text, want)
		}
	}
	if len(accepted) != 1 {
		t.Errorf("%d emails sent, want 1", len(accepted))
	}
}
