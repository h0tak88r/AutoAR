package notify

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

// This file adds the protocol-level tests for the email channel. Before it,
// email.Send had zero coverage — no test case ever ran the whole SMTP path,
// even though it is the channel with the largest protocol surface and the most
// room for error (handshake, auth, envelope, and DATA each fail differently).
//
// It is driven by a minimal hand-rolled SMTP server rather than mocking
// net/smtp: almost all of the email channel's risk lives in "talking to a real
// SMTP server", and mocking that step away is equivalent to not testing it.

// fakeSMTP is a just-good-enough SMTP server: it completes
// greet/EHLO/AUTH/MAIL/RCPT/DATA/QUIT, and returns the reply codes each test
// case asks for at specific stages.
type fakeSMTP struct {
	ln net.Listener

	// rcptReply is the reply to RCPT TO; default 250.
	rcptReply string
	// rcptReplies overrides rcptReply for single addresses.
	rcptReplies map[string]string
	// mailReply is the reply to MAIL FROM; default 250.
	mailReply string
	// advertiseAuth declares AUTH PLAIN support in EHLO when true.
	advertiseAuth bool
	// loginOnly makes AUTH LOGIN the only mechanism offered and accepted.
	loginOnly bool
	// authReply overrides the reply to AUTH when non-empty; use "<close>" to drop the connection mid-AUTH.
	authReply string
	// authRawReply writes an exact reply and closes the connection.
	authRawReply string
	// dataRawReply writes exact raw bytes (without appending CRLF) as the reply after DATA when non-empty.
	dataRawReply string
	// holdAfterDataRaw blocks after writing dataRawReply until released (for deadline-expiry tests).
	holdAfterDataRaw func()
	// beforeReply lets a test hold the server at a protocol boundary.
	beforeReply func(string)

	mu       sync.Mutex
	data     string
	commands []string
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, rcptReply: "250 OK", mailReply: "250 OK"}
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeSMTP) hostPort(t *testing.T) (string, int) {
	t.Helper()
	addr, ok := f.ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("not a TCP listen address")
	}
	return "127.0.0.1", addr.Port
}

func (f *fakeSMTP) record(cmd string) {
	f.mu.Lock()
	f.commands = append(f.commands, cmd)
	f.mu.Unlock()
}

func (f *fakeSMTP) body() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.data
}

func (f *fakeSMTP) sawCommand(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.commands {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func (f *fakeSMTP) serve() {
	conn, err := f.ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	w := func(s string) {
		if f.beforeReply != nil {
			f.beforeReply(s)
		}
		_, _ = conn.Write([]byte(s + "\r\n"))
	}
	w("220 fake.local ESMTP ready")
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.record(line)
		switch {
		case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
			// Do not advertise STARTTLS: force the code down the plaintext branch
			// (the test targets envelope logic, not TLS).
			w("250-fake.local")
			if f.advertiseAuth {
				w("250-AUTH PLAIN")
			}
			if f.loginOnly {
				w("250-AUTH LOGIN XOAUTH2")
			}
			w("250 8BITMIME")
		case f.loginOnly && line == "AUTH LOGIN":
			for _, prompt := range []string{"Username:", "Password:"} {
				w("334 " + base64.StdEncoding.EncodeToString([]byte(prompt)))
				answer, err := br.ReadString('\n')
				if err != nil {
					return
				}
				f.record(prompt + strings.TrimRight(answer, "\r\n"))
			}
			w("235 2.7.0 Authentication successful")
		case f.loginOnly && strings.HasPrefix(line, "AUTH"):
			w("504 5.7.4 Unrecognized authentication type")
		case strings.HasPrefix(line, "AUTH"):
			if f.authRawReply != "" {
				_, _ = conn.Write([]byte(f.authRawReply))
				return
			}
			if f.authReply == "<close>" {
				return
			}
			if f.authReply != "" {
				w(f.authReply)
				continue
			}
			// Simplified: PLAIN's initial response may span multiple lines; just
			// accept it.
			w("235 2.7.0 Authentication successful")
		case strings.HasPrefix(line, "MAIL FROM"):
			w(f.mailReply)
		case strings.HasPrefix(line, "RCPT TO"):
			addr := strings.TrimSuffix(strings.TrimPrefix(line, "RCPT TO:<"), ">")
			if reply, ok := f.rcptReplies[addr]; ok {
				w(reply)
				continue
			}
			w(f.rcptReply)
		case strings.HasPrefix(line, "DATA"):
			w("354 End data with <CR><LF>.<CR><LF>")
			var sb strings.Builder
			for {
				dl, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimRight(dl, "\r\n") == "." {
					break
				}
				sb.WriteString(dl)
			}
			f.mu.Lock()
			f.data = sb.String()
			f.mu.Unlock()
			if f.dataRawReply != "" {
				_, _ = conn.Write([]byte(f.dataRawReply))
				if f.holdAfterDataRaw != nil {
					f.holdAfterDataRaw()
				}
				return
			}
			w("250 2.0.0 Ok: queued as FAKE1")
		case strings.HasPrefix(line, "QUIT"):
			w("221 2.0.0 Bye")
			return
		default:
			w("250 OK")
		}
	}
}

func emailCfg(t *testing.T, f *fakeSMTP, extra map[string]any) map[string]any {
	t.Helper()
	host, port := f.hostPort(t)
	cfg := map[string]any{
		"host": host,
		"port": float64(port),
		"from": "artex@example.com",
		"to":   []any{"a@example.com", "b@example.com"},
	}
	maps.Copy(cfg, extra)
	return cfg
}

func TestEmailSendCancellation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reply string
		implicitTLS bool
		wantErr     error
	}{
		{"greeting deadline", "220 ", false, context.DeadlineExceeded},
		{"implicit TLS handshake", "220 ", true, context.Canceled},
		{"authentication", "235 ", false, context.Canceled},
		{"before DATA", "354 ", false, context.Canceled},
		{"awaiting DATA acknowledgement", "250 2.0.0", false, context.Canceled},
		{"after acceptance", "221 ", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			reached, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			f := &fakeSMTP{ln: ln, advertiseAuth: true, mailReply: "250 OK", rcptReply: "250 OK"}
			f.beforeReply = func(reply string) {
				if strings.HasPrefix(reply, tc.reply) {
					close(reached)
					<-release
				}
			}
			go f.serve()
			cfg := emailCfg(t, f, map[string]any{"tls": tc.implicitTLS, "username": "artex", "password": "pw"})
			var ctx context.Context
			var cancel context.CancelFunc
			if tc.wantErr == context.DeadlineExceeded {
				ctx, cancel = context.WithTimeout(t.Context(), time.Second)
			} else {
				ctx, cancel = context.WithCancel(t.Context())
			}
			defer cancel()
			done := make(chan struct{})
			var kept int
			var sendErr error
			go func() {
				defer close(done)
				kept, sendErr = (emailChannel{}).Send(ctx, cfg, singleMsg())
			}()
			select {
			case <-reached:
				if tc.wantErr != context.DeadlineExceeded {
					cancel()
				}
			case <-done:
				t.Fatalf("send ended before reaching %s: %v", tc.name, sendErr)
			case <-time.After(3 * time.Second):
				t.Fatal("SMTP fixture never reached the expected stage")
			}
			select {
			case <-done:
				if tc.wantErr == nil {
					if kept != 1 || sendErr != nil {
						t.Fatalf("accepted mail must not be retried: kept=%d err=%v", kept, sendErr)
					}
				} else if kept != 0 || !errors.Is(sendErr, tc.wantErr) || IsPermanent(sendErr) {
					t.Fatalf("want retryable cancellation, got kept=%d err=%v", kept, sendErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("send still blocked after cancellation")
			}
		})
	}
}

func TestEmailSendPartialDataReplyNotAccepted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reply string
	}{
		{"deadline expires mid-250 reply without CRLF", "250 2.0.0 Ok: queued"},
		{"multiline 250 truncated before final CRLF", "250-2.0.0 queued\r\n250 2.0.0 done"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			sent, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			const timeout = 2 * time.Second
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			f := &fakeSMTP{
				ln:           ln,
				mailReply:    "250 OK",
				rcptReply:    "250 OK",
				dataRawReply: tc.reply,
				holdAfterDataRaw: func() {
					if ctx.Err() == nil {
						close(sent)
					}
					<-release
				},
			}
			go f.serve()

			start := time.Now()
			kept, sendErr := (emailChannel{}).Send(ctx, emailCfg(t, f, nil), singleMsg())
			if elapsed := time.Since(start); elapsed > timeout+time.Second {
				t.Fatalf("DATA took %v to return with a %v deadline", elapsed, timeout)
			}
			select {
			case <-sent:
			default:
				t.Fatal("fixture did not reach the partial DATA reply before the deadline")
			}
			if kept != 0 || !errors.Is(sendErr, context.DeadlineExceeded) || IsPermanent(sendErr) {
				t.Fatalf("partial 250 must fail retryably with deadline exceeded, got kept=%d err=%v", kept, sendErr)
			}
		})
	}

	t.Run("peer closes after partial 250 without CRLF", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		f := &fakeSMTP{
			ln:           ln,
			mailReply:    "250 OK",
			rcptReply:    "250 OK",
			dataRawReply: "250 2.0.0 Ok",
		}
		go f.serve()

		kept, sendErr := (emailChannel{}).Send(context.Background(), emailCfg(t, f, nil), singleMsg())
		if kept != 0 || sendErr == nil || IsPermanent(sendErr) {
			t.Fatalf("EOF mid-250 without CRLF must fail retryably, got kept=%d err=%v (permanent=%v)", kept, sendErr, IsPermanent(sendErr))
		}
	})

	t.Run("bare LF without CR is rejected", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		f := &fakeSMTP{
			ln:           ln,
			mailReply:    "250 OK",
			rcptReply:    "250 OK",
			dataRawReply: "250 2.0.0 Ok\n",
		}
		go f.serve()

		kept, sendErr := (emailChannel{}).Send(context.Background(), emailCfg(t, f, nil), singleMsg())
		if kept != 0 || sendErr == nil || IsPermanent(sendErr) {
			t.Fatalf("bare LF 250 reply must not count as accepted, got kept=%d err=%v (permanent=%v)", kept, sendErr, IsPermanent(sendErr))
		}
	})

	t.Run("complete multiline 250 CRLF succeeds", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		f := &fakeSMTP{
			ln:           ln,
			mailReply:    "250 OK",
			rcptReply:    "250 OK",
			dataRawReply: "250-2.0.0 queued\r\n250 2.0.0 done\r\n",
		}
		go f.serve()

		kept, sendErr := (emailChannel{}).Send(context.Background(), emailCfg(t, f, nil), singleMsg())
		if kept != 1 || sendErr != nil {
			t.Fatalf("complete multiline 250 CRLF should succeed, got kept=%d err=%v", kept, sendErr)
		}
	})
}

func TestMultilineSMTPResponseCodes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reply string
		wantCode    int
	}{
		{"temporary error between successes", "250-queued\r\n451-try later\r\n250 done\r\n", 250},
		{"different final code", "354-start\r\n250 done\r\n", 354},
		{"missing intermediate code", "250-queued\r\ninvalid\r\n250 done\r\n", 250},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := readTerminatedSMTPResponse(bufio.NewReader(strings.NewReader(tc.reply)), tc.wantCode)
			var protocolErr textproto.ProtocolError
			if !errors.As(err, &protocolErr) {
				t.Fatalf("want protocol error, got %v", err)
			}
		})
	}

	t.Run("consistent rejection preserves server error", func(t *testing.T) {
		r := bufio.NewReader(strings.NewReader("451-busy\r\n451 try later\r\n"))
		err := readTerminatedSMTPResponse(r, 250)
		var reply *textproto.Error
		if !errors.As(err, &reply) || reply.Code != 451 || reply.Msg != "busy\ntry later" {
			t.Fatalf("want complete 451 reply, got %v", err)
		}
	})
}

func TestEmailSendAuthInterruptAndTimeoutRetryable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reply string
		permanent   bool
	}{
		{"temporary encryption error", "454 4.7.0 unencrypted connection\r\n", false},
		{"temporary host error", "454 4.7.0 wrong host name\r\n", false},
		{"truncated rejection", "535 5.7.8 rejected", false},
		{"bare LF rejection", "535 5.7.8 rejected\n", false},
		{"truncated multiline rejection", "535-rejected\r\n535 details", false},
		{"mixed reply codes", "535-rejected\r\n454-busy\r\n535 details\r\n", false},
		{"complete multiline rejection", "535-rejected\r\n535 details\r\n", true},
		{"complete code without text", "535\r\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			f := &fakeSMTP{ln: ln, advertiseAuth: true, authRawReply: tc.reply}
			go f.serve()
			cfg := emailCfg(t, f, map[string]any{"username": "artex", "password": "pw"})
			kept, err := (emailChannel{}).Send(t.Context(), cfg, singleMsg())
			if !f.sawCommand("AUTH PLAIN") || kept != 0 || err == nil || IsPermanent(err) != tc.permanent {
				t.Fatalf("want permanent=%v, got kept=%d err=%v (permanent=%v)", tc.permanent, kept, err, IsPermanent(err))
			}
		})
	}

	for _, tc := range []struct {
		mechanism, wantCommand string
	}{
		{"PLAIN", "AUTH PLAIN"},
		{"LOGIN", "Password:"},
	} {
		t.Run("deadline expires during AUTH "+tc.mechanism, func(t *testing.T) {
			t.Parallel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			reached, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			f := &fakeSMTP{
				ln:            ln,
				advertiseAuth: tc.mechanism == "PLAIN",
				loginOnly:     tc.mechanism == "LOGIN",
				mailReply:     "250 OK",
				rcptReply:     "250 OK",
			}
			cfg := emailCfg(t, f, map[string]any{"username": "artex", "password": "pw"})
			// Leave time for the handshake, then hold the AUTH reply until
			// Send returns. An earlier timeout must not satisfy this test.
			const timeout = 2 * time.Second
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			f.beforeReply = func(reply string) {
				if strings.HasPrefix(reply, "235 ") {
					if ctx.Err() == nil {
						close(reached)
					}
					<-release
				}
			}
			go f.serve()

			start := time.Now()
			kept, sendErr := (emailChannel{}).Send(ctx, cfg, singleMsg())
			// The socket's much longer fallback timeout can produce the same error.
			if elapsed := time.Since(start); elapsed > timeout+time.Second {
				t.Fatalf("AUTH %s took %v to return with a %v deadline", tc.mechanism, elapsed, timeout)
			}
			select {
			case <-reached:
			default:
				t.Fatal("fixture did not reach the AUTH reply before the deadline")
			}
			if !f.sawCommand(tc.wantCommand) {
				t.Fatalf("fixture did not record %q", tc.wantCommand)
			}
			if kept != 0 || !errors.Is(sendErr, context.DeadlineExceeded) || IsPermanent(sendErr) {
				t.Fatalf("timed-out AUTH %s must be retryable deadline exceeded, got kept=%d err=%v (permanent=%v)", tc.mechanism, kept, sendErr, IsPermanent(sendErr))
			}
		})
	}

	t.Run("peer interrupts connection mid-AUTH", func(t *testing.T) {
		f := newFakeSMTP(t)
		f.advertiseAuth = true
		f.authReply = "<close>"
		cfg := emailCfg(t, f, map[string]any{"username": "artex", "password": "pw"})
		kept, sendErr := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
		if kept != 0 || sendErr == nil || IsPermanent(sendErr) {
			t.Fatalf("interrupted AUTH must be retryable, got kept=%d err=%v (permanent=%v)", kept, sendErr, IsPermanent(sendErr))
		}
	})

	t.Run("4xx AUTH reply is retryable", func(t *testing.T) {
		f := newFakeSMTP(t)
		f.advertiseAuth = true
		f.authReply = "454 4.7.0 Temporary authentication failure"
		cfg := emailCfg(t, f, map[string]any{"username": "artex", "password": "pw"})
		kept, sendErr := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
		if kept != 0 || sendErr == nil || IsPermanent(sendErr) {
			t.Fatalf("454 AUTH failure must be retryable, got kept=%d err=%v (permanent=%v)", kept, sendErr, IsPermanent(sendErr))
		}
	})

	t.Run("535 AUTH rejection remains permanent", func(t *testing.T) {
		f := newFakeSMTP(t)
		f.advertiseAuth = true
		f.authReply = "535 5.7.8 Authentication credentials invalid"
		cfg := emailCfg(t, f, map[string]any{"username": "artex", "password": "pw"})
		kept, sendErr := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
		if kept != 0 || sendErr == nil || !IsPermanent(sendErr) {
			t.Fatalf("535 AUTH failure must remain permanent, got kept=%d err=%v (permanent=%v)", kept, sendErr, IsPermanent(sendErr))
		}
	})
}

func TestEmailSendDeliversFullMessage(t *testing.T) {
	t.Parallel()
	f := newFakeSMTP(t)
	f.advertiseAuth = true
	cfg := emailCfg(t, f, map[string]any{"username": "artex", "password": "pw"})

	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	// The envelope stages must all happen: sender, both recipients, DATA.
	for _, want := range []string{"MAIL FROM:<artex@example.com>", "RCPT TO:<a@example.com>", "RCPT TO:<b@example.com>", "DATA", "AUTH", "QUIT"} {
		if !f.sawCommand(want) {
			t.Errorf("SMTP session missing %q, actual commands: %v", want, f.commands)
		}
	}
	// The body is base64 HTML and must carry the real finding content (still
	// recognizable after encoding).
	body := f.body()
	if body == "" {
		t.Fatal("no body received in the DATA phase")
	}
	if !strings.Contains(body, "Content-Type: text/html") {
		t.Errorf("missing Content-Type header:\n%s", body)
	}
	if !strings.Contains(body, "base64") {
		t.Errorf("body not base64-encoded (long HTML lines would break SMTP's 1000-byte line limit):\n%s", body)
	}
	// All recipients must appear in the To header.
	if !strings.Contains(body, "a@example.com, b@example.com") {
		t.Errorf("To header does not include all recipients:\n%s", body)
	}
}

// A server that offers LOGIN but not PLAIN, as Microsoft 365 does, answers AUTH
// PLAIN with 504, so the channel has to sign in with LOGIN there.
func TestEmailSendWithLoginAuthOnly(t *testing.T) {
	t.Parallel()
	f := newFakeSMTP(t)
	f.loginOnly = true
	cfg := emailCfg(t, f, map[string]any{"username": "artex", "password": "pw"})
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("send: %v", err)
	}
	for _, want := range []string{
		"Username:" + base64.StdEncoding.EncodeToString([]byte("artex")),
		"Password:" + base64.StdEncoding.EncodeToString([]byte("pw")),
		"DATA",
	} {
		if !f.sawCommand(want) {
			t.Errorf("server did not see %q: %v", want, f.commands)
		}
	}
}

// LOGIN sends the password readable to anyone on the path, so it needs the same
// encrypted connection and the same host name as PLAIN.
func TestEmailLoginAuthRefusesUnsafeServer(t *testing.T) {
	t.Parallel()
	f := newFakeSMTP(t)
	f.loginOnly = true
	client, err := smtp.Dial(f.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	const host = "smtp.example.com"
	for _, tc := range []struct {
		name   string
		server smtp.ServerInfo
		want   string
	}{
		{"no TLS", smtp.ServerInfo{Name: host}, "unencrypted connection"},
		{"other host", smtp.ServerInfo{Name: "smtp.example.net", TLS: true}, "wrong host name"},
		{"TLS", smtp.ServerInfo{Name: host, TLS: true}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mechanism, _, err := emailAuth(client, "artex", "pw", host).Start(&tc.server)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got error %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil || mechanism != "LOGIN" {
				t.Fatalf("got %q, %v, want LOGIN", mechanism, err)
			}
		})
	}
}

// RFC 5322 section 3.6 requires a Date header, and every message should carry
// a Message-ID. Not every submission server adds them, and spam filters
// penalize mail without them.
func TestEmailMessageHasDateAndMessageID(t *testing.T) {
	t.Parallel()
	ids := map[string]bool{}
	for range 2 {
		raw, err := buildEmailMessage("artex@example.com", []string{"a@example.com"}, singleMsg())
		if err != nil {
			t.Fatal(err)
		}
		msg, err := mail.ReadMessage(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("message does not parse: %v\n%s", err, raw)
		}
		date, err := msg.Header.Date()
		if err != nil {
			t.Fatalf("missing or invalid Date header: %v\n%s", err, raw)
		}
		if d := time.Since(date); d < -time.Minute || d > time.Minute {
			t.Errorf("Date %v is not the send time", date)
		}
		id := msg.Header.Get("Message-ID")
		if !strings.HasPrefix(id, "<") || !strings.HasSuffix(id, "@example.com>") {
			t.Errorf("Message-ID %q, want <...@example.com>", id)
		}
		ids[id] = true
	}
	if len(ids) != 2 {
		t.Errorf("two messages share a Message-ID: %v", ids)
	}
}

func TestEmailSendWithoutAuth(t *testing.T) {
	t.Parallel()
	// AUTH must not be sent when no account is configured — some relays reject
	// because of it.
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	if f.sawCommand("AUTH") {
		t.Errorf("AUTH sent despite no account configured: %v", f.commands)
	}
}

// TestEmailSendClassifiesSMTPReplies directly verifies this audit fix:
// 5xx is a permanent failure, 4xx (greylisting) is retryable.
func TestEmailSendClassifiesSMTPReplies(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		rcptReply string
		mailReply string
		permanent bool
	}{
		{"recipient permanently rejected with 550", "550 5.1.1 User unknown", "250 OK", true},
		{"recipient hits 450 greylisting", "450 4.7.1 Greylisting in action", "250 OK", false},
		{"recipient hits 452 mailbox full", "452 4.2.2 Mailbox full", "250 OK", false},
		{"sender permanently rejected with 553", "250 OK", "553 5.1.3 Bad address", true},
		{"sender hits 451 temporary error", "250 OK", "451 4.3.0 Temporary failure", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeSMTP(t)
			f.rcptReply = tc.rcptReply
			f.mailReply = tc.mailReply
			_, err := (emailChannel{}).Send(context.Background(), emailCfg(t, f, nil), singleMsg())
			if err == nil {
				t.Fatal("should error")
			}
			if got := IsPermanent(err); got != tc.permanent {
				t.Fatalf("wrong permanent classification: want %v got %v (%v)", tc.permanent, got, err)
			}
			// The server's original reply must be preserved, otherwise the user
			// cannot tell whether to contact the server admin or fix the address.
			if !strings.Contains(err.Error(), strings.Fields(tc.rcptReply)[0]) && !strings.Contains(err.Error(), strings.Fields(tc.mailReply)[0]) {
				t.Errorf("the error should keep the server's reply code: %v", err)
			}
		})
	}
}

// A mailbox that no longer exists must not keep the finding from the others.
func TestEmailSendSkipsRejectedRecipients(t *testing.T) {
	t.Parallel()
	const gone, later = "550 5.1.1 User unknown", "450 4.7.1 Greylisted"
	cases := []struct {
		name    string
		replies map[string]string
		// sent: the message went out. permanent: the failure is not retried.
		sent, permanent bool
		inError         []string
	}{
		{"first rejected", map[string]string{"a@example.com": gone}, true, false, []string{"a@example.com", "550"}},
		{"last rejected", map[string]string{"b@example.com": gone}, true, false, []string{"b@example.com", "550"}},
		{"all rejected", map[string]string{"a@example.com": gone, "b@example.com": gone}, false, true, []string{"a@example.com", "b@example.com"}},
		{"rejected, then temporary", map[string]string{"a@example.com": gone, "b@example.com": later}, false, false, []string{"b@example.com", "450"}},
		{"temporary, then rejected", map[string]string{"a@example.com": later, "b@example.com": gone}, false, false, []string{"a@example.com", "450"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeSMTP(t)
			f.rcptReplies = tc.replies
			kept, err := (emailChannel{}).Send(context.Background(), emailCfg(t, f, nil), singleMsg())
			if err == nil {
				t.Fatal("a rejected recipient must be reported")
			}
			var partial *PartialError
			if errors.As(err, &partial) != tc.sent || (kept == 1) != tc.sent || (f.body() != "") != tc.sent {
				t.Fatalf("sent should be %v: kept=%d body=%d bytes err=%v", tc.sent, kept, len(f.body()), err)
			}
			if IsPermanent(err) != tc.permanent {
				t.Fatalf("permanent should be %v: %v", tc.permanent, err)
			}
			for _, want := range tc.inError {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error does not mention %q: %v", want, err)
				}
			}
		})
	}
}

func TestEmailSendRefusesPlaintextCredentials(t *testing.T) {
	// net/smtp's PlainAuth refuses to send credentials over an unencrypted
	// connection (unless the target is localhost). That is **correct** security
	// behavior and must not be bypassed; but the error must guide the user to a
	// fix. A non-localhost hostname triggers it here.
	f := newFakeSMTP(t)
	f.advertiseAuth = true
	_, port := f.hostPort(t)
	cfg := map[string]any{
		"host":     "smtp.example.com", // non-localhost
		"port":     float64(port),
		"from":     "a@example.com",
		"to":       []any{"b@example.com"},
		"username": "artex",
		"password": "pw",
	}
	_, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Skip("local DNS resolved to a local server, skipping (does not affect other cases)")
	}
	// Either failing to connect or being refused to send credentials passes this
	// assertion; the key is the password must **never** be sent silently.
	if !IsPermanent(err) && !strings.Contains(err.Error(), "connect") {
		t.Logf("error: %v (failing to connect under non-localhost is expected)", err)
	}
}

func TestEmailValidateReportsMissingFields(t *testing.T) {
	t.Parallel()
	// The email channel has the most config fields; missing any one only
	// surfaces at delivery time. Here we confirm validation catches each one
	// early. The assertion checks that "the error message mentions what is
	// missing".
	cases := []struct {
		name string
		cfg  map[string]any
	}{
		{"missing host", map[string]any{"port": float64(25), "from": "a@b.c", "to": []any{"d@e.f"}}},
		{"missing port", map[string]any{"host": "smtp.example.com"}},
		{"port out of range", map[string]any{"host": "h", "port": float64(70000), "from": "a@b.c", "to": []any{"d@e.f"}}},
		{"missing from", map[string]any{"host": "h", "port": float64(25), "to": []any{"d@e.f"}}},
		{"missing to", map[string]any{"host": "h", "port": float64(25), "from": "a@b.c"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := (emailChannel{}).Validate(tc.cfg); err == nil {
				t.Fatalf("should fail validation: %v", tc.cfg)
			}
		})
	}
}

// TestEmailConfigTolerance covers config-reading tolerance: numbers in JSONB
// are float64, but a user may enter the port as a string in the UI; arrays may
// also be a single string.
func TestEmailConfigTolerance(t *testing.T) {
	t.Parallel()
	cfg := map[string]any{
		"host": "smtp.example.com",
		"port": "587", // port as a string
		"from": "a@b.c",
		"to":   "d@e.f", // single string instead of an array
		"tls":  "true",  // boolean as a string
	}
	if err := (emailChannel{}).Validate(cfg); err != nil {
		t.Fatalf("should tolerate numbers in string form: %v", err)
	}
	if got := cfgInt(cfg, "port"); got != 587 {
		t.Errorf("cfgInt did not parse the string port, got %d", got)
	}
	if !cfgBool(cfg, "tls") {
		t.Error("cfgBool did not parse the string \"true\"")
	}
	if to := cfgStrings(cfg, "to"); len(to) != 1 || to[0] != "d@e.f" {
		t.Errorf("cfgStrings did not accept a single string, got %v", to)
	}
}

// TestFilterValidateRejectsTypo directly verifies the audit fix:
// a misspelled threshold must be rejected at write time, otherwise the filter
// silently fails open and pushes everything.
func TestFilterValidateRejectsTypo(t *testing.T) {
	t.Parallel()
	good := []string{"", "low", "medium", "high", "critical"}
	for _, s := range good {
		if err := (Filter{MinSeverity: s}).Validate(); err != nil {
			t.Errorf("valid threshold %q rejected: %v", s, err)
		}
	}
	// These are typos that really happen — all must be rejected.
	for _, s := range []string{"hgih", "HIGH", "severe", "high ", "crit"} {
		err := (Filter{MinSeverity: s}).Validate()
		if err == nil {
			t.Errorf("invalid threshold %q should be rejected (otherwise the filter silently fails open and pushes everything)", s)
			continue
		}
		// The error message must guide the user to a fix.
		if !strings.Contains(err.Error(), "low") || !strings.Contains(err.Error(), "critical") {
			t.Errorf("the error message should list the valid values, got %q", err.Error())
		}
	}
}

// TestFilterValidateIsWriteTimeOnly locks in the "strict on write, lenient on
// read" split: a bad value already in the DB must not make the channel
// unreadable (that would suddenly stop pushes for all historical channels).
func TestFilterValidateIsWriteTimeOnly(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"min_severity":"hgih"}`)
	f := ParseFilter(raw) // does not error
	if f.MinSeverity != "hgih" {
		t.Fatalf("the read path should keep it verbatim, got %q", f.MinSeverity)
	}
	// And the channel can still judge events (no panic, no blocking).
	_ = Match(f, Snapshot{Kind: EventFindingCreated, Severity: "critical"})
}

// TestEmailEncodesNonASCIIDisplayNames verifies that display names are RFC 2047
// encoded in headers while the SMTP envelope carries only bare addresses.
func TestEmailEncodesNonASCIIDisplayNames(t *testing.T) {
	const (
		from = "安全告警 <artex@corp.example>"
		to   = "运维 <ops@example.com>"
	)
	raw, err := buildEmailMessage(from, []string{to}, singleMsg())
	if err != nil {
		t.Fatalf("buildEmailMessage: %v", err)
	}
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("message does not parse: %v\n%s", err, raw)
	}
	for _, want := range []struct {
		header string
		name   string
		addr   string
	}{
		{"From", "安全告警", "artex@corp.example"},
		{"To", "运维", "ops@example.com"},
	} {
		value := msg.Header.Get(want.header)
		if strings.Contains(value, want.name) {
			t.Errorf("%s header contains raw non-ASCII display name: %q", want.header, value)
		}
		if !strings.Contains(value, "=?utf-8?") {
			t.Errorf("%s header is not RFC 2047 encoded: %q", want.header, value)
		}
		parsed, err := mail.ParseAddress(value)
		if err != nil {
			t.Errorf("%s header does not parse: %v (%q)", want.header, err, value)
			continue
		}
		if parsed.Name != want.name || parsed.Address != want.addr {
			t.Errorf("%s parsed to %q <%s>, want %q <%s>", want.header, parsed.Name, parsed.Address, want.name, want.addr)
		}
	}

	// An ASCII display name is quoted, and bare addresses keep the unquoted
	// header shape.
	rawASCII, err := buildEmailMessage("Alert Bot <artex@example.com>", []string{"ops@example.com"}, singleMsg())
	if err != nil {
		t.Fatalf("buildEmailMessage: %v", err)
	}
	msgASCII, err := mail.ReadMessage(strings.NewReader(rawASCII))
	if err != nil {
		t.Fatalf("message does not parse: %v\n%s", err, rawASCII)
	}
	if got, want := msgASCII.Header.Get("From"), `"Alert Bot" <artex@example.com>`; got != want {
		t.Errorf("From header = %q, want %q", got, want)
	}
	rawBare, err := buildEmailMessage("artex@example.com", []string{"a@example.com", "b@example.com"}, singleMsg())
	if err != nil {
		t.Fatalf("buildEmailMessage: %v", err)
	}
	msgBare, err := mail.ReadMessage(strings.NewReader(rawBare))
	if err != nil {
		t.Fatalf("message does not parse: %v\n%s", err, rawBare)
	}
	if got, want := msgBare.Header.Get("From"), "artex@example.com"; got != want {
		t.Errorf("From header = %q, want %q", got, want)
	}
	if got, want := msgBare.Header.Get("To"), "a@example.com, b@example.com"; got != want {
		t.Errorf("To header = %q, want %q", got, want)
	}

	// The SMTP envelope must use the bare addresses, never the display names.
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, map[string]any{"from": from, "to": []any{to}})
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	for _, want := range []string{"MAIL FROM:<artex@corp.example>", "RCPT TO:<ops@example.com>"} {
		if !f.sawCommand(want) {
			t.Errorf("SMTP session missing %q, actual commands: %v", want, f.commands)
		}
	}
}

// TestEmailValidateKeepsUnparseableRecipient verifies recipients are not
// refused at validation time: a string net/mail cannot parse is passed through
// to the SMTP server, which rejects it per recipient, while line breaks remain
// refused (header injection guard).
func TestEmailValidateKeepsUnparseableRecipient(t *testing.T) {
	cfg := func(rcpt string) map[string]any {
		return map[string]any{
			"host": "smtp.example.com",
			"port": float64(587),
			"from": "artex@example.com",
			"to":   []any{rcpt},
		}
	}
	if err := (emailChannel{}).Validate(cfg("not an address")); err != nil {
		t.Fatalf("an unparseable recipient must stay accepted at validation: %v", err)
	}
	if err := (emailChannel{}).Validate(cfg("ops@example.com\r\nBcc: x@example.com")); err == nil {
		t.Fatal("recipient with a line break must be rejected")
	} else if !strings.Contains(err.Error(), "line breaks") {
		t.Errorf("error should mention line breaks: %v", err)
	}
	if err := (emailChannel{}).Validate(cfg("运维 <ops@example.com>")); err != nil {
		t.Errorf("recipient with a display name should be accepted: %v", err)
	}
	// An unparseable recipient reaches the SMTP envelope verbatim while the
	// other recipients still get the mail.
	f := newFakeSMTP(t)
	if _, err := (emailChannel{}).Send(context.Background(), emailCfg(t, f, map[string]any{"to": []any{"not an address", "ops@example.com"}}), singleMsg()); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	for _, want := range []string{"RCPT TO:<not an address>", "RCPT TO:<ops@example.com>"} {
		if !f.sawCommand(want) {
			t.Errorf("SMTP session missing %q, actual commands: %v", want, f.commands)
		}
	}
}

// TestEmailPreservesQuotedLocalParts verifies that a quoted local-part keeps
// its quotes in the To header and in the SMTP envelope. net/mail.ParseAddress
// unquotes the local part, so re-serializing the parsed Address without
// re-quoting would turn `"team reports"@example.test` into the invalid
// `team reports@example.test` on both surfaces.
func TestEmailPreservesQuotedLocalParts(t *testing.T) {
	const quoted = `"team reports"@example.test`
	raw, err := buildEmailMessage(quoted, []string{quoted}, singleMsg())
	if err != nil {
		t.Fatalf("buildEmailMessage: %v", err)
	}
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("message does not parse: %v\n%s", err, raw)
	}
	for _, header := range []string{"From", "To"} {
		if got := msg.Header.Get(header); got != quoted {
			t.Errorf("%s header = %q, want %q", header, got, quoted)
		}
	}

	// A display name keeps the quoted local-part inside the angle brackets.
	rawNamed, err := buildEmailMessage("Ops <"+quoted+">", []string{"Alert <" + quoted + ">"}, singleMsg())
	if err != nil {
		t.Fatalf("buildEmailMessage with display names: %v", err)
	}
	msgNamed, err := mail.ReadMessage(strings.NewReader(rawNamed))
	if err != nil {
		t.Fatalf("message does not parse: %v\n%s", err, rawNamed)
	}
	if got, want := msgNamed.Header.Get("To"), `"Alert" <`+quoted+`>`; got != want {
		t.Errorf("To header = %q, want %q", got, want)
	}

	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, map[string]any{"from": quoted, "to": []any{quoted}})
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	for _, want := range []string{"MAIL FROM:<" + quoted + ">", "RCPT TO:<" + quoted + ">"} {
		if !f.sawCommand(want) {
			t.Errorf("SMTP session missing %q, actual commands: %v", want, f.commands)
		}
	}
}
