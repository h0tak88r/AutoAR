package notify

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// emailDialTimeout / emailSessionTimeout bound connection setup and the whole
// SMTP session respectively. net/smtp has no timeout mechanism of its own;
// without these two, a stuck peer would hang the channel's delivery goroutine
// forever, and the channel would never send again.
const (
	emailDialTimeout    = 10 * time.Second
	emailSessionTimeout = 45 * time.Second
)

// emailChannel implements SMTP email delivery.
type emailChannel struct{}

func (emailChannel) Kind() string { return KindEmail }

// Email has no platform rate limit, but it should not be used to spam; give a
// lenient default.
func (emailChannel) DefaultRatePerMin() int { return 60 }

// Only the password is masked. SMTP host, account, and recipients are not
// secrets; masking them would only make editing harder.
func (emailChannel) SecretKeys() []string { return []string{"password"} }

// host/port decide which server the password is handed to; tls decides whether
// the transport is encrypted. Any change to the three requires re-affirming the
// password — which also makes "turn off TLS" a step that must explicitly carry
// the credential rather than a casual edit.
func (emailChannel) DestinationKeys() []string { return []string{"host", "port", "tls"} }

func (emailChannel) Validate(cfg map[string]any) error {
	if err := validateEmailConfig(cfg); err != nil {
		return err
	}
	_, err := parseRecipients(cfgStrings(cfg, "to"))
	return err
}

// validateEmailConfig checks every field except the recipient addresses.
func validateEmailConfig(cfg map[string]any) error {
	if cfgString(cfg, "host") == "" {
		return errors.New("missing SMTP server address")
	}
	port := cfgInt(cfg, "port")
	if port <= 0 || port > 65535 {
		return errors.New("invalid SMTP port (should be 1-65535)")
	}
	if cfgString(cfg, "from") == "" {
		return errors.New("missing sender address")
	}
	if len(cfgStrings(cfg, "to")) == 0 {
		return errors.New("at least one recipient address is required")
	}
	if _, err := senderAddress(cfgString(cfg, "from")); err != nil {
		return err
	}
	return nil
}

func (c emailChannel) Send(ctx context.Context, cfg map[string]any, m Message) (kept int, err error) {
	if err := validateEmailConfig(cfg); err != nil {
		return 0, Permanent(err)
	}
	host := cfgString(cfg, "host")
	port := cfgInt(cfg, "port")
	from := cfgString(cfg, "from")
	to := cfgStrings(cfg, "to")
	username := cfgString(cfg, "username")
	password := cfgString(cfg, "password")
	implicitTLS := cfgBool(cfg, "tls")

	sender, err := senderAddress(from)
	if err != nil {
		return 0, Permanent(err)
	}
	msg, recipients, err := buildEmailMessageWithRecipients(from, sender, to, m)
	if err != nil {
		return 0, Permanent(err)
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	// Closing or timing out the socket on cancellation must preserve the
	// context error without overriding SMTP replies or a successful DATA
	// acknowledgement followed by a failed QUIT.
	defer func() {
		if err != nil && ctx.Err() != nil && isSMTPTransportInterrupt(err) {
			err = ctx.Err()
		}
	}()
	client, closeSession, err := emailDial(ctx, addr, host, implicitTLS)
	if err != nil {
		return 0, err
	}
	defer closeSession()

	// STARTTLS: upgrade when the peer supports it. Credentials must not be sent
	// on a plaintext session (see the auth note below).
	if !implicitTLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				return 0, fmt.Errorf("STARTTLS failed: %w", err)
			}
		}
	}
	if username != "" {
		auth := emailAuth(client, username, password, host)
		reader := client.Text.R
		client.Text.R = bufio.NewReader(&smtpAuthReader{source: reader})
		err := client.Auth(auth)
		client.Text.R = reader
		if err != nil {
			return 0, smtpAuthError(err)
		}
	}
	// The envelope sender is the bare address; the display name stays in the header.
	envelopeFrom := addrSpec(sender)
	if err := client.Mail(envelopeFrom); err != nil {
		return 0, smtpStageError(fmt.Sprintf("sender %s rejected", envelopeFrom), err)
	}
	// One dead mailbox must not cost the others their mail: a permanent refusal
	// skips that recipient. A temporary one still ends the session, so the retry
	// reaches everyone and nobody gets the message twice.
	var rejected []error
	for _, rcpt := range recipients {
		envelope := rcpt.envelope()
		if err := client.Rcpt(envelope); err != nil {
			err = smtpStageError(fmt.Sprintf("recipient %s rejected", envelope), err)
			if !IsPermanent(err) {
				return 0, err
			}
			rejected = append(rejected, err)
		}
	}
	if len(rejected) == len(recipients) {
		return 0, Permanent(joinErrors(rejected))
	}
	if err := sendSMTPData(client, msg); err != nil {
		return 0, err
	}
	// A Quit failure does not change the fact that "the server has accepted the
	// email", so its error is ignored.
	_ = client.Quit()
	// Email has no length truncation (the full HTML body is sent); the whole
	// batch counts as delivered.
	if len(rejected) > 0 {
		return len(m.Items), &PartialError{Err: joinErrors(rejected)}
	}
	return len(m.Items), nil
}

// joinErrors joins errs on one line, for the delivery history.
func joinErrors(errs []error) error {
	texts := make([]string, len(errs))
	for i, err := range errs {
		texts[i] = err.Error()
	}
	return errors.New(strings.Join(texts, "; "))
}

// sendSMTPData sends DATA, writes the message body, and requires a complete
// CRLF-terminated 250 response before treating delivery as accepted.
//
// net/smtp's dataCloser.Close delegates to textproto.Reader.ReadResponse, which
// uses bufio.Reader.ReadLine: if the connection times out or closes after the
// server sends a partial "250 ..." prefix without a terminating newline,
// bufio.Reader.ReadLine returns the buffered bytes with err == nil and net/smtp
// reports success. Reading with bufio.Reader.ReadString('\n') and checking the
// trailing CRLF avoids counting truncated responses as delivered.
func sendSMTPData(client *smtp.Client, msg string) error {
	id, err := client.Text.Cmd("DATA")
	if err != nil {
		return fmt.Errorf("SMTP DATA failed: %w", err)
	}
	client.Text.StartResponse(id)
	defer client.Text.EndResponse(id)
	if err := readTerminatedSMTPResponse(client.Text.R, 354); err != nil {
		return fmt.Errorf("SMTP DATA failed: %w", err)
	}
	w := client.Text.DotWriter()
	if _, err := w.Write([]byte(msg)); err != nil {
		return fmt.Errorf("failed to write the email body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("failed to submit the email: %w", err)
	}
	if err := readTerminatedSMTPResponse(client.Text.R, 250); err != nil {
		return fmt.Errorf("failed to submit the email: %w", err)
	}
	return nil
}

func readTerminatedSMTPResponse(r *bufio.Reader, expectCode int) error {
	rawLine, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasSuffix(rawLine, "\r\n") {
		return textproto.ProtocolError(fmt.Sprintf("unterminated SMTP response: %q", rawLine))
	}
	line := strings.TrimSuffix(rawLine, "\r\n")
	code, continued, msg, err := parseSMTPCodeLine(line, expectCode)
	if err != nil && !continued {
		return err
	}
	multi := continued
	var messageBuilder strings.Builder
	messageBuilder.WriteString(msg)
	for continued {
		nextRaw, readErr := r.ReadString('\n')
		if readErr != nil {
			return readErr
		}
		if !strings.HasSuffix(nextRaw, "\r\n") {
			return textproto.ProtocolError(fmt.Sprintf("unterminated SMTP response: %q", nextRaw))
		}
		nextLine := strings.TrimSuffix(nextRaw, "\r\n")
		code2, more, moreMsg, parseErr := parseSMTPCodeLine(nextLine, 0)
		if parseErr != nil {
			return parseErr
		}
		if code2 != code {
			return textproto.ProtocolError(fmt.Sprintf("SMTP reply code changed from %d to %d", code, code2))
		}
		continued = more
		messageBuilder.WriteByte('\n')
		messageBuilder.WriteString(moreMsg)
	}
	if err != nil && multi {
		return &textproto.Error{Code: code, Msg: messageBuilder.String()}
	}
	return err
}

func parseSMTPCodeLine(line string, expectCode int) (code int, continued bool, message string, err error) {
	if len(line) < 3 || (len(line) > 3 && line[3] != ' ' && line[3] != '-') {
		return 0, false, "", textproto.ProtocolError(fmt.Sprintf("short response: %q", line))
	}
	code, err = strconv.Atoi(line[:3])
	if err != nil || code < 100 {
		return 0, false, "", textproto.ProtocolError(fmt.Sprintf("invalid response code: %q", line))
	}
	if len(line) > 3 {
		continued = line[3] == '-'
		message = line[4:]
	}
	if expectCode > 0 && code != expectCode {
		err = &textproto.Error{Code: code, Msg: message}
	}
	return code, continued, message, err
}

func isSMTPTransportInterrupt(err error) bool {
	if errors.Is(err, net.ErrClosed) ||
		errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne)
}

// smtpAuthReader keeps net/smtp in charge of the AUTH exchange, but only
// exposes complete lines. ReadLine would otherwise accept a partial 535 on
// EOF or timeout. Return one line at a time so any read-ahead stays in source.
type smtpAuthReader struct {
	source  *bufio.Reader
	pending string
	code    int
}

func (r *smtpAuthReader) Read(p []byte) (int, error) {
	if r.pending == "" {
		line, err := r.source.ReadString('\n')
		if err != nil {
			return 0, err
		}
		if !strings.HasSuffix(line, "\r\n") {
			return 0, textproto.ProtocolError("unterminated SMTP AUTH reply")
		}
		code, more, _, err := parseSMTPCodeLine(strings.TrimSuffix(line, "\r\n"), 0)
		if err != nil {
			return 0, err
		}
		if r.code != 0 && code != r.code {
			return 0, textproto.ProtocolError("inconsistent SMTP AUTH reply codes")
		}
		r.code = 0
		if more {
			r.code = code
		}
		// net/textproto expects a space even when the reply has no text.
		if len(line) == len("535\r\n") {
			line = line[:3] + " \r\n"
		}
		r.pending = line
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

// smtpAuthError distinguishes permanent credential/configuration rejections from
// transient transport interruptions, timeouts, and 4xx temporary server errors.
func smtpAuthError(err error) error {
	failure := fmt.Errorf("SMTP authentication failed: %w", err)
	var reply *textproto.Error
	if errors.As(err, &reply) {
		if reply.Code >= 500 && reply.Code < 600 {
			return Permanent(failure)
		}
		return failure
	}
	// Both PLAIN and LOGIN refuse to send credentials over an unencrypted
	// connection (unless the target is localhost). That is **correct** security
	// behavior and must not be bypassed, but the reason needs to be spelled out
	// — otherwise the user just sees "unencrypted connection" with no idea what
	// to do.
	if err.Error() == "unencrypted connection" {
		return Permanent(fmt.Errorf("refusing to send credentials: the connection is not encrypted. Enable TLS, or use port 465 (implicit TLS), or tick the \"Enable TLS\" checkbox (%w)", err))
	}
	if err.Error() == "wrong host name" {
		return Permanent(failure)
	}
	return failure
}

// emailAuth picks the mechanism for a username and password: PLAIN, or LOGIN
// when that is the only one of the two the server offers, as on Microsoft 365.
func emailAuth(client *smtp.Client, username, password, host string) smtp.Auth {
	_, offered := client.Extension("AUTH")
	mechanisms := strings.Fields(strings.ToUpper(offered))
	if slices.Contains(mechanisms, "LOGIN") && !slices.Contains(mechanisms, "PLAIN") {
		return &loginAuth{plain: smtp.PlainAuth("", username, password, host), answers: []string{username, password}}
	}
	return smtp.PlainAuth("", username, password, host)
}

// loginAuth implements the LOGIN mechanism, which net/smtp does not provide. The
// server prompts for the username, then for the password; the prompt text is not
// standardized, so only the order counts.
type loginAuth struct {
	// plain supplies the checks made before credentials are sent: an encrypted
	// connection (or localhost) and the expected host name.
	plain   smtp.Auth
	answers []string
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if _, _, err := a.plain.Start(server); err != nil {
		return "", nil, err
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if len(a.answers) == 0 {
		return nil, errors.New("unexpected server challenge")
	}
	answer := a.answers[0]
	a.answers = a.answers[1:]
	return []byte(answer), nil
}

// emailDial establishes the SMTP connection. The caller must run the returned
// cleanup even if QUIT has already closed the connection.
//
// implicitTLS=true uses the port-465 style "TLS on connect"; false uses 25/587
// plaintext connect followed by STARTTLS. The two must not be mixed: sending a
// plaintext greeting to port 465 gets disconnected immediately.
//
// Control hooks blockInternalDial, sharing the same guard as the HTTP channels.
// Without it SMTP would be the gap in the whole SSRF defense: host set to
// 169.254.169.254 or 127.0.0.1 would connect directly, and when the
// smtp.NewClient handshake fails it wraps the peer's reply line into the error,
// which is echoed via last_error by the delivery-history API — a semi-blind
// read primitive; the timing difference between "connection refused vs timeout"
// can also be used to probe ports. The dial phase is the final enforcement
// point and also covers DNS rebinding.
func emailDial(ctx context.Context, addr, host string, implicitTLS bool) (*smtp.Client, func(), error) {
	d := deliveryDialer(addr, emailDialTimeout)
	var conn net.Conn
	var err error
	if implicitTLS {
		td := tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
		conn, err = td.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to connect to the SMTP server: %w", err)
	}
	// DialContext stops watching ctx once connected. Keep the fallback socket
	// deadline for callers without a ctx deadline, and interrupt the socket
	// via context.AfterFunc so ctx.Err() is already set before Read/Write
	// unblocks (including during greeting or after STARTTLS).
	_ = conn.SetDeadline(time.Now().Add(emailSessionTimeout))
	raw := conn
	if tc, ok := conn.(*tls.Conn); ok {
		raw = tc.NetConn()
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		stop()
		conn.Close()
		return nil, nil, fmt.Errorf("SMTP handshake failed: %w", err)
	}
	return client, func() {
		defer stop()
		_ = client.Close()
	}, nil
}

// smtpStageError classifies a stage's failure as "retryable" or "permanent" by
// the SMTP reply code.
//
// Why the distinction matters: SMTP 4xx and 5xx have completely different
// semantics —
//   - 4xx (450 greylisting, 451 local error, 452 insufficient storage) is a
//     **temporary** refusal; the proper practice is to retry later. Greylisting
//     in particular hits almost every first delivery attempt.
//   - 5xx (550 user does not exist, 553 invalid address) is a permanent
//     refusal; retrying is pointless.
//
// If everything were judged permanent, a greylisting mail server would drop
// **every** push into failed after the first attempt — exactly the scenario
// where automatic retry should shine.
// The reply code is the first three digits of the error text; when no code can
// be extracted it is treated as retryable (better one extra try than condemning
// a possibly transient failure just because it cannot be parsed).
func smtpStageError(what string, err error) error {
	code := smtpReplyCode(err.Error())
	if code >= 500 && code < 600 {
		return Permanent(fmt.Errorf("%s: %w", what, err))
	}
	return fmt.Errorf("%s: %w", what, err)
}

// smtpReplyCode extracts the leading three-digit reply code from SMTP error
// text, returning 0 when there is none. net/smtp does not export the error code
// field, so it can only be read from the text; the format is "450 4.7.1 ...".
func smtpReplyCode(text string) int {
	if len(text) < 3 {
		return 0
	}
	n, err := strconv.Atoi(text[:3])
	if err != nil {
		return 0
	}
	return n
}

// buildEmailMessage assembles the complete RFC 5322 email.
//
// The body is base64-encoded for two reasons: first, SMTP limits a single line
// to 1000 bytes, and HTML bodies (especially digest emails) easily produce
// over-long lines; second, base64 never produces a line starting with ".",
// avoiding SMTP dot-stuffing entirely.
func buildEmailMessage(from string, to []string, m Message) (string, error) {
	sender, err := senderAddress(from)
	if err != nil {
		return "", err
	}
	msg, _, err := buildEmailMessageWithRecipients(from, sender, to, m)
	return msg, err
}

func buildEmailMessageWithRecipients(from string, sender *mail.Address, to []string, m Message) (string, []recipient, error) {
	// From and To go into header lines: a CR or LF would start a new header.
	recipients, err := parseRecipients(to)
	if err != nil {
		return "", nil, err
	}
	formatted := make([]string, 0, len(recipients))
	for _, rcpt := range recipients {
		formatted = append(formatted, rcpt.header())
	}
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", formatAddress(sender))
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(formatted, ", "))
	// RFC 5322 requires Date and recommends Message-ID. Not every submission
	// server adds them, and spam filters penalize mail without them.
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", rand.Text(), messageIDDomain(from))
	// A non-ASCII subject must be RFC 2047 encoded, otherwise clients display it
	// as mojibake.
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", htmlTitle(m)))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	// Email has no hard length limit, so the body is not truncated.
	b.WriteString("\r\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(htmlBody(m, 0)))
	// base64 is wrapped at 76 characters per RFC 2045.
	for len(encoded) > 76 {
		b.WriteString(encoded[:76] + "\r\n")
		encoded = encoded[76:]
	}
	b.WriteString(encoded + "\r\n")
	return b.String(), recipients, nil
}

// senderAddress parses the configured sender with net/mail, so a display name and
// comments are accepted and the bare address is what gets used. A line break is
// refused before parsing: the value lands in header lines.
func senderAddress(from string) (*mail.Address, error) {
	if hasLineBreak(from) {
		return nil, errors.New("sender address must not contain line breaks")
	}
	addr, err := mail.ParseAddress(from)
	if err != nil {
		return nil, fmt.Errorf("invalid sender address: %w", err)
	}
	return addr, nil
}

// recipient is one configured "to" entry. addr is nil when the configured
// string does not parse with net/mail: such a value is passed through verbatim
// to the header and the SMTP envelope, where the server rejects it per
// recipient. Channel validation must not refuse it (the existing contract is
// pinned by TestNotifyRecordsUnstorableErrorText).
type recipient struct {
	addr *mail.Address
	raw  string
}

func (r recipient) header() string {
	if r.addr == nil {
		return r.raw
	}
	return formatAddress(r.addr)
}

func (r recipient) envelope() string {
	if r.addr == nil {
		return r.raw
	}
	return addrSpec(r.addr)
}

func parseRecipients(to []string) ([]recipient, error) {
	recipients := make([]recipient, 0, len(to))
	for _, raw := range to {
		if hasLineBreak(raw) {
			return nil, errors.New("recipient address must not contain line breaks")
		}
		addr, err := mail.ParseAddress(raw)
		if err != nil {
			addr = nil
		}
		recipients = append(recipients, recipient{addr: addr, raw: raw})
	}
	return recipients, nil
}

func formatAddress(addr *mail.Address) string {
	if addr.Name == "" {
		return addrSpec(addr)
	}
	return addr.String()
}

// addrSpec renders the bare address for the SMTP envelope and for a header
// without a display name. net/mail.ParseAddress unquotes a quoted local-part
// (`"team reports"@example.test` parses to Address `team reports@example.test`),
// so addr.Address alone would serialize it unquoted and invalid. String() on a
// name-less copy re-quotes the local-part when RFC 5322 requires it and wraps
// the result in angle brackets, which are stripped here.
func addrSpec(addr *mail.Address) string {
	bare := *addr
	bare.Name = ""
	return strings.TrimSuffix(strings.TrimPrefix(bare.String(), "<"), ">")
}

// hasLineBreak reports whether s contains CR or LF.
func hasLineBreak(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

// messageIDDomain is the right-hand side of a Message-ID: the domain of the parsed
// sender address, or "localhost" when there is none (or the sender does not parse).
func messageIDDomain(from string) string {
	addr, err := senderAddress(from)
	if err != nil {
		return "localhost"
	}
	if i := strings.LastIndex(addr.Address, "@"); i >= 0 && i+1 < len(addr.Address) {
		return addr.Address[i+1:]
	}
	return "localhost"
}
