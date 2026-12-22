package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/gmail"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// The Gmail the admin connects for the sign-ups of hunts: Settings, "Gmail for sign-ups".
// What a hunt gets of it is in hunt_signups.go, and nothing else reads mails.

const (
	// gmailSettingKey holds the connection. Its name says secret, so that what lists
	// settings hides it; the value is sealed anyway.
	gmailSettingKey = "gmail_signup_secret"
	gmailSignInTime = 10 * time.Minute // at Google's pages
	gmailFieldMax   = 300
)

// gmailLink is what is stored, sealed as a whole.
type gmailLink struct {
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"client_secret"`
	Refresh      string    `json:"refresh,omitempty"`
	Address      string    `json:"address,omitempty"`
	Ends         time.Time `json:"ends,omitzero"`   // when Google said it ends by itself
	Ended        bool      `json:"ended,omitempty"` // Google ended it
}

func (l gmailLink) app() gmail.App { return gmail.App{ID: l.ClientID, Secret: l.ClientSecret} }
func (l gmailLink) live() bool     { return l.Refresh != "" && !l.Ended }

// gmailSignIn is a sign-in at Google that was begun. Only the session that began it can
// finish it: a link somebody else sends the admin connects nothing.
type gmailSignIn struct {
	state, verifier, redirect string
	session                   [sha256.Size]byte
	until                     time.Time
}

var gmailNow struct {
	sync.Mutex // around the stored connection too
	signIn     *gmailSignIn
	token      gmail.Token // an access token of the connection
	of         string      // the refresh token it came from
}

var (
	errGmailOff   = errors.New("no Gmail is connected")
	errGmailEnded = errors.New("Google ended the connection to the Gmail")
)

func loadGmail() (l gmailLink, err error) {
	sealed, err := db.GetSetting(gmailSettingKey)
	if err != nil || sealed == "" {
		return l, err
	}
	keys, err := huntengine.Keys()
	if err != nil {
		return l, err
	}
	text, err := keys.Open(gmailSettingKey, sealed)
	if err != nil {
		return l, err
	}
	return l, json.Unmarshal([]byte(text), &l)
}

func saveGmail(l gmailLink) error {
	keys, err := huntengine.Keys()
	if err != nil {
		return err
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	sealed, err := keys.Seal(gmailSettingKey, string(b))
	if err != nil {
		return err
	}
	return db.SetSetting(gmailSettingKey, sealed)
}

// gmailAccess is an access token for the connected mailbox, and its address. fresh asks
// for a new one: Google did not take the last.
func gmailAccess(ctx context.Context, fresh bool) (access, address string, err error) {
	gmailNow.Lock()
	defer gmailNow.Unlock()
	l, err := loadGmail()
	switch {
	case err != nil:
		return "", "", err
	case l.Ended:
		return "", "", errGmailEnded
	case !l.live():
		return "", "", errGmailOff
	}
	if t := gmailNow.token; !fresh && gmailNow.of == l.Refresh && time.Until(t.Until) > time.Minute {
		return t.Access, l.Address, nil
	}
	t, err := l.app().Renew(ctx, l.Refresh)
	if gmail.Is(err, "invalid_grant") {
		l.Ended = true
		if err := saveGmail(l); err != nil {
			log.Printf("[gmail] save: %v", err)
		}
		auditActor(huntAuditActor, "gmail.ended", l.Address, "Google no longer accepts the connection")
		return "", "", errGmailEnded
	}
	if err != nil {
		return "", "", err
	}
	gmailNow.token, gmailNow.of = t, l.Refresh
	return t.Access, l.Address, nil
}

func registerGmailRoutes(r *gin.Engine, auth gin.HandlerFunc) {
	g := r.Group("/api/settings/gmail", auth, requireAdmin())
	g.GET("", apiGmailStatus)
	g.POST("/connect", apiGmailConnect)
	g.POST("/finish", apiGmailFinish)
	g.DELETE("", apiGmailDisconnect)
}

// gmailStatus is what the card shows: never the client's secret, never a token.
type gmailStatus struct {
	Engine    bool   `json:"engine"`  // this AutoAR runs hunts
	Allowed   bool   `json:"allowed"` // the main switch on the server
	ClientID  string `json:"client_id"`
	SecretSet bool   `json:"secret_set"`
	Address   string `json:"address"` // "" = not connected
	Ended     bool   `json:"ended"`
	EndsAt    int64  `json:"ends_at"` // 0 = Google named no end
	Error     string `json:"error"`   // the stored connection cannot be used
	Warning   string `json:"warning,omitempty"`
}

func gmailStatusNow() gmailStatus {
	_, engineErr := huntengine.Load()
	l, err := loadGmail()
	s := gmailStatus{Engine: engineErr == nil, Allowed: huntSensitiveAllowed(), ClientID: l.ClientID, SecretSet: l.ClientSecret != "",
		Address: l.Address, Ended: l.Ended}
	if !l.Ends.IsZero() {
		s.EndsAt = l.Ends.Unix()
	}
	if err != nil && s.Engine {
		log.Printf("[gmail] load: %v", err)
		s.Error = "The saved connection does not open: " + huntengine.SecretEnv + " has changed since. Connect again."
		if !errors.Is(err, huntengine.ErrSealed) {
			s.Error = "The saved connection could not be read."
		}
	}
	return s
}

func apiGmailStatus(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	// A connection Google ended is known only when it is used.
	if _, _, err := gmailAccess(ctx, false); err != nil && !errors.Is(err, errGmailOff) && !errors.Is(err, errGmailEnded) {
		log.Printf("[gmail] check: %v", err)
	}
	c.JSON(http.StatusOK, gmailStatusNow())
}

// apiGmailConnect saves the OAuth client and answers with the page at Google. The client
// is saved now: Google shows its secret once, and a sign-in can fail.
func apiGmailConnect(c *gin.Context) {
	var in struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"` // empty = the saved one
		Redirect     string `json:"redirect"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<16)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	if _, err := huntengine.Load(); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "This AutoAR has no hunt engine, so there is nothing that signs up."})
		return
	}
	if !gmailRedirectOK(in.Redirect) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Google sends a browser back only to an https address with a domain name, or to localhost. Open AutoAR there."})
		return
	}
	gmailNow.Lock()
	defer gmailNow.Unlock()
	l, err := loadGmail()
	if err != nil {
		l = gmailLink{} // sealed with another secret: replaced
	}
	if l.live() {
		c.JSON(http.StatusConflict, gin.H{"error": "A Gmail is connected already. Disconnect it first."})
		return
	}
	next := gmailLink{ClientID: strings.TrimSpace(in.ClientID), ClientSecret: strings.TrimSpace(in.ClientSecret)}
	if next.ClientSecret == "" && next.ClientID == l.ClientID {
		next.ClientSecret = l.ClientSecret
	}
	for _, v := range []string{next.ClientID, next.ClientSecret} {
		if v == "" || len(v) > gmailFieldMax || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' }) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Paste the client ID and the client secret as Google shows them."})
			return
		}
	}
	if err := saveGmail(next); err != nil {
		log.Printf("[gmail] save: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The client could not be saved."})
		return
	}
	s := &gmailSignIn{state: rand.Text() + rand.Text(), verifier: gmail.Verifier(), redirect: in.Redirect,
		session: gmailSession(c), until: time.Now().Add(gmailSignInTime)}
	gmailNow.signIn = s
	c.JSON(http.StatusOK, gin.H{"url": next.app().AuthURL(s.redirect, s.state, s.verifier)})
}

// gmailRedirectOK reports whether Google accepts the address of the settings page.
func gmailRedirectOK(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Path != "/settings" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(raw) > gmailFieldMax {
		return false
	}
	host := u.Hostname()
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return u.Scheme == "http" || u.Scheme == "https"
	}
	_, ip := netip.ParseAddr(host)
	return u.Scheme == "https" && ip != nil && strings.Contains(host, ".")
}

// gmailSession is the admin's session, by the token it signs its requests with.
func gmailSession(c *gin.Context) [sha256.Size]byte {
	return sha256.Sum256([]byte(c.GetHeader("Authorization")))
}

// apiGmailFinish takes what Google sent the browser back with.
func apiGmailFinish(c *gin.Context) {
	var in struct {
		State string `json:"state"`
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<16)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	gmailNow.Lock()
	defer gmailNow.Unlock()
	s := gmailNow.signIn
	if s == nil || time.Now().After(s.until) || s.session != gmailSession(c) || subtle.ConstantTimeCompare([]byte(s.state), []byte(in.State)) != 1 {
		c.JSON(http.StatusConflict, gin.H{"error": "This sign-in at Google was not begun here, or too long ago. Press Connect again."})
		return
	}
	gmailNow.signIn = nil // once
	if in.Error != "" {
		c.JSON(http.StatusConflict, gin.H{"error": gmailWords(&gmail.Error{Reason: in.Error})})
		return
	}
	l, err := loadGmail()
	if err != nil {
		log.Printf("[gmail] load: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The saved client could not be read."})
		return
	}
	// Not the request's context: a closed page must not leave a permission nobody knows.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 45*time.Second)
	defer cancel()
	t, err := l.app().Exchange(ctx, s.redirect, in.Code, s.verifier)
	if err == nil {
		l.Address, err = gmail.Address(ctx, t.Access)
	}
	if err == nil {
		l.Refresh, l.Ends, l.Ended = t.Refresh, t.Ends, false
		if err = saveGmail(l); err == nil {
			gmailNow.token, gmailNow.of = t, t.Refresh
			audit(c, "gmail.connect", l.Address, "for the sign-ups of hunts")
			c.JSON(http.StatusOK, gmailStatusNow())
			return
		}
	}
	log.Printf("[gmail] connect: %v", err)
	if token := firstNonEmptyStr(t.Refresh, t.Access); token != "" {
		if err := gmail.Revoke(ctx, token); err != nil {
			log.Printf("[gmail] revoke: %v", err)
		}
	}
	c.JSON(http.StatusBadGateway, gin.H{"error": gmailWords(err)})
}

// apiGmailDisconnect ends the permission at Google and forgets it here, also when Google
// does not answer. The client stays for the next Connect.
func apiGmailDisconnect(c *gin.Context) {
	gmailNow.Lock()
	defer gmailNow.Unlock()
	l, err := loadGmail()
	was, warning := l, ""
	if err == nil && l.live() {
		err = gmail.Revoke(context.WithoutCancel(c.Request.Context()), l.Refresh)
	}
	if err != nil {
		log.Printf("[gmail] disconnect: %v", err)
		warning = "AutoAR has forgotten the connection, but could not end it at Google. Remove it at https://myaccount.google.com/connections."
	}
	if l = (gmailLink{ClientID: l.ClientID, ClientSecret: l.ClientSecret}); l.ClientID == "" {
		err = db.SetSetting(gmailSettingKey, "")
	} else {
		err = saveGmail(l)
	}
	if err != nil {
		log.Printf("[gmail] save: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The connection could not be removed."})
		return
	}
	gmailNow.token, gmailNow.of, gmailNow.signIn = gmail.Token{}, "", nil
	audit(c, "gmail.disconnect", was.Address, firstNonEmptyStr(warning, "ended at Google"))
	s := gmailStatusNow()
	s.Warning = warning
	c.JSON(http.StatusOK, s)
}

// gmailWords says what went wrong, for the admin and for a hunt.
func gmailWords(err error) string {
	switch {
	case errors.Is(err, errGmailOff):
		return "No Gmail is connected. The admin does that in AutoAR's settings."
	case errors.Is(err, errGmailEnded):
		return "Google ended the connection to the Gmail. The admin has to connect it again in AutoAR's settings."
	case errors.Is(err, gmail.ErrScope):
		return "The permission to read mails was not given. Press Connect again and leave it ticked at Google."
	case errors.Is(err, gmail.ErrAddress):
		return "This mailbox cannot get addresses with a plus, so it does not work for sign-ups."
	case gmail.Is(err, "accessNotConfigured"):
		return "The Gmail API is not enabled in your Google Cloud project. Enable it and wait a minute, then press Connect again."
	case gmail.Is(err, "access_denied"):
		return "The permission was not given at Google."
	case gmail.Is(err, "invalid_client", "unauthorized_client", "deleted_client"):
		return "Google does not know this client, or its secret is another one. Check both and press Connect again."
	case gmail.Is(err, "invalid_grant"):
		return "Google did not accept the sign-in. Press Connect again."
	}
	var ge *gmail.Error
	if errors.As(err, &ge) && ge.Status != 0 {
		return ge.Error() + "."
	}
	if ge != nil {
		return "Google did not allow it."
	}
	return "Google does not answer right now."
}
