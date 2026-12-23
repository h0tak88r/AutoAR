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
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/gmail"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// The Gmail the admin connects for the sign-ups of hunts: Settings, Integrations.
// There are two ways, and one is connected at a time: its address with an app password, or
// an OAuth client of the admin's own. What a hunt gets of it is in hunt_signups.go, and
// nothing else reads mails.

const (
	// gmailSettingKey holds the connection. Its name says secret, so that what lists
	// settings hides it; the value is sealed anyway.
	gmailSettingKey = "gmail_signup_secret"
	gmailSignInTime = 10 * time.Minute // at Google's pages
	gmailLoginGood  = time.Hour        // a login with the app password is tried again after that
	gmailFieldMax   = 300

	gmailWayPassword = "app_password"
	gmailWayOAuth    = "oauth"
)

// gmailLink is what is stored, sealed as a whole.
type gmailLink struct {
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"client_secret"`
	Refresh      string    `json:"refresh,omitempty"`
	Password     string    `json:"password,omitempty"` // the app password; then there is no Refresh
	Address      string    `json:"address,omitempty"`
	Ends         time.Time `json:"ends,omitzero"`   // when Google said it ends by itself
	Ended        bool      `json:"ended,omitempty"` // Google ended it
}

func (l gmailLink) app() gmail.App { return gmail.App{ID: l.ClientID, Secret: l.ClientSecret} }
func (l gmailLink) box() gmail.Box { return gmail.Box{Address: l.Address, Password: l.Password} }
func (l gmailLink) live() bool     { return l.way() != "" && !l.Ended }

// way is how the Gmail is connected, "" when it is not.
func (l gmailLink) way() string {
	switch {
	case l.Password != "":
		return gmailWayPassword
	case l.Refresh != "":
		return gmailWayOAuth
	}
	return ""
}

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
	token      gmail.Token // an access token of the connection; with an app password only Until, for a login that went well
	of         string      // the refresh token or app password it came from
}

var (
	errGmailOff   = errors.New("no Gmail is connected")
	errGmailEnded = errors.New("Google ended the connection to the Gmail")
	errGmailOther = errors.New("the address belongs to another Gmail")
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

// gmailRead reads the mails to one address made of the connected mailbox.
type gmailRead func(ctx context.Context, alias string, since time.Time) ([]gmail.Mail, error)

// gmailAccess is the way to the mails of the connected mailbox, and its address. fresh asks
// for a new token or login: Google did not take the last.
func gmailAccess(ctx context.Context, fresh bool) (read gmailRead, address string, err error) {
	gmailNow.Lock()
	defer gmailNow.Unlock()
	l, err := loadGmail()
	switch {
	case err != nil:
		return nil, "", err
	case l.Ended:
		return nil, "", errGmailEnded
	case !l.live():
		return nil, "", errGmailOff
	}
	t, of := gmailNow.token, l.Refresh+l.Password // one of them
	if fresh || gmailNow.of != of || time.Until(t.Until) <= time.Minute {
		if l.way() == gmailWayPassword {
			t, err = gmail.Token{Until: time.Now().Add(gmailLoginGood)}, l.box().Check(ctx)
		} else {
			t, err = l.app().Renew(ctx, l.Refresh)
		}
		if gmail.Is(err, "invalid_grant") || errors.Is(err, gmail.ErrPassword) {
			l.Ended = true
			if err := saveGmail(l); err != nil {
				log.Printf("[gmail] save: %v", err)
			}
			auditActor(huntAuditActor, "gmail.ended", l.Address, "Google no longer accepts the connection")
			return nil, "", errGmailEnded
		}
		if err != nil {
			return nil, "", err
		}
		gmailNow.token, gmailNow.of = t, of
	}
	if l.way() == gmailWayPassword {
		return l.box().Mails, l.Address, nil
	}
	return func(ctx context.Context, alias string, since time.Time) ([]gmail.Mail, error) {
		return gmail.Mails(ctx, t.Access, l.Address, alias, since)
	}, l.Address, nil
}

// gmailMails are the mails to alias since then, whichever way the Gmail is connected.
func gmailMails(ctx context.Context, alias string, since time.Time) ([]gmail.Mail, error) {
	for again := false; ; again = true {
		read, address, err := gmailAccess(ctx, again)
		if err != nil {
			return nil, err
		}
		if !gmail.IsAlias(alias, address) {
			return nil, errGmailOther
		}
		mails, err := read(ctx, alias, since)
		if again || !gmail.Is(err, "authError") && !errors.Is(err, gmail.ErrPassword) {
			return mails, err
		}
	}
}

func registerGmailRoutes(r *gin.Engine, auth gin.HandlerFunc) {
	g := r.Group("/api/settings/gmail", auth, requireAdmin())
	g.GET("", apiGmailStatus)
	g.POST("/connect", apiGmailConnect)
	g.POST("/finish", apiGmailFinish)
	g.POST("/password", apiGmailPassword)
	g.DELETE("", apiGmailDisconnect)
}

// gmailStatus is what the card shows: never the client's secret, a token or a password.
type gmailStatus struct {
	Engine    bool   `json:"engine"`  // this AutoAR runs hunts
	Allowed   bool   `json:"allowed"` // the main switch on the server
	ClientID  string `json:"client_id"`
	SecretSet bool   `json:"secret_set"`
	Way       string `json:"way"`     // "app_password", "oauth", or "" = not connected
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
		Way: l.way(), Address: l.Address, Ended: l.Ended}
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
	if l.live() && l.way() == gmailWayOAuth {
		c.JSON(http.StatusConflict, gin.H{"error": "A Gmail is connected already. Disconnect it first."})
		return
	}
	next := gmailLink{ClientID: strings.TrimSpace(in.ClientID), ClientSecret: strings.TrimSpace(in.ClientSecret)}
	if l.way() == gmailWayPassword { // it stays connected until Google's consent
		next.Password, next.Address, next.Ended = l.Password, l.Address, l.Ended
	}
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
		warning := ""
		if l.Password != "" {
			warning = gmailPasswordLeft
		}
		l.Refresh, l.Ends, l.Ended, l.Password = t.Refresh, t.Ends, false, ""
		if err = saveGmail(l); err == nil {
			gmailNow.token, gmailNow.of = t, t.Refresh
			audit(c, "gmail.connect", l.Address, "for the sign-ups of hunts")
			s := gmailStatusNow()
			s.Warning = warning
			c.JSON(http.StatusOK, s)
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

// apiGmailPassword connects the Gmail with its address and an app password. Google is asked
// before anything is saved, and what was connected before is replaced.
func apiGmailPassword(c *gin.Context) {
	var in struct {
		Address  string `json:"address"`
		Password string `json:"password"`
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
	next := gmailLink{Address: strings.ToLower(strings.TrimSpace(in.Address)), Password: strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) { // Google shows it in four groups
			return -1
		}
		return r
	}, in.Password)}
	err := gmail.ErrAddress
	if len(next.Address) <= gmailFieldMax {
		err = next.box().Check(c.Request.Context())
	}
	switch {
	case errors.Is(err, gmail.ErrAddress):
		c.JSON(http.StatusBadRequest, gin.H{"error": "Type the whole address of the Gmail, such as name@gmail.com, without a plus."})
		return
	case errors.Is(err, gmail.ErrAppPassword):
		c.JSON(http.StatusBadRequest, gin.H{"error": gmailWords(err)})
		return
	case err != nil:
		log.Printf("[gmail] app password: %v", err)
		status := http.StatusBadGateway
		if errors.Is(err, gmail.ErrPassword) || errors.Is(err, gmail.ErrIMAP) || errors.Is(err, gmail.ErrBrowser) {
			status = http.StatusConflict
		}
		c.JSON(status, gin.H{"error": gmailWords(err)})
		return
	}
	gmailNow.Lock()
	defer gmailNow.Unlock()
	was, err := loadGmail()
	if err != nil {
		was = gmailLink{} // sealed with another secret: replaced
	}
	next.ClientID, next.ClientSecret = was.ClientID, was.ClientSecret
	if err := saveGmail(next); err != nil {
		log.Printf("[gmail] save: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The app password could not be saved."})
		return
	}
	gmailNow.token, gmailNow.of, gmailNow.signIn = gmail.Token{Until: time.Now().Add(gmailLoginGood)}, next.Password, nil
	audit(c, "gmail.connect", next.Address, "for the sign-ups of hunts, with an app password")
	s := gmailStatusNow()
	if was.Password != next.Password {
		s.Warning = gmailEnd(c.Request.Context(), was)
	}
	c.JSON(http.StatusOK, s)
}

const (
	gmailPasswordLeft = "AutoAR has deleted the app password, but it still works at Google. Delete it at https://myaccount.google.com/apppasswords."
	gmailOAuthLeft    = "AutoAR has forgotten the connection, but could not end it at Google. Remove it at https://myaccount.google.com/connections."
)

// gmailEnd ends at Google what AutoAR had there. It returns what is left for the admin to
// do: only the owner can delete an app password.
func gmailEnd(ctx context.Context, l gmailLink) (warning string) {
	if l.way() == gmailWayPassword {
		return gmailPasswordLeft
	}
	if l.live() {
		if err := gmail.Revoke(context.WithoutCancel(ctx), l.Refresh); err != nil {
			log.Printf("[gmail] revoke: %v", err)
			return gmailOAuthLeft
		}
	}
	return ""
}

// apiGmailDisconnect ends the permission at Google and forgets it here, also when Google
// does not answer. The client stays for the next Connect, an app password does not.
func apiGmailDisconnect(c *gin.Context) {
	gmailNow.Lock()
	defer gmailNow.Unlock()
	l, err := loadGmail()
	was, warning := l, ""
	if err != nil {
		log.Printf("[gmail] disconnect: %v", err)
		warning = gmailOAuthLeft + " An app password is deleted at https://myaccount.google.com/apppasswords."
	} else {
		warning = gmailEnd(c.Request.Context(), l)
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
	case errors.Is(err, errGmailOther):
		return "The Gmail of that address is no longer connected."
	case errors.Is(err, gmail.ErrPassword):
		return "Google did not accept this address with this app password. Check the address, and make a new app password at https://myaccount.google.com/apppasswords. " +
			"If Google has no such page for the account, turn on 2-Step Verification first; Advanced Protection and some companies do not allow app passwords."
	case errors.Is(err, gmail.ErrAppPassword):
		return "This is not an app password. An app password has 16 letters and is made at https://myaccount.google.com/apppasswords. The password of the Google account does not work here."
	case errors.Is(err, gmail.ErrIMAP):
		return "IMAP is turned off for this mailbox. Turn it on in Gmail's settings under Forwarding and POP/IMAP, or ask the admin of your company's Google account."
	case errors.Is(err, gmail.ErrBrowser):
		return "Google wants you to sign in to this Gmail with a browser first. Do that, then try again."
	case errors.Is(err, gmail.ErrBusy):
		return "Gmail refuses the connection over IMAP right now. Try again in a few minutes."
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
