package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/gmail"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// The Gmail accounts the admin connects for the sign-ups of hunts: Settings, Integrations.
// Google wants an OAuth client of the site's owner for this. It is asked for once; after
// that a mailbox is connected with the consent at Google alone. What a hunt gets of them is
// in hunt_signups.go, and nothing else reads mails. A switch here opens all of them to hunts.

const (
	// gmailSettingKey holds the client and the mailboxes. Its name says secret, so that what
	// lists settings hides it; the value is sealed anyway.
	gmailSettingKey = "gmail_signup_secret"
	gmailSignInTime = 10 * time.Minute // at Google's pages
	gmailFieldMax   = 300
	gmailBoxesMax   = 10
)

// gmailClient is an OAuth client.
type gmailClient struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

func (c gmailClient) app() gmail.App { return gmail.App{ID: c.ClientID, Secret: c.ClientSecret} }

// project is the Google Cloud project of the client, the number its ID begins with.
func (c gmailClient) project() string {
	number, _, _ := strings.Cut(c.ClientID, "-")
	return number
}

// gmailBox is a connected mailbox, with the client it was connected with: a new client does
// not break it.
type gmailBox struct {
	gmailClient
	Refresh string    `json:"refresh"`
	Address string    `json:"address"`
	Ends    time.Time `json:"ends,omitzero"`   // when Google said it ends by itself
	Ended   bool      `json:"ended,omitempty"` // Google ended it
}

// gmailStore is what is stored, sealed as a whole. Its client is for the next mailbox.
type gmailStore struct {
	gmailClient
	Boxes []gmailBox `json:"boxes,omitempty"`
}

func (l gmailStore) find(address string) int {
	return slices.IndexFunc(l.Boxes, func(b gmailBox) bool { return strings.EqualFold(b.Address, address) })
}

// live are the addresses of the mailboxes Google has not ended.
func (l gmailStore) live() (out []string) {
	for _, b := range l.Boxes {
		if !b.Ended {
			out = append(out, b.Address)
		}
	}
	return out
}

// gmailSignIn is a sign-in at Google that was begun. Only the session that began it can
// finish it: a link somebody else sends the admin connects nothing.
type gmailSignIn struct {
	client                    gmailClient
	state, verifier, redirect string
	session                   [sha256.Size]byte
	until                     time.Time
}

var gmailNow = struct {
	sync.Mutex // around changes of what is stored too
	signIn     *gmailSignIn
	tokens     map[string]gmail.Token // the access tokens, by the refresh token of their mailbox
}{tokens: map[string]gmail.Token{}}

var (
	errGmailOff      = errors.New("no Gmail is connected")
	errGmailEnded    = errors.New("Google ended the connection to the Gmail")
	errGmailOther    = errors.New("the address belongs to another Gmail")
	errGmailFull     = errors.New("there are as many mailboxes as AutoAR takes")
	errGmailNoClient = errors.New("no OAuth client is saved")
	errGmailClient   = errors.New("this is no OAuth client")
	errGmailStore    = errors.New("the mailboxes could not be saved")
)

func loadGmail() (l gmailStore, err error) {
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
	if err := json.Unmarshal([]byte(text), &l); err != nil {
		return gmailStore{}, err
	}
	// Before there could be several, the one mailbox stood beside its client.
	var one gmailBox
	if json.Unmarshal([]byte(text), &one) == nil && one.Refresh != "" {
		l.Boxes = append(l.Boxes, one)
	}
	return l, nil
}

func saveGmail(l gmailStore) error {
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

// changeGmail changes what is stored, one change at a time. What was sealed with another
// secret is lost, and replaced.
func changeGmail(change func(*gmailStore) error) error {
	gmailNow.Lock()
	defer gmailNow.Unlock()
	l, err := loadGmail()
	if err != nil && !errors.Is(err, huntengine.ErrSealed) {
		return fmt.Errorf("%w: %w", errGmailStore, err)
	}
	if err := change(&l); err != nil {
		return err
	}
	if err := saveGmail(l); err != nil {
		return fmt.Errorf("%w: %w", errGmailStore, err)
	}
	return nil
}

// gmailToken is an access token for a mailbox. fresh asks for a new one: Google did not take
// the last.
func gmailToken(ctx context.Context, b gmailBox, fresh bool) (string, error) {
	if b.Ended {
		return "", errGmailEnded
	}
	gmailNow.Lock()
	t := gmailNow.tokens[b.Refresh]
	gmailNow.Unlock()
	if !fresh && time.Until(t.Until) > time.Minute {
		return t.Access, nil
	}
	t, err := b.app().Renew(ctx, b.Refresh)
	// A client that is gone or has another secret never works again for this mailbox.
	if gmail.Is(err, "invalid_grant", "invalid_client", "unauthorized_client", "deleted_client") {
		gmailEnded(b)
		return "", errGmailEnded
	}
	if err != nil {
		return "", err
	}
	gmailNow.Lock()
	gmailNow.tokens[b.Refresh] = t
	gmailNow.Unlock()
	return t.Access, nil
}

// gmailEnded marks a mailbox Google ended, unless it was connected again or disconnected
// meanwhile.
func gmailEnded(b gmailBox) {
	marked := false
	if err := changeGmail(func(l *gmailStore) error {
		for i := range l.Boxes {
			if is := &l.Boxes[i]; is.Refresh == b.Refresh && !is.Ended {
				is.Ended, marked = true, true
			}
		}
		delete(gmailNow.tokens, b.Refresh)
		return nil
	}); err != nil {
		log.Printf("[gmail] save: %v", err)
	}
	if marked {
		auditActor(huntAuditActor, "gmail.ended", b.Address, "Google no longer accepts the connection")
	}
}

// gmailMailbox is the address of a mailbox that works right now. Of several it is the one
// with the fewest of the addresses in given, so that these spread over all.
func gmailMailbox(ctx context.Context, given []string) (address string, err error) {
	l, err := loadGmail()
	if err != nil {
		return "", err
	}
	has := map[string]int{}
	for _, b := range l.Boxes {
		for _, alias := range given {
			if gmail.IsAlias(alias, b.Address) {
				has[b.Address]++
			}
		}
	}
	slices.SortStableFunc(l.Boxes, func(a, b gmailBox) int { return has[a.Address] - has[b.Address] })
	why := errGmailOff
	for _, b := range l.Boxes {
		_, err := gmailToken(ctx, b, false)
		if err == nil {
			return b.Address, nil
		}
		if !errors.Is(err, errGmailEnded) {
			log.Printf("[gmail] %s: %v", b.Address, err)
			why = err
		} else if why == errGmailOff {
			why = err
		}
	}
	return "", why
}

// gmailMails are the mails to alias since then, from the mailbox they arrive in.
func gmailMails(ctx context.Context, alias string, since time.Time) ([]gmail.Mail, error) {
	l, err := loadGmail()
	if err != nil {
		return nil, err
	}
	if len(l.Boxes) == 0 {
		return nil, errGmailOff
	}
	if i := slices.IndexFunc(l.Boxes, func(b gmailBox) bool { return gmail.IsAlias(alias, b.Address) }); i >= 0 {
		return gmailRead(ctx, l.Boxes[i], l.Boxes[i].Address, alias, since)
	}
	researcher := huntAliasOf(alias)
	if researcher == "" {
		return nil, errGmailOther
	}
	// Only the platform knows which mailbox it forwards to.
	var why error
	read := false
	for _, b := range l.Boxes {
		if b.Ended {
			continue
		}
		mails, err := gmailRead(ctx, b, researcher, alias, since)
		if len(mails) > 0 {
			return mails, nil
		}
		if err != nil && !errors.Is(err, errGmailEnded) {
			why = err
		}
		read = read || err == nil
	}
	if why == nil && !read {
		why = errGmailEnded
	}
	return []gmail.Mail{}, why
}

// gmailRead are the mails to alias in one mailbox. of is the address the alias was made of.
func gmailRead(ctx context.Context, b gmailBox, of, alias string, since time.Time) (mails []gmail.Mail, err error) {
	err = gmailAsk(ctx, b, func(access string) (err error) {
		mails, err = gmail.Mails(ctx, access, of, alias, since)
		return err
	})
	return mails, err
}

// gmailAsk asks Google something of a mailbox, once more when it no longer takes the token.
func gmailAsk(ctx context.Context, b gmailBox, ask func(access string) error) error {
	for again := false; ; again = true {
		access, err := gmailToken(ctx, b, again)
		if err != nil {
			return err
		}
		if err = ask(access); again || !gmail.Is(err, "authError") {
			return err
		}
	}
}

// gmailSearch looks for mails in all mailboxes at once: the newest of all, and how many
// mailboxes could not be read. It fails only when none could.
func gmailSearch(ctx context.Context, find gmail.Find) (all gmail.Found, unread int, err error) {
	l, err := loadGmail()
	if err != nil {
		return all, 0, err
	}
	if len(l.Boxes) == 0 {
		return all, 0, errGmailOff
	}
	var owner []string
	for _, b := range l.Boxes {
		owner = append(owner, b.Address)
	}
	found, errs := make([]gmail.Found, len(l.Boxes)), make([]error, len(l.Boxes))
	var wait sync.WaitGroup
	for i, b := range l.Boxes {
		wait.Go(func() {
			errs[i] = gmailAsk(ctx, b, func(access string) (err error) {
				found[i], err = gmail.Search(ctx, access, find, owner...)
				return err
			})
		})
	}
	wait.Wait()
	why := errGmailEnded
	for i, err := range errs {
		if err != nil {
			unread++
			if !errors.Is(err, errGmailEnded) {
				log.Printf("[gmail] %s: %v", l.Boxes[i].Address, err)
				why = err
			}
			continue
		}
		all.Mails = append(all.Mails, found[i].Mails...)
		all.Hidden += found[i].Hidden
	}
	if unread == len(l.Boxes) {
		return all, unread, why
	}
	slices.SortStableFunc(all.Mails, func(a, b gmail.Mail) int { return b.At.Compare(a.At) })
	all.Mails = all.Mails[:min(len(all.Mails), gmail.SearchMost)]
	return all, unread, nil
}

func registerGmailRoutes(r *gin.Engine, auth gin.HandlerFunc) {
	g := r.Group("/api/settings/gmail", auth, requireAdmin())
	g.GET("", apiGmailStatus)
	g.POST("/connect", apiGmailConnect)
	g.POST("/finish", apiGmailFinish)
	g.POST("/aliases", apiGmailAliases)
	g.POST("/all-mail", apiGmailAllMail)
	g.DELETE("", apiGmailDisconnect)
}

// gmailStatus is what the card shows: never the client's secret or a token.
type gmailStatus struct {
	Engine    bool           `json:"engine"`  // this AutoAR runs hunts
	Allowed   bool           `json:"allowed"` // the main switch on the server
	ClientSet bool           `json:"client_set"`
	ClientID  string         `json:"client_id"`
	Accounts  []gmailAccount `json:"accounts"`
	Aliases   []string       `json:"aliases"`  // the hunter's addresses at the platforms
	AllMail   bool           `json:"all_mail"` // hunts may read every mail
	Error     string         `json:"error"`    // what is stored cannot be used
	Warning   string         `json:"warning,omitempty"`
}

type gmailAccount struct {
	Address string `json:"address"`
	Ended   bool   `json:"ended"`
	EndsAt  int64  `json:"ends_at"` // 0 = Google named no end
}

func gmailStatusNow() gmailStatus {
	_, engineErr := huntengine.Load()
	l, err := loadGmail()
	s := gmailStatus{Engine: engineErr == nil, Allowed: huntSensitiveAllowed(), ClientSet: l.ClientSecret != "", ClientID: l.ClientID, Accounts: []gmailAccount{}, Aliases: huntAliases(), AllMail: huntReadsAllMail()}
	for _, b := range l.Boxes {
		a := gmailAccount{Address: b.Address, Ended: b.Ended}
		if !b.Ends.IsZero() {
			a.EndsAt = b.Ends.Unix()
		}
		s.Accounts = append(s.Accounts, a)
	}
	if err != nil && s.Engine {
		log.Printf("[gmail] load: %v", err)
		s.Error = "The saved accounts do not open: " + huntengine.SecretEnv + " has changed since. Connect them again."
		if !errors.Is(err, huntengine.ErrSealed) {
			s.Error = "The saved accounts could not be read."
		}
	}
	return s
}

func apiGmailStatus(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	// A connection Google ended is known only when it is used.
	l, _ := loadGmail()
	var all sync.WaitGroup
	for _, b := range l.Boxes {
		all.Go(func() {
			if _, err := gmailToken(ctx, b, false); err != nil && !errors.Is(err, errGmailEnded) {
				log.Printf("[gmail] check of %s: %v", b.Address, err)
			}
		})
	}
	all.Wait()
	c.JSON(http.StatusOK, gmailStatusNow())
}

// apiGmailConnect answers with the page at Google. The OAuth client is the saved one, or a
// new one, which is saved now: Google shows its secret once, and a sign-in can fail.
func apiGmailConnect(c *gin.Context) {
	var in struct {
		gmailClient
		Redirect string `json:"redirect"`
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
	s := &gmailSignIn{client: gmailClient{ClientID: strings.TrimSpace(in.ClientID), ClientSecret: strings.TrimSpace(in.ClientSecret)},
		state: rand.Text() + rand.Text(), verifier: gmail.Verifier(), redirect: in.Redirect, session: gmailSession(c), until: time.Now().Add(gmailSignInTime)}
	err := changeGmail(func(l *gmailStore) error {
		switch s.client {
		case gmailClient{}:
			if s.client = l.gmailClient; s.client.ClientSecret == "" {
				return errGmailNoClient
			}
		case gmailClient{ClientID: l.ClientID}:
			s.client = l.gmailClient
		}
		for _, v := range []string{s.client.ClientID, s.client.ClientSecret} {
			if v == "" || len(v) > gmailFieldMax || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' }) {
				return errGmailClient
			}
		}
		l.gmailClient, gmailNow.signIn = s.client, s
		return nil
	})
	if err != nil {
		gmailRefuse(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"url": s.client.app().AuthURL(s.redirect, s.state, s.verifier)})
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

// gmailSignInOf is the sign-in this session began with that state. It is given once.
func gmailSignInOf(c *gin.Context, state string) *gmailSignIn {
	gmailNow.Lock()
	defer gmailNow.Unlock()
	s := gmailNow.signIn
	if s == nil || time.Now().After(s.until) || s.session != gmailSession(c) || subtle.ConstantTimeCompare([]byte(s.state), []byte(state)) != 1 {
		return nil
	}
	gmailNow.signIn = nil
	return s
}

// apiGmailFinish takes what Google sent the browser back with, and adds the mailbox. One
// with the same address is renewed.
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
	s := gmailSignInOf(c, in.State)
	if s == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "This sign-in at Google was not begun here, or too long ago. Connect again."})
		return
	}
	if in.Error != "" {
		c.JSON(http.StatusConflict, gin.H{"error": gmailWords(&gmail.Error{Reason: in.Error})})
		return
	}
	// Not the request's context: a closed page must not leave a permission nobody knows.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 45*time.Second)
	defer cancel()
	t, err := s.client.app().Exchange(ctx, s.redirect, in.Code, s.verifier)
	box, was := gmailBox{gmailClient: s.client, Refresh: t.Refresh, Ends: t.Ends}, gmailBox{}
	if err == nil {
		box.Address, err = gmail.Address(ctx, t.Access)
	}
	if err == nil {
		err = changeGmail(func(l *gmailStore) error {
			if i := l.find(box.Address); i >= 0 {
				was = l.Boxes[i]
				box.Address = was.Address // as in the addresses hunts were given
				l.Boxes[i] = box
			} else if len(l.Boxes) >= gmailBoxesMax {
				return errGmailFull
			} else {
				l.Boxes = append(l.Boxes, box)
			}
			delete(gmailNow.tokens, was.Refresh)
			gmailNow.tokens[box.Refresh] = t
			return nil
		})
	}
	if err != nil {
		if token := firstNonEmptyStr(t.Refresh, t.Access); token != "" {
			if err := gmail.Revoke(ctx, token); err != nil {
				log.Printf("[gmail] revoke: %v", err)
			}
		}
		gmailRefuse(c, err)
		return
	}
	audit(c, "gmail.connect", box.Address, "for the sign-ups of hunts")
	warning := ""
	if was.Refresh != "" && was.project() != box.project() { // of one project Google would end the new one too
		warning = gmailEnd(ctx, was)
	}
	out := gmailStatusNow()
	out.Warning = warning
	c.JSON(http.StatusOK, out)
}

// gmailEnd ends the permission for a mailbox at Google. When that fails, it returns what is
// left for the admin to do.
func gmailEnd(ctx context.Context, b gmailBox) (warning string) {
	if b.Ended {
		return ""
	}
	if err := gmail.Revoke(context.WithoutCancel(ctx), b.Refresh); err != nil {
		log.Printf("[gmail] revoke: %v", err)
		return "AutoAR has forgotten the connection to " + b.Address + ", but could not end it at Google. Remove it at https://myaccount.google.com/connections."
	}
	return ""
}

// apiGmailDisconnect ends the permission for one mailbox at Google and forgets it here, also
// when Google does not answer. The client stays for the next one.
func apiGmailDisconnect(c *gin.Context) {
	l, err := loadGmail()
	if err != nil {
		gmailRefuse(c, fmt.Errorf("%w: %w", errGmailStore, err))
		return
	}
	i := l.find(c.Query("address"))
	if i < 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "This Gmail is not connected."})
		return
	}
	box := l.Boxes[i]
	warning := gmailEnd(c.Request.Context(), box)
	if err := changeGmail(func(l *gmailStore) error {
		l.Boxes = slices.DeleteFunc(l.Boxes, func(b gmailBox) bool { return b.Refresh == box.Refresh })
		delete(gmailNow.tokens, box.Refresh)
		return nil
	}); err != nil {
		gmailRefuse(c, err)
		return
	}
	audit(c, "gmail.disconnect", box.Address, firstNonEmptyStr(warning, "ended at Google"))
	s := gmailStatusNow()
	s.Warning = warning
	c.JSON(http.StatusOK, s)
}

// apiGmailAllMail switches on or off that hunts read every mail.
func apiGmailAllMail(c *gin.Context) {
	var in struct {
		On *bool `json:"on"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<16)
	if err := c.ShouldBindJSON(&in); err != nil || in.On == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	value, is := "", "off"
	if *in.On {
		value, is = "on", "on"
	}
	if err := db.SetSetting(huntMailAllEnv, value); err != nil { // first: saveEnvSetting switches it here even when that fails
		log.Printf("[gmail] save the switch for all mail: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not save the switch."})
		return
	}
	saveEnvSetting(huntMailAllEnv, value)
	audit(c, "gmail.all_mail", is, "")
	c.JSON(http.StatusOK, gmailStatusNow())
}

// gmailRefuse tells the admin why something did not work.
func gmailRefuse(c *gin.Context, err error) {
	status := http.StatusBadGateway
	switch {
	case errors.Is(err, errGmailNoClient), errors.Is(err, errGmailClient):
		status = http.StatusBadRequest
	case errors.Is(err, errGmailFull):
		status = http.StatusConflict
	case errors.Is(err, errGmailStore):
		status = http.StatusInternalServerError
	}
	log.Printf("[gmail] %v", err)
	c.JSON(status, gin.H{"error": gmailWords(err)})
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
	case errors.Is(err, errGmailFull):
		return fmt.Sprintf("AutoAR takes at most %d Gmail accounts. Disconnect one first.", gmailBoxesMax)
	case errors.Is(err, errGmailNoClient):
		return "Enter the client ID and the client secret of your Google app first."
	case errors.Is(err, errGmailClient):
		return "Paste the client ID and the client secret as Google shows them."
	case errors.Is(err, errGmailStore):
		return "AutoAR could not read or save the Gmail accounts."
	case errors.Is(err, gmail.ErrScope):
		return "The permission to read mails was not given. Connect again and leave it ticked at Google."
	case errors.Is(err, gmail.ErrAddress):
		return "This mailbox cannot get addresses with a plus, so it does not work for sign-ups."
	case gmail.Is(err, "accessNotConfigured"):
		return "The Gmail API is not enabled in your Google project. Enable it, wait a minute, and connect again."
	case gmail.Is(err, "access_denied"):
		return "The permission was not given at Google."
	case gmail.Is(err, "invalid_client", "unauthorized_client", "deleted_client"):
		return "Google does not know this client ID, or the client secret is another one. Enter both again."
	case gmail.Is(err, "invalid_grant"):
		return "Google did not accept the sign-in. Connect again."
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
