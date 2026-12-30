package codegraph

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kinds of a guard. guardOther is a name that only this project knows.
const (
	guardAuthentication = "authentication"
	guardAuthorization  = "authorization"
	guardTenant         = "tenant"
	guardOther          = "other"
	guardCSRF           = "csrf"
	guardRateLimit      = "rate_limit"
)

// guardWord is what a part of a name says. alone: it is a guard without a word such as
// require or check next to it.
type guardWord struct {
	kind  string
	alone bool
	rank  int // of several in a name the highest one counts
}

var guardWords = func() map[string]guardWord {
	all := map[string]guardWord{}
	for _, l := range []struct {
		guardWord
		list string
	}{
		{guardWord{guardAuthentication, false, 1}, "user session token identity claims credential credentials"},
		{guardWord{guardAuthentication, true, 1}, "auth oauth authn authenticate authenticated authenticates authentication authenticator login loggedin logged logon " +
			"signin signed jwt principal bearer apikey passport protect protected protects"},
		{guardWord{guardAuthentication, true, 1}, "jwtware echojwt expressjwt koajwt basicauth keyauth"}, // libraries: jwtware.New
		{guardWord{guardAuthorization, false, 2}, "policy policies owner owners ownership scope scopes access allow allowed allows granted"},
		{guardWord{guardTenant, false, 3}, "org orgs organization organisation tenant workspace team member members membership account company"},
		{guardWord{guardAuthorization, true, 4}, "authorize authorized authorizes authorization authorizer authorise authorised authz rbac acl admin admins superuser " +
			"staff permission permissions perm perms role roles can cannot privilege privileged privileges ability abilities secured"},
		{guardWord{guardRateLimit, true, 5}, "ratelimit ratelimits ratelimiter ratelimiting ratelimited limiter throttle throttled throttling throttler throttles"},
		{guardWord{guardCSRF, true, 6}, "csrf xsrf antiforgery forgery authenticity nosurf"},
	} {
		for w := range words(l.list) {
			all[w] = l.guardWord
		}
	}
	return all
}()

var (
	// Two words that mean one thing.
	guardPairs = map[string]string{
		"rate limit": "ratelimit", "rate limits": "ratelimit", "rate limiter": "ratelimit", "rate limiting": "ratelimit", "rate limited": "ratelimit",
		"api key": "apikey", "access token": "token", "allow any": "public", "allow anonymous": "public", "permit all": "public",
		"o auth": "oauth", "no auth": "public", "skip auth": "public", "without auth": "public",
	}
	// A name with one of these guards nothing.
	guardNeutral = words(`cors gzip compress compression log logs logger logging logout metric metrics trace tracing timeout recover recovery recoverer
		optional optionally maybe try without disable disabled skip ignore exempt cache static parser docs swagger audit unauthorized forbidden denied`)
	guardPublic = words("public anonymous guest unauthenticated")
	// So does one with these, when it has no word of a login besides them: AllowContentType.
	guardFormat = words("content type types encoding method methods hex format")
	// These words ask for something: requireUser.
	guardVerbs = words(`require required requires ensure ensures check checks verify verifies verified assert must enforce enforces guard restrict
		restricted deny reject confirm only passes correct`)
	// And these tell whether it is there: isOwner.
	guardPredicates = words("is has can may validate validates valid belongs owns allowed allow allows permitted matches same current")
	// What a name ends with that is no check itself.
	guardThings = words(`controller controllers class classes router routers routes route service services repository repo model models store schema dto module client config page id
		manager managers dao crud view views api resource template serializer form response request entity options state handler data info list repositories count name email password`)
	// What a name starts with that does or loads something.
	guardActions = words(`handle serve render show list get post put patch delete destroy update create make save send fetch load find set add remove process
		register read write count build store sync refresh reset change invite join leave switch issue revoke normalize generate new setup init mount
		configure start run bind`)
	// What a name starts with that also stands for a look at what was sent.
	guardSent   = words("validate validates check checks")
	guardMakers = words("middleware middlewares guard filter interceptor auth required")
	// Names that only mean something with the one in front of them: auth.required.
	guardGeneric = words(`limit required middleware handler handle handlerfunc verify check guard require new default wrap func only ensure validate bearer basic
		by call apply instance unless authenticator verifier any all of from protect middlewarefunc withconfig`)
	guardImperatives = words("authorize authorizes authorise authenticate authenticates")
	// Options of Python that name a guard. Those of a route also name types and tags.
	guardOptions = words("dependencies dependency permission_classes auth view_func decorators guards middleware middlewares")
	// Options of JavaScript that name none.
	guardNoOptions = words("schema type response responses body config")
	// Of a check in the middle of a handler: what it reads belongs to the request, not to a login.
	guardInput = words("exists exist email password input body form payload data format unique name count quota status balance expired length size available stats total usage list summary summaries dir directory file path")
	// Who makes the request.
	guardIdentity = words("current principal session claims identity viewer authenticated")
	// Words that a check of a value has as well as a check of the one who asks: isValidRole.
	guardForms  = words("is valid validate validates")
	guardValues = words("role roles permission permissions token")
)

// guardName is a name in its parts, and what they say.
type guardName struct {
	words                       []string
	kind                        string
	alone, asks, tells, nothing bool
	public                      bool
}

func readGuardName(name string) guardName {
	if own, ok := strings.CutSuffix(name, "WithConfig"); ok { // JWTWithConfig, echojwt.WithConfig
		name = own
	}
	g := guardName{words: nameWords(name)}
	rank := 0
	format, login := false, false
	for _, w := range g.words {
		format = format || guardFormat[w]
		g.asks = g.asks || guardVerbs[w]
		g.tells = g.tells || guardPredicates[w]
		g.nothing = g.nothing || guardNeutral[w]
		g.public = g.public || guardPublic[w]
		if k, ok := guardWords[w]; ok {
			g.alone = g.alone || k.alone
			login = login || k.alone || w == "user" || w == "session"
			if k.rank > rank {
				g.kind, rank = k.kind, k.rank
			}
		}
	}
	g.nothing = g.nothing || format && !login
	if rank < 5 && g.public { // publicLimiter still limits
		g.kind = ""
	} else if g.kind != "" {
		g.public = false
	}
	return g
}

func (g guardName) has(set map[string]bool) bool {
	for _, w := range g.words {
		if set[w] {
			return true
		}
	}
	return false
}

// inFront returns the kind of guard that a name stands for where a function runs in front
// of a handler: an argument of the route, a decorator, router.use. weak also takes
// names such as user, which there means that somebody is logged in.
func (g guardName) inFront(weak bool) string {
	if g.kind == "" || g.nothing {
		return ""
	}
	if g.has(guardImperatives) {
		return g.kind
	}
	first, last := g.words[0], g.words[len(g.words)-1]
	if g.thing() || guardActions[first] && !guardMakers[last] && !g.has(guardIdentity) && !weak {
		return ""
	}
	if g.alone || g.asks || g.tells || weak {
		return g.kind
	}
	return ""
}

// inHandler returns the kind of guard that a call in a handler is. There the names of
// other work have the same words, as in createUser, so a call needs a word such as
// require, or the handler ends when it fails. aboutCaller: it gets the request or its user.
func (g guardName) inHandler(asksForRequest, aboutCaller, returns, denied bool) string {
	switch {
	case g.kind == "" || g.nothing:
	case g.has(guardImperatives), denied:
		return g.kind
	case g.has(guardForms) && g.has(guardValues) && !aboutCaller: // isValidRole(body.role)
	case g.has(guardInput) || guardActions[g.words[0]] && !slices.Contains(g.words, "current") && !asksForRequest || g.thing():
	case g.asks:
		return g.kind
	case returns && (g.tells || g.has(guardIdentity) || asksForRequest):
		if g.words[0] != "validate" || g.has(map[string]bool{"token": true, "session": true, "permission": true, "access": true}) || g.alone {
			return g.kind
		}
	}
	return ""
}

// thing reports whether a name ends with a word for something else than a check. isTeamManager
// asks for a role.
func (g guardName) thing() bool {
	first, last := g.words[0], g.words[len(g.words)-1]
	return !guardVerbs[first] && guardThings[last] && (first != "is" || last != "manager")
}

// vague reports whether a name says too little about a function that stands in front of a
// handler: validateUser can look at what was sent, and get_user load a row.
func (g guardName) vague(kind string) bool {
	return (guardSent[g.words[0]] || g.inFront(false) == "") && kind != guardCSRF && kind != guardRateLimit
}

// nameWords splits requireOrgMember, require_org_member and OAuth2Guard into small words.
func nameWords(name string) []string {
	var out []string
	add := func(w string) {
		w = strings.ToLower(strings.Trim(w, "0123456789"))
		if w == "" {
			return
		}
		if len(out) > 0 {
			if both, ok := guardPairs[out[len(out)-1]+" "+w]; ok {
				out[len(out)-1] = both
				return
			}
		}
		out = append(out, w)
	}
	start := 0
	var before rune
	name = clip(name, maxNameBytes)
	for i, c := range name {
		switch {
		case !unicode.IsLetter(c) && !unicode.IsDigit(c):
			add(name[start:i])
			start = i + utf8.RuneLen(c)
			if c == utf8.RuneError {
				start = i + 1
			}
		case unicode.IsUpper(c) && i > start:
			next, _ := utf8.DecodeRuneInString(name[i+utf8.RuneLen(c):])
			if !unicode.IsUpper(before) || unicode.IsLower(next) {
				add(name[start:i])
				start = i
			}
		}
		before = c
	}
	add(name[min(start, len(name)):])
	return out
}

var (
	reGuardDenied = regexp.MustCompile(`(?i)unauthori[sz]ed|forbidden|\bforbid\b|access.?denied|permission.?denied|not.?authenticated|\b40[13]\b`)
	// if not logged in: redirect("/login")
	reGuardRedirect = regexp.MustCompile(`(?i)\b(?:redirect\w*|location)\b[^\n]{0,60}(?:log[-_]?in|sign[-_]?in)`)
	// What tells who asks, and what looks a person up by what the request says.
	reGuardAsker  = regexp.MustCompile(`(?i)session|current|logged|signed.?in|auth|token|cookie|principal|identity|claims|(?:\breq|request|\bg|\bctx|\bc|this|self|locals)(?:\.|->)\w*user`)
	reGuardLookup = regexp.MustCompile(`(?i)password|passwd|quer(?:y|ies)|find|filter|select|fetch|where|verify`)
	// What a function that refuses in its own way still has.
	reGuardAsks  = regexp.MustCompile(`(?i)current.?user|\blogged|signed.?in|authenticat|authoriz|\bauth\w*(?:error|exception)|\bauth::|\bjwt\b|\bcookies?\b|\bsession(?:\[|\.get\(["']|\.\w*(?:user|uid|log|auth|admin))|(?:\breq|request|\bg|\bctx|\bc|this|self|locals)(?:\.|->)\w*user\b`)
	reGuardLogin = regexp.MustCompile(`(?i)unauthori[sz]ed|not.?authenticated|401`)
	// A status that is compared came from somewhere else.
	reGuardCompared = regexp.MustCompile(`(?:[=!]==?|\bcase|\bis|\bin)\s*[\w.:(]*$`)
	// A 403 of code without one of these is about something else than the one who asks. Where
	// a function is about a path or a file it takes one of the second list.
	reGuardWho   = regexp.MustCompile(`(?i)user|owner|member|role|admin|staff|perm|privileg|session|token|auth|claim|account|tenant|\borg|principal|identity|scope|log.?in|logged|signed|actor|current|key|credential|secret|password|\bacl|grant|allow|polic|gate|guard|header|cookie|viewer|subject|customer|access`)
	reGuardWhose = regexp.MustCompile(`(?i)user|owner|member|role|admin|session|current|token|logged`)
	reGuardFile  = regexp.MustCompile(`\b(?:paths?|filepath|files?|filename|dirs?|directory|folders?|basename|safe join)\b`)
	// The word forbidden in an answer with another status.
	reGuardCode   = regexp.MustCompile(`(?i)(?:status|code|http)[\w.:]*$`)
	reGuardStatus = regexp.MustCompile(`(?i)\b4(?:0[024-9]|[1-9]\d)\b|bad.?request|not.?found|unprocessable`)
	reGuardLeaves = regexp.MustCompile(`\b(?:return|throw|raise|abort\w*|panic|exit|die|halt|redirect\w*|head|bail|next|fail\w*)\b`)

	// Paths that everybody can ask for: a part anywhere in it, the first part behind a
	// version, and the first of all.
	reMatrixLogin = regexp.MustCompile(`(?i)^(?:log[-_]?in|sign[-_]?in|sign[-_]?up|log[-_]?out|sign[-_]?out|forgot([-_]?password)?|refresh[-_]?token|\.well-known|csrf([-_]?token)?)$`)
	// These are only public when they are not done to an object, or stand behind a login word.
	reMatrixFlow   = regexp.MustCompile(`(?i)^(?:callback|oauth2?|sso|saml)$`)
	reMatrixJoin   = regexp.MustCompile(`(?i)^(?:register|registration|reset[-_]?password|password[-_]?reset|authenticate|verify[-_]?(?:email|otp)|magic[-_]?link)$`)
	reMatrixAgain  = regexp.MustCompile(`(?i)^(?:reset|refresh)$`)
	reMatrixGrant  = regexp.MustCompile(`(?i)^(?:auth|token|sessions?)$`)                                                                                                             // to get one
	reMatrixWith   = regexp.MustCompile(`(?i)^(?:auth\w*|oauth2?|sso|log[-_]?in|sign[-_]?in|otp)/(?:verify|google|github|gitlab|facebook|apple|microsoft|twitter|linkedin|discord)$`) // the last two parts
	reMatrixPerson = regexp.MustCompile(`(?i)^(?:auth|authentication|identity|jwt|users?|accounts?|members?|customers?|passwords?|tokens?|sessions?)$`)
	reMatrixOpen   = regexp.MustCompile(`(?i)^(?:health([-_]?check)?z?|healthz|ready(?:z|iness)?|live(?:z|ness)?|ping|public|open)$`)
	reMatrixAbout  = regexp.MustCompile(`(?i)^(?:version|status|metrics|docs|redoc|openapi(?:\.json|\.yaml)?|swagger.*|favicon\.ico|robots\.txt|sitemap\.xml)$`) // for reads
	reMatrixStatic = regexp.MustCompile(`(?i)^(?:public|static|assets|css|js|img|images|fonts)$`)
	reMatrixHook   = regexp.MustCompile(`(?i)web[-_]?hooks?$`)
	reMatrixLead   = regexp.MustCompile(`(?i)^(?:api|rest|v\d+(?:\.\d+)?)$`)
	reMatrixAuth   = regexp.MustCompile(`(?i)^(?:auth\w*|oauth2?|sso|saml|log[-_]?in|sign[-_]?in|callback|connect|acs)$`)
	reMatrixObject = regexp.MustCompile(`(?i)[^s]s$`)
	// The words of a function that lets somebody in, and of one that does when its path says so too.
	reMatrixEnter   = regexp.MustCompile(`^(?:(?:do|handle|post|process|show|get|api|user|submit|render) )?(?:log ?(?:in|on|out)|sign ?(?:in|up|out)|register (?:user|account|member|customer)|(?:recover|forgot|forgotten|reset) password|password (?:recovery|reset))(?: (?:for|token|user|account|form|page|post|submit|handler|view))*$`)
	reMatrixSession = regexp.MustCompile(`^(?:create|new|start|open|store|destroy) sessions?$`)

	// A signature is checked, not made.
	reMatrixSign     = regexp.MustCompile(`(?i)construct_?event|timing_?safe_?equal|compare_?digest|(?:verif|check|valid|compare|require|ensure|match|assert).*(?:signature|hmac)|(?:signature|hmac).*(?:verif|check|valid|compare|match|guard|middleware|required|equal)`)
	reMatrixSignRead = regexp.MustCompile(`(?i)(?:(\w+)\s*:?=\s*[^\n;=]{0,80})?\b(?:header\w*|_SERVER|META|get)\b[^\n;]{0,40}["'][\w-]*signature[\w-]*["'][^\n;]{0,80}`)
	reMatrixSame     = regexp.MustCompile(`(?i)([\w.]+)\s*[!=]==?\s*\$?([\w.]+)`)
	reMatrixEqual    = regexp.MustCompile(`(?i)(?:equal|compare|verif|check|valid)\w*\s*\([^\n]{0,160}`)
)
