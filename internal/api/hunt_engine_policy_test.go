package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestHuntPolicyIdentity(t *testing.T) {
	one := func(name, value string) huntIdentity { return huntIdentity{Headers: []huntHeader{{name, value}}} }
	agent := func(s string) huntIdentity { return huntIdentity{UserAgent: s} }
	for text, want := range map[string]struct {
		id      huntIdentity
		missing string
	}{
		// The ways programs write it.
		"Every request has to carry this header:\n\n```\nX-Bug-Bounty: <your HackerOne username>\n```": {one("X-Bug-Bounty", "hunter-7"), ""},
		"Please include the following header in all requests: `X-HackerOne-Research: [H1 username]`":   {one("X-HackerOne-Research", "hunter-7"), ""},
		"Add a custom header to your traffic, X-Bug-Bounty: HackerOne-<username>, so we can see you.":  {one("X-Bug-Bounty", "HackerOne-hunter-7"), ""},
		"| Username | X-Bug-Bounty: HackerOne-<username> | X-Bug-Bounty: HackerOne-testaccount |\n| Unique identifier | X-Bug-Bounty: ID-<sha256-flag> | X-Bug-Bounty: ID-bfe1 |": {
			one("X-Bug-Bounty", "HackerOne-hunter-7"), ""},
		"* Header: **X-Intigriti-Username: {Username}**":                                              {one("X-Intigriti-Username", "hunter-7"), ""},
		"Set `Bugcrowd-Username: your-bugcrowd-username` on all your HTTP traffic.":                   {one("Bugcrowd-Username", "hunter-7"), ""},
		"Requests must have the `X-Bug-Bounty` header with your HackerOne username.":                  {one("X-Bug-Bounty", "hunter-7"), ""},
		"Send X-Bug-Bounty: H1\\_USERNAME with each request.":                                         {one("X-Bug-Bounty", "hunter-7"), ""},
		"<p>Add <code>X-Bug-Bounty: &lt;username&gt;</code> to every request.</p>":                    {one("X-Bug-Bounty", "hunter-7"), ""},
		"All requests need the header `X-Acme-Test: vdp-2026`.":                                       {one("X-Acme-Test", "vdp-2026"), ""},
		"Please use the header 'X-BugBounty: True' while testing.":                                    {one("X-BugBounty", "True"), ""},
		"Append the following to your User-Agent:\n\n    -BugBounty-acme-31337":                       {agent("-BugBounty-acme-31337"), ""},
		"Your User-Agent must contain `acme-bounty/1.0`.":                                             {agent("acme-bounty/1.0"), ""},
		"Use a custom User-Agent, `bounty-<h1-username>`, for all testing.":                           {agent("bounty-hunter-7"), ""},
		"Add your HackerOne username to the User-Agent of your tools.":                                {agent("hunter-7"), ""},
		"User-Agent: acme-research (<handle>)":                                                        {agent("acme-research (hunter-7)"), ""},
		"Either set `X-Bug-Bounty: <username>` or add `BugBounty` to your user-agent on all requests": {huntIdentity{Headers: []huntHeader{{"X-Bug-Bounty", "hunter-7"}}, UserAgent: "BugBounty"}, ""},

		"Add the header `X-Bug-Bounty: <your_H1-username>` to your requests.":                                 {one("X-Bug-Bounty", "hunter-7"), ""},
		"Send `X-Bug-Bounty: <username>@wearehackerone.com` with every request.":                              {one("X-Bug-Bounty", "hunter-7@wearehackerone.com"), ""},
		"Set `X-Bug-Bounty: HackerOne-` followed by your username on every request.":                          {one("X-Bug-Bounty", "HackerOne-hunter-7"), ""},
		"Every request: `X-Bug-Bounty: <username>` and `X-Scanner: <tool name>`, so we can identify traffic.": {huntIdentity{Headers: []huntHeader{{"X-Bug-Bounty", "hunter-7"}, {"X-Scanner", "AutoAR"}}}, ""},
		"All testing must use the User-Agent `Mozilla/5.0 (X11; Linux) Safari/537.36 acme-bounty`.":           {agent("acme-bounty"), ""},
		"| Header | Value |\n| X-Bug-Bounty | <your username> |":                                              {one("X-Bug-Bounty", "hunter-7"), ""},

		// A dash for the colon, and a sentence without quotes.
		"Domain required - acme.example\nUser agent - hackerone-<username>": {agent("hackerone-hunter-7"), ""},
		">User agent - hackerone-<username> ":                               {agent("hackerone-hunter-7"), ""},
		"* **User-Agent** – `hackerone-<your username>` (required)":         {agent("hackerone-hunter-7"), ""},
		"Set this user agent:\nUser agent - hackerone-<username>":           {agent("hackerone-hunter-7"), ""},
		huntTestAgentFAQ: {agent("hackerone-hunter-7"), ""},
		"Domain required - acme.example\nUser agent - hackerone-<username>\n\n## FAQ\n\n" + huntTestAgentFAQ: {agent("hackerone-hunter-7"), ""},
		huntTestAgentFAQ + "\n>User agent - hackerone-<username> ":                                           {agent("hackerone-hunter-7"), ""},
		"Set a custom User-Agent, e.g. hackerone-[your username], in your tools.":                            {agent("hackerone-hunter-7"), ""},
		"Test accounts are named acme-<username>. Add your username to the User-Agent.":                      {agent("hunter-7"), ""},
		"Set this user agent:\nUser agent - acme-bounty":                                                     {agent("acme-bounty"), ""},
		"Set your User-Agent to a string like acme-<username>.":                                              {agent("acme-hunter-7"), ""},
		"Add your username to the User-Agent.\n\n" + huntTestAgentFAQ:                                        {agent("hackerone-hunter-7"), ""},

		// The same kind of word for something else, next to the User-Agent.
		"Reports must name the User-Agent and the test account (acme-<username>) you used.\n\nSend `User-Agent: hackerone-<username>` with every request.": {agent("hackerone-hunter-7"), ""},
		"Name your test account acme-<username> and tell us the User-Agent you used.\nUser agent - hackerone-<username>":                                   {agent("hackerone-hunter-7"), ""},
		"Add acme-<username> to your User-Agent.\n\nThe whole header is `User-Agent: hackerone-<username>`.":                                               {agent("hackerone-hunter-7"), ""},
		"Register as acme-<username> and send this User-Agent:\nacme-scan-<username>":                                                                      {agent("acme-scan-hunter-7"), ""},
		"Sign up as acme+<username>@example.com and add your username to the User-Agent.":                                                                  {agent("hunter-7"), ""},

		// Nothing AutoAR could fill in: said, not made up.
		"Send `X-Bug-Bounty-Email: <your-email>` with every request.": {huntIdentity{}, "X-Bug-Bounty-Email: <your-email>"},
		"Add your username, for example `X-Bug-Bounty: johndoe`.":     {huntIdentity{}, "X-Bug-Bounty: johndoe"},

		// No demand at all.
		"* Missing security headers, for example X-Frame-Options: DENY or `X-XSS-Protection: 1`":       {},
		"* Host header injection and X-Forwarded-For: 127.0.0.1 without impact":                        {},
		"Integration keys are sent in the `x-api-key` header.":                                         {},
		"Authenticate every request with `X-Api-Key: <your key>` and `Authorization: Bearer <token>`.": {},
		"To reach the old site, set the `X-Acme-Variant: b` header.":                                   {},
		"Keep your normal User-Agent.":                                                                 {},
		"* Vulnerabilities that only affect users of outdated user agents":                             {},
		"Report through HackerOne: https://platform.example/acme":                                      {},
		"Do not send X-Bug-Bounty: test":                                                               {},
		"* Rate limiting or brute force issues on non-authentication endpoints":                        {},
		"We answer 90 percent of reports in 2 days and pay 3 to 5 bounties per week.":                  {},

		"User agent - optional":                                                          {},
		"* Browser and user agent - any":                                                 {},
		"Outdated user agents - not accepted":                                            {},
		"* User agent - bounty hunters may use any":                                      {},
		"* User agent - [browser name]":                                                  {},
		"Never set this:\nDo not use the user agent - acme-<username>":                   {},
		"Report template:\n* User agent - [name]":                                        {},
		"Include in the report: IP address, user agent, account name (acme-<username>).": {},
		"You no longer need to add hackerone-<username> to your User-Agent.":             {},
		"Requests with acme-<username> as the User-Agent are blocked by the WAF.":        {},
		"Tell us the user agent you use:\nUser agent - optional":                         {},

		// How fast.
		"Stay below 3 requests per second in total.":                                                  {huntIdentity{PerSecond: 3}, ""},
		"* Automated scanning is limited to 10 req/s; keep login pages under 60 requests per minute.": {huntIdentity{PerSecond: 1}, ""},
		"Use no more than five requests per second.":                                                  {huntIdentity{PerSecond: 5}, ""},
		"Throttle your tools to at most 2 rps":                                                        {huntIdentity{PerSecond: 2}, ""},
	} {
		id, missing := huntPolicyIdentity(text, "hunter-7")
		if fmt.Sprint(id) != fmt.Sprint(want.id) || strings.Join(missing, "|") != want.missing {
			t.Errorf("%s\n got %+v %q\nwant %+v %q", text, id, missing, want.id, want.missing)
		}
	}
	// Without the name the header stays out, and is named as missing, with all that belongs to it.
	for text, want := range map[string]string{
		"User agent - hackerone-<username>":                        "User-Agent: hackerone-<username>",
		">User agent - hackerone-<username> ":                      "User-Agent: hackerone-<username>",
		huntTestAgentFAQ:                                           "User-Agent: hackerone-<your username>",
		"User agent - hackerone-<username>\n\n" + huntTestAgentFAQ: "User-Agent: hackerone-<username>",
		huntTestAgentFAQ + "\nUser agent - hackerone-<username>":   "User-Agent: hackerone-<username>",
	} {
		if id, missing := huntPolicyIdentity(text, ""); !id.empty() || !slices.Equal(missing, []string{want}) {
			t.Errorf("%s\nwithout a name: %+v %q", text, id, missing)
		}
	}
	id, missing := huntPolicyIdentity("Every request must carry `X-Bug-Bounty: <your-username>` and a User-Agent with `acme/1`.", "")
	if len(id.Headers) != 0 || id.UserAgent != "acme/1" || !slices.Equal(missing, []string{"X-Bug-Bounty: <your-username>"}) {
		t.Errorf("without a name: %+v %q", id, missing)
	}
}

// An answer that gives the form of the User-Agent in the middle of a sentence, and then somebody's.
const huntTestAgentFAQ = "Yes! To get a harmless payload past the firewall, you can do so adding hackerone-<your username> to your User-Agent HTTP Header " +
	"i.e. Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 hackerone-0x1y1z"

const huntTestPolicy = `# Acme

Acme has 4,000 customers.

## Identify your traffic

So that we can tell you apart from an attacker, every request has to carry this header:

` + "```\nX-Bug-Bounty: <your HackerOne username>\n```" + `

In addition, append the following to the User-Agent of every tool:

    acme-bounty/1.0

## Rules of engagement

* Submit one bug per report.
* Stay below 3 requests per second in total.
* Do not test the contact form on www.acme.example.

## Rewards

| High | 2,000 |

Payments are made only through the platform.

## Out of scope vulnerabilities

When reporting, consider the impact. The following issues are considered out of scope:

* Clickjacking on pages with no sensitive actions
* Self-XSS

## Safe harbor

We will not take legal action.
`

func TestHuntPolicyRules(t *testing.T) {
	got := huntPolicyRules(huntTestPolicy)
	for _, want := range []string{
		"So that we can tell you apart from an attacker, every request has to carry this header: X-Bug-Bounty: <your HackerOne username>",
		"In addition, append the following to the User-Agent of every tool: acme-bounty/1.0",
		"Rules of engagement: Submit one bug per report.; Stay below 3 requests per second in total.; Do not test the contact form on www.acme.example.",
		"Payments are made only through the platform.",
		"When reporting, consider the impact. The following issues are considered out of scope: Clickjacking on pages with no sensitive actions; Self-XSS",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if len(got) != 5 {
		t.Errorf("rules = %q", got)
	}
	// A policy delivered as HTML reads the same.
	web := "<h2>Not accepted</h2><ul><li>Clickjacking</li><li>Self-XSS</li></ul><h2>About us</h2><p>We sell shoes.</p><p>Do not test payments.</p>"
	if got := huntPolicyRules(web); !slices.Equal(got, []string{"Not accepted: Clickjacking; Self-XSS", "Do not test payments."}) {
		t.Errorf("html = %q", got)
	}
	// A long paragraph is shortened to its rules, not cut in the middle.
	long := strings.Repeat("Acme makes many things for many people in many places. ", 12) + "Never touch the billing of other shops."
	if got := huntPolicyRules(long); !slices.Equal(got, []string{"Never touch the billing of other shops."}) {
		t.Errorf("long = %q", got)
	}
}

// The name comes from the account on the program's platform, or from nowhere.
func TestHuntHunterName(t *testing.T) {
	huntTestDB(t)
	save := func(platform, label, name string, share int, enabled bool) {
		t.Helper()
		id, err := db.UpsertBBPAccount(db.BBPAccount{Platform: platform, Label: label, Username: name, Token: "t-" + label, Enabled: enabled})
		if err == nil {
			err = db.SetBBPAccountMoneyShare(id, share)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	p, err := loadHuntProgram("h1", "acme")
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		if got := p.hunter(); got != want {
			t.Errorf("hunter = %q, want %q", got, want)
		}
	}
	check("")
	save("bc", "other platform", "crowd-name", 100, true)
	save("h1", "off", "old-name", 100, false)
	save("h1", "mail", "somebody@mail.example.com", 100, true)
	check("")
	save("h1", "main", "hunter-7", 100, true)
	check("hunter-7")
	save("h1", "friend", "friend-9", 20, true)
	check("hunter-7") // the owner's own account
	save("h1", "second", "hunter-8", 100, true)
	check("")
	p.In[0].Accounts = []string{"Second"} // the only one that sees the program
	check("hunter-8")
}

// A program added by hand has no platform, but its link may be on one. The hunter's name and
// researcher address are taken from there, and nothing else: the handle can be that of another
// program on the platform.
func TestHuntLinkOfAProgramAddedByHand(t *testing.T) {
	huntTestDB(t)
	policy := "Domain required - wearehackerone.com\nUser agent - hackerone-<username>\nX-Bug-Bounty: <username>"
	for handle, link := range map[string]string{"linked": "https://hackerone.com/linked", "crowd": "https://bugcrowd.com/engagements/crowd", "plain": "https://plain.example/security?at=https://hackerone.com/plain",
		"report": "https://hackerone.com/reports/1", "post": "https://www.bugcrowd.com/blog/post/"} {
		if res, err := importPrograms([]importProgramInput{{Name: "Linked " + handle, Handle: handle, Platform: "Self-hosted", URL: link, Policy: policy,
			Scope: []importScopeInput{{Asset: "app." + handle + ".example", Type: "URL"}}}}, "test"); err != nil || res[0].Error != "" {
			t.Fatal(res, err)
		}
	}
	// Somebody else's program has the same handle on the platform.
	if err := db.ReplaceProgramScopeFor("h1", "linked", []db.ProgramScopeAsset{
		{Platform: "h1", Handle: "linked", Asset: "other.example", AssetType: "URL", InScope: true},
		{Platform: "h1", Handle: "linked", Asset: "app.linked.example", AssetType: "URL"}}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []db.BBPAccount{{Platform: "h1", Label: "main", Username: "hunter-7", Enabled: true}, {Platform: "bc", Label: "main", Username: "crowd-7", Enabled: true}} {
		if _, err := db.UpsertBBPAccount(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetSetting(huntAliasesKey, "hunter-7@wearehackerone.com, crowd-7@bugcrowdninja.com"); err != nil {
		t.Fatal(err)
	}
	for handle, want := range map[string][2]string{"linked": {"hunter-7", "hunter-7@wearehackerone.com"}, "crowd": {"crowd-7", "crowd-7@bugcrowdninja.com"}, "plain": {}, "report": {}, "post": {}} {
		p, err := loadHuntProgram("manual", handle)
		if err != nil {
			t.Fatal(err)
		}
		if got := [2]string{p.hunter(), huntAliasFor(p.id.home(), "")}; got != want {
			t.Errorf("%s: name and address %q, want %q", handle, got, want)
		}
		if _, missing := p.identity(""); (len(missing) == 0) != (want[0] != "") {
			t.Errorf("%s: missing %q", handle, missing)
		}
		if p.id.own() != "" || !slices.Equal(p.id.platforms, []string{"manual", "manual:"}) || p.id.is("h1", handle) {
			t.Errorf("%s counts as %q", handle, p.id.platforms)
		}
		if got := huntAssetNames(p.In); !slices.Equal(got, []string{"app." + handle + ".example"}) || len(p.Out) != 0 || p.verdict("other.example") == "in" || p.source != "" {
			t.Errorf("%s: scope %v without %v, from %q", handle, got, huntAssetNames(p.Out), p.source)
		}
	}
	// The other way round the hand-added copy is not the platform's program either.
	if id := huntProgramIDOf("h1", "linked"); id.home() != "h1" || id.is("manual", "linked") {
		t.Errorf("the platform's program: %+v", id)
	}
}
