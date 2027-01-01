# AutoAi, the hunt engine

AutoAR's hunt pages, **AutoAi** in the menu, are [ARTEX](https://github.com/BaaRai/ARTEX): agents split a goal into steps, take them with real
tools, and keep the request and response behind each finding. The agents, their goals, prompts, tools and skills are
ARTEX's own, unchanged. AutoAR signs people in, knows the programs and test accounts, chooses the models, and holds the
network to the scope. The source is in [`artex/`](../artex/), what differs from the original in
[`artex/AUTOAR_CHANGES.md`](../artex/AUTOAR_CHANGES.md), the licence in [NOTICE](../NOTICE.md).

Three things have names of their own:

| Name | What it is |
|---|---|
| **AutoAi run** | AutoAR's own agents work on one target by themselves, from the goal to the findings. This page calls it a hunt, too, and so do the MCP tools (`hunt_runs`). A **quick run** is one on a single new address |
| **AutoAR Agent** | the chat in the menu that works with what is in AutoAR: it checks reports and findings, starts scans, looks things up |
| A hunt of your own | your own agent tests on your computer, and stores what it finds in AutoAR over MCP |

It runs in a container of its own. You use it from AutoAR: same address, same login, same menu. While it is off, the AutoAi
page says how to set it up.

**AutoAi** in the menu has four entries, each with its pages as tabs: **AutoAi runs**; **Approvals** (Approval Records, Interception
Rules, Asset Interception); **Evidence** (Traffic, Browser, Tool Execution, LLM Recording, Workspace); **Agents** (Agent, Skill,
Tools, MCP). The rest is where AutoAR has the same thing: **AutoAi run results** is a link on Findings, **AutoAi assets** is in
the Actions menu of Assets, the dashboard of the runs is linked on the Overview, their chat on AutoAR Agent, and LLM, Notifications, Chat bot, Logs and System
Settings are under **Settings ▸ AutoAi**. Asset Sync, which imports from the scanner ScopeSentry, is in no menu; its address
`/hunts/function/sync/` still opens it.

## Turn it on (Docker Compose)

You need about 5.3 GB of disk for the image, more for the build and for captured traffic, and 4 to 6 GB of free memory
while hunts run.

1. Create its database. It must be separate from AutoAR's; the same Postgres server is fine (version 16 or newer).
   With the bundled Postgres:

   ```bash
   pw=$(openssl rand -hex 24)
   docker compose --profile localdb up -d --wait postgres
   docker compose exec -T postgres psql -U autoar -d bughunt <<SQL
   CREATE ROLE artex LOGIN PASSWORD '$pw';
   CREATE DATABASE artex OWNER artex;
   SQL
   ```

2. Add the settings to `.env`:

   ```bash
   cat >> .env <<ENV
   AUTOAR_HUNT_URL=http://hunt:8787
   AUTOAR_HUNT_SECRET=$(openssl rand -hex 32)
   AUTOAR_HUNT_DATABASE_URL=postgres://artex:$pw@postgres:5432/artex?sslmode=disable
   ENV
   chmod 600 .env
   ```

3. Start both:

   ```bash
   docker compose --profile hunt up -d --build
   docker compose --profile hunt ps      # hunt: healthy
   ```

   The first build takes 10 to 20 minutes. On an amd64 server you can use the released image of your AutoAR
   version instead, and leave out `--build` above:

   ```bash
   docker pull ghcr.io/h0tak88r/autoar-hunt:v<version>
   docker tag ghcr.io/h0tak88r/autoar-hunt:v<version> autoar-hunt:latest
   ```

To turn it off, empty `AUTOAR_HUNT_URL`, run `docker compose up -d autoar-api` and `docker compose stop hunt`. The
hunts stay in the `artex` database.

## The agents and their models

You choose the provider and the model of each agent on **AutoAi ▸ Agents**: open an agent, pick the two under **Config & Prompt**
and press **Save model**. The Dreamer has its own tile at the end. A choice reaches the hunts under way with the agent's next run.
An agent without one is on **Automatic**, and its tile says what that is right now.

| Agent | What it does | Automatic |
|---|---|---|
| Goal Decomposer | breaks the goal of a hunt into checkable sub-goals | `claude-opus-5-6` |
| Planner | decides what the workers do next | `claude-opus-5-6` |
| Dreamer | off until you switch it on in a hunt (tab **Dreamer**): reads the notes of the hunt in the background, also those left when it is finished, and adds facts and open questions the others missed, no tests | `claude-mythos-5-2` |
| Worker | takes one step with the tools and records facts and findings | `deepseek-v4.1-flash` |
| Main | the chat of a hunt | same |
| Auto | manages hunts, assets, skills and tools from a chat | same |
| Penetration Testing | tests alone, from a chat | same |
| Report writer | writes the report of each new finding | same |
| Vulnerability Retest | the button Retest on a finding | same |

- **Providers to choose from**: Command Code, OpenScale, Vercel, 100millionseek, OpenRouter, OpenCode Zen, OpenCode Go, DeepSeek and Z.ai with a
  key in Settings ▸ AI Providers, your Claude plan, and the models you added yourself on the page LLM. Gemini and the Claude API
  speak another language than the hunt engine, so they are not on the list.
- **The model** comes from the provider's list, without those that cannot use tools. You can type another name.
- **When it does not answer**, the automatic model works in its place, and one notification says so. A fault of a model that
  only this agent has leaves the other agents of that provider alone.
- **Your Claude plan** works only in hunts an admin started. The calls of the planner and the Dreamer on it stop at **Planning calls per AutoAi run**
  (Settings ▸ AI Providers).
- **One hunt** (**LLM config chain**) or **one chat** (**Change** below the message) can have another model, as in the original. That
  is for the agents on Automatic, except the planner, the goals and the Dreamer.

`HUNT_PLANNER_MODEL`, `HUNT_BRAINSTORM_MODEL` and `HUNT_WORKER_MODEL` change what Automatic is. Any name there that does not start with
`claude-` runs DeepSeek V4.1 Flash.

**Use my … plan** in Settings ▸ AI Providers, for OpenCode Go, 100millionseek, Vercel and Command Code, runs all agents on Automatic
on DeepSeek V4.1 Flash with the keys of that plan, also in the hunts under way, and leaves the Claude plan alone. With several
on, they are asked in that order. A key that is refused or at its limit hands over to the next one; when no key of these plans
is left, the other providers below go on. The reports of what the hunts find come from the active provider then. For Opus as
planner, Mythos as Dreamer and DeepSeek for the rest, switch such a plan on and choose the two Claude models on the Agents page.

OpenCode [describes its plan](https://opencode.ai/docs/console/go) as made for coding agents, and a hunt is not one, so hunts
leave it alone until you switch it on or choose it for an agent.

Hunts leave 100millionseek alone until then, too: its [terms](https://100milionseek.top/terms) let it keep every
request for up to 90 days and share it as training data, and a hunt's requests hold the passwords of your test accounts, their
cookies and the bugs it found. It takes 10 calls a minute on Starter, 20 on Builder and 40 on Scale, and an agent at work makes
about five. That is enough for 1, 2 and 5 workers. Calls above the limit go to the next provider, and so do requests above its
198,000 tokens of context.

[OpenScale](https://openscale.so) says that it stores no request and trains on none. An Unlimited plan has its own key, which works
only for DeepSeek V4.1 Flash; its calls count as $0 in the cost of a hunt. The plan is for your own agents, not for a key that several
people use, and it answers 8 calls at once and 100 a minute. A call of a hunt that finds no room asks again every few seconds for up
to 2 minutes, then it goes to the next provider. AutoAR's own calls, such as reports and the AutoAR Agent, use at most 4 of the 8.

Vercel's [Token Pass](https://vercel.com/docs/ai-gateway/token-pass) comes as a key of its AI Gateway. Make it with **Restrict to
Token Pass only**: with any other key your Vercel credits pay once the plan is used up.

With **Use the MOAT API** on the Command Code row of that page (`COMMANDCODE_USE_MOAT=on`), every call to Command Code is paid
from your credits there, never from the plan, also in the hunts under way. A changed switch counts like a new key: hunts ask
Command Code again at once.

All calls go through AutoAR; the engine holds no provider key. `claude-*` models run on the admin's Claude plan (the
token from `claude setup-token`, saved under **Claude Code** in **Settings ▸ AI Providers**), so only in hunts an admin
started. In a member's hunt, without a token, when the plan's limit is reached, and after 500 planning calls of one hunt
(`HUNT_PLANNER_MAX_CALLS`, `0` is no limit) the worker model does that part too. The worker model uses the keys on the
same page, in this order: Command Code, Vercel, OpenRouter, OpenCode Zen, DeepSeek. A key that is missing or failing is skipped.
With a `claude-*` model for the workers, for example `claude-sonnet-5-6`, an admin's hunt runs on the plan alone, and
DeepSeek answers only while the plan is at its limit. The original can hand a hunt that gets nowhere to a second model; here that is off.

A provider can have several keys on that page. When one is refused or at its limit, the same call goes on with the next key,
and the provider counts as failing only when all of its keys are.

A provider without credit, or one that refuses its key, is left alone for 30 minutes and then tried again. The bell tells
an admin once which one it is and what to do, and again when no model answers and the hunts wait. A new key is used at once;
after you added credit, press **Test** there.

## A hunt on a program

Choose a program in **New AutoAi run** and AutoAR fills in what it knows: the scope and what is excluded, saved test accounts,
the instructions, and what the policy demands of every request.

**A program that no platform gives AutoAR**, a private invitation or a company's own, is added right there with **Add a program**:
name, link, where it runs, scope, and rules. **Assets → Programs → Add program** is the same form; its **Edit** changes or deletes
the program later. An external program is taken over the same way, from its panel on the Programs tab. An invitation on HackerOne, Bugcrowd, Intigriti or YesWeHack gets the sign-up address of that platform.

**Mode** is one of two. **Bug hunt**, which a new run has until you choose the other, is for bounty programs: the agents spend no time on
what can only end in a low, such as missing headers, versions or an internal host name in an answer, and a low does not become a finding.
A cross-site leak, a timing or existence oracle, a missing header, a version, a stack trace or a self-XSS is refused whatever severity the agent gives it, until its CVSS
vector shows a high impact (C, I or A at H); the agent is told why and keeps it as a fact. One more route of a flaw joins the finding that is there. Every new run
has this mode, however it was created, unless Pentest was chosen; only a CTF / lab task starts without it.
A low that leads to something worse is still followed. **Pentest** tests and records every weakness. You can change the mode on the tab
**Overview** while the run goes on: the planner has it from its next round, a check from its start, and what was recorded stays. Runs from
before there were modes are in Pentest. A schedule from before starts its next run as a Bug hunt, unless you edit it.

**No accounts** is a plain switch of its own, off for a new AutoAi run and for a schedule or a quick run until you turn it on. With it the agents test only what
works without signing in, and never ask you for an account or a sign-in; a blocker that wants one is not listed. A question to you that is not about an account stays possible.

**Which targets**: with every asset ticked, the run covers the whole scope. Untick some, and it covers only the ticked ones; it uses
another host of the program only where one of them needs it, such as a sign-in or an API. Switch **Only the ticked assets** off, and the
ticked ones are named as the targets, while the rest of the scope is covered too. A schedule that has only some assets ticked now covers only those.

**Over MCP** an agent of yours can do what you can do on the AutoAi pages: [see below](#autoai-runs-over-mcp). Told to hunt a program, it tests
with its own tools; it starts an AutoAi run only when you ask for one, and asks you for the mode and the targets when you named none (`hunt.bug_hunt`, `hunt.targets`, `hunt.targets_only`).

**Test accounts** are on a page of their own in the menu: the ones you save, and the ones hunts registered. Tick those a hunt may use when
you start it. While it runs or is paused, the tab **Credentials** on its page gives it one more: **Add a saved account**. The password goes
from AutoAR to the engine, not through the page. The sign-ins a program hands out itself (**Platform credentials** of the program under
**Assets → Programs**) are offered in the same places, once an account of yours has claimed them and they name a login and a password. So
are accounts that you saved under another program, or that another one hands out, for a host in this one's scope. The hunt is told by login
and host, without the password, which accounts it was not given; of what a program hands out it hears only the host. A blind hunt is told of
none.

**Import** brings accounts in from a `.txt` or `.csv` file (up to 1 MB and 1000 accounts), on that page and in **New AutoAi run**, where it ticks them. AutoAR
first shows what it read and what it leaves out, and saves after you agree. It reads:

- a CSV whose first line names the columns, separated by commas, semicolons, tabs or `|`: site or URL, login or e-mail, password, role, note. The
  exports of browsers and password managers are such files. A column it has no place for, like a 2FA secret, is named and not imported;
- one account per line: `login:password`, `login,password`, `site,login,password` or `https://site/login:login:password`. After commas a role and
  a note can follow;
- `Username: …` and `Password: …` one below the other, with `URL: …` or a heading like "Victim account" above them.

When lines have no site, the form asks for it once. An account that is saved already gets the password of the file. **New AutoAi run** takes only
accounts for sites in the program's scope, so a whole browser export does not bring in your private logins.

**Saved sign-ins.** A test account can keep its sign-in, so that a CAPTCHA or a code is needed once per account and not in every hunt
([how](#saved-sign-ins)). **New AutoAi run** ticks the accounts that have one, and a hunt that an admin starts over MCP without naming accounts
gets them too. The answer says who it starts signed in as and whose sign-in has expired.

**The scope is today's.** Before a hunt starts, AutoAR reads the program's scope again from HackerOne, Bugcrowd, Intigriti or
YesWeHack, unless it did so in the last 30 minutes. If that fails or takes longer than 20 seconds, the hunt goes by the stored
scope and the answer says how old that is. A stored scope older than 7 days is not used: the message names its date and the
account to renew. A program that is paused, or that the platform shows to none of your accounts, cannot be hunted. A program of
another platform goes by what is stored, one you added by hand by what you wrote, without what its platform has removed since.
The form shows when the scope was read. A hunt keeps the scope it started with.

The rest of ARTEX's form stays as it is: templates, files, linked hunts, companies, rules, accounts you type, mode and the
advanced settings. Nothing you add there widens the program's scope: AutoAR refuses an allow rule, an account, a company or a
linked hunt that goes beyond it, and names the entry. Turbo starts off, and so does the automatic approval of new hosts. A template keeps its program, but no accounts,
instructions or limits.

**Start later** at the bottom of the form gives the hunt a date and a time, and it can repeat every day, week or month. The schedule is in
the list on the Scans page, where you run it now, edit, pause or delete it; the hunts it started stay. Each run is a new hunt with the form
as you saved it. It starts in the name of who saved the schedule, with the rights they have by then, and reads the scope again: when the
program is paused or a chosen asset has left the scope, there is no hunt, and the bell says why. A run is left out while the last hunt of the
same schedule is running or paused. When the engine does not answer, a hunt that is due waits for it, for an hour at most. A schedule keeps
no passwords: save the account under **Test accounts** and tick it. Only a hunt on a program can start later.

**Limits** is a plain list of what the agents must not do: load tests, guessing other people's passwords, bulk sign-ups
and social engineering, changing what does not belong to the test accounts, reading on in a stranger's data, cleaning up.
What a hunt makes in your test accounts stays there, because it is the proof of its findings. Edit the list before the start,
or later under Constraints on the hunt's Overview. The agents read it as part of their task. An empty list means no limits
beyond the scope.

**One check at a time changes a host**, so that no check mistakes the change of another one for a bug. Checks that only read
run beside it. Signing in, renewing a session and a search do not count as a change, but two sign-ins with one account wait for each
other. While one check changes a host, one more starts that will change it too; the other workers take checks that read or that are
about another host. A check that has changed nothing for two minutes passes the host to the most important one that waits for it, and
reads it again before it goes on. A script or a click
in the browser counts as a change, because nobody can see what it sends. A check that goes on after a pause or a restart is told when
others may have changed its host meanwhile. One that ended before its turn came, and could not do its work without the host, goes back
to the queue and goes on when the host is free, at most three times.

**Checks that matter little leave workers free** for the next good one: of up to four workers two, of more three may work on checks with
a priority of 5 or less. The others wait in the queue, and all of them may run when no better check has come for ten minutes.

### What AutoAR and a hunt copy from each other

A hunt has among its assets what AutoAR's scans know about its hosts, and AutoAR gets the hosts that the hunt finds.

A new hunt starts with the hosts that its program has in scope and its targets cover: names, status, title, technologies, CNAME,
open ports and API endpoints. It gets up to 5,000 hosts, the live ones first. Its text says how many AutoAR knows below each domain,
how many of them are live and when AutoAR last searched there or found a name, so that the agents enumerate again only where that is
worth it. The date of a private scan is not in it. A blind hunt has the same hosts, it is not told of findings and tests. While
the hunt runs, AutoAR adds every five minutes what a scan or a monitor found since. What a hunt records comes back within a minute,
up to 10,000 assets at a time, see **Hosts** below.

With its live hosts come the endpoints that AutoAR collected from scans, scripts, web archives and captured traffic: up to 200
of a host, 50 when the hunt has many hosts, and never more than 20,000 assets together. Those of an API, with an id or with
parameters come first. What a scan saw is given with the names of its parameters, not their values. What only a private scan saw
is left out, because every member can open a hunt. An endpoint that nobody but AutoAR knows is there to be looked up: the check
before a hunt finishes does not ask about it.

Its text also says what AutoAR already found, so that no bug is reported twice. The known bugs are among the forbidden operations,
each with its severity and what became of it, in the words of the Findings page: `[high, resolved]`, `[medium, duplicate]`,
`[high, not submitted yet]`. These are the findings with a report or a link to one, the confirmed ones, and the pending ones of
earlier hunts or added by hand. There are up to 40, the open ones first, then accepted, unconfirmed, and last duplicate and rejected
ones, always the newest first, and the text says how many more there are. What a person set to **False positive** or **Ignored**, here
or on the hunt's own page, and nobody reported is not among them. Up to 15 of those are in the description as dismissed: the same
thing again needs new proof, anything else there is open to test. A finding without a program counts when its host is in the
program's scope. One that belongs to another program does not, nor does one of a private scan, a scan's hit that nobody has looked
at, what a hunt's own check closed, or what is **Fixed** and was never reported. A blind hunt gets neither list.

**The same hosts under another name.** One site often stands in AutoAR under two programs, or under a name that is no program. What is
there on exactly the hosts of this hunt goes into the description too, apart from the rest and as leads: findings with title, class,
host, severity and what became of them, and what was tested. What was written about a finding stays with the other name.
Sites that many share, such as github.com, app stores and big CDNs, do not count, nor do addresses of a local network. A blind hunt gets
none of it.

AutoAR makes three calls to the engine for this. The last two are closed to members.

| Call | |
|---|---|
| `POST /api/tasks` with `"known_hosts": [host, ...]` | A new hunt has these hosts before its first agent starts. |
| `POST /api/autoar/assets` `{"task_id": 12, "hosts": [host, ...]}` | Gives them to a hunt that is there. The answer `{"hosts": 41, "added": 95, "refused": 1, "reasons": ["..."]}` counts the hosts taken, the assets that are new in the hunt and the hosts refused, and says why for the first ten. |
| `GET /api/autoar/assets?after=<cursor>` | What hunts recorded or changed since the cursor: `{"assets": [asset, ...], "next": "<cursor>", "more": true}`. |

A host looks the same in both directions. Only `host`, a name or an address, is always there:

```json
{"host": "api.example.com", "live": true, "seen_at": "2026-12-20T10:00:00Z",
 "urls": [{"url": "https://api.example.com", "status": 200, "title": "API", "technologies": ["nginx"]}],
 "cnames": ["x.cdn.example.net"], "ips": ["203.0.113.7"], "ports": [{"port": 8443, "service": "https"}],
 "endpoints": [{"method": "GET", "url": "https://api.example.com/v1/users"}]}
```

To the hunt:

- `live` says whether the host answered the last time; leave it out when nobody looked. `seen_at` is when it last answered, or when it
  was found if it never did; left out, it is now. The hunt lists the newest first, and hosts of the same time in the order of
  the call. `urls` are the ones that answered, `ports` the open ones, with a `service` only when it is known.
- A call takes up to 5,000 hosts that become up to 20,000 assets. Beyond that it answers 400 and takes none; more calls add more.
  Of one host it keeps 10 urls, 100 ports, 200 endpoints, 100 names and addresses, and 30 technologies of a url. 404 means that
  there is no such hunt, 409 that it is being deleted or that the engine stops.
- It writes assets with the source `autoar` and nothing else: no scope, step, approval or coverage, no request to a target, no call of
  a model. A host that the hunt's rules forbid is refused, the others are taken. Agents find them with their tool `list_assets`. They
  count as work once an agent records one of them or an intent is about it.
- The same call again changes nothing, as long as it says `seen_at`: after an error or a timeout, send it again. A later one adds and
  updates. It deletes nothing and replaces nothing by an empty value. What a hunt recorded itself stays as it is and gets only what
  it lacks, however new `seen_at` is.

From the hunt:

- An asset has an `id`, a `type`, `root` (the registrable domain of a name), `tasks` (the hunts that recorded it) and the fields of a host
  that this one asset knows, so one host comes as several assets. The type `subdomain` can have `cnames`, `service` its one port in `ports`
  and on the web also `urls`, `endpoint` its `endpoints`, and all three the `ips` of the name. `ip` has its `ports` and the `names` that
  point to it. `root_domain` has no more.
- `live` is true for a url with a status and left out otherwise. It is never false.
- `tasks` can be empty: the hunts were deleted, they had the asset from AutoAR first, or a person or Asset Sync added it.
- A page has up to 500 assets, the oldest change first. Without a cursor it begins with the first asset of all, and with `more` the
  next page is there already. Store `next` once the page is copied: after a crash the page comes again. An asset also comes again
  whenever it is written again, so copying it twice has to change nothing. The last five seconds are left for the next call.
- With `now=1` they are not. AutoAR asks so before it passes on a request to delete or archive a hunt, or to delete assets or a company,
  and does not store the cursor of that look. When it cannot copy the assets, it refuses the request with 503.
- What only AutoAR knows is not in it. Neither are apps, credentials and parameters.

What comes back, within a minute:

- **Findings.** Each finding is copied with its hunt, its report, request and response, and stays **Pending** until ARTEX has
  checked its proof or a person confirmed it there. Then it is **Confirmed**, on the hunt's pages too, and you get one notification.
  A bug that an agent reports a second time joins its first finding, with the assets and the requests it adds. So does the same flaw on
  another route of the same host: the finding lists the routes under "Also on". A route with a worse impact stays a finding of its own, and
  so do bugs that belong to one route, such as IDOR, XSS and injections. What the hunt rejects
  becomes **False positive**, what it closes as a duplicate or an accepted risk **Ignored**, with the reason, and what it finds
  fixed **Fixed**. What you set in AutoAR stays. A bug AutoAR already has from a scan, a person or another hunt gets a comment
  instead of a second entry, if its class and address leave no doubt, and **Found by** on Findings names this hunt too. For what an
  archived or deleted hunt found again before v7.13 AutoAR does not know the hunt. Two findings of one hunt always stay two: the
  agents compare them before they write one down.
- **Honeypots.** A hunt compares each answer with the normal pages of the same host, to spot bait such as a fake `/.env` or a host
  where an AI makes up the answers. A finding on such a proof says so above its report and under **Check** in its notes. When nothing
  speaks for the proof, or an AI seems to answer and gave the same request another kind of answer, it stays **Pending** and sends no
  notification. When it was announced as confirmed before, one message says that the hunt took it back. Otherwise it is **Confirmed**,
  and the notification, the MCP tools and what the next hunts read say that the proof may be a decoy. It is not **Ready to submit**
  before you have checked it by hand. The hunt looks again as it learns more, and drops the doubt when the answer proves to be real.
  Where an AI seems to answer, only you can drop it. The status you set, here or in the hunt, ends the doubt everywhere but in the
  notes; a report link alone does not. The hunt cannot tell bait on a single path that names the same server as the site from a real
  file, nor an AI whose answers always have the same fields from a real API.
- **Reports.** AutoAR writes its own [report to submit](REPORTS.md) from the hunt's report and the requests linked to the finding: a draft at once, the full
  one when the bug is proven. The hunt's own report stays in the hunt as its agent wrote it. What the hunt proves later about the
  finding is added, at most three times; to a report you edited or submitted it comes as a comment instead. When the check of a report
  misses a proof, AutoAR first looks for it in the hunt's traffic, and asks the hunt for the rest, once, while it runs. The answer is
  added to the report the same way.
- **Coverage.** What the workers recorded as tested, with their evidence. **Clean** stands only on what was tested: one narrow check
  is **partial** and says what it covered, and a host that answers everything with its block page is **blocked**.
- **Found Secrets.** Credentials the agents wrote on an asset of the target, one row per value and host. One message says
  how many and where, without the values. Read them with MCP `found_secrets`.
- **Test accounts.** Every account the agents registered and saved, with the hunt that made it. It stays when the hunt is
  deleted, and nothing in it is cleaned up: you can sign in later and show what the hunt made. An older password never
  replaces one that you changed in AutoAR. When a hunt saves a newer one, **Show** has the one before it too, under **Before**.
  An account you saved for another program stays as it is.
- **Hosts.** A subdomain that the agents recorded, with its status, title, technologies and CNAME, its open ports and its API
  endpoints are stored where a scan stores them. They show on the same pages and in the MCP tools, and **Recently discovered assets**
  on the Scans page says that a hunt found them. AutoAR takes hosts that the hunt's program has in scope and those below a domain that
  a person or a scan added. Below a site that many companies share, such as `zendesk.com`, only the scope counts. Status and title are
  those of the site itself: a page on another path or port only makes the host live.
  What a scan saw stays: a hunt adds what is missing, and a host counts as live when only the hunt had an answer from it. A scan of a
  domain that only has hosts from hunts still searches for names and live hosts itself.
  Nothing is removed when a hunt or an asset is deleted. There is no message about them, and a subdomain monitor takes its first look
  at them without an alert. AutoAR has no place for the addresses of a name, so those stay in the hunt.
- **JavaScript files.** Every script that a hunt loaded from one of AutoAR's domains stands in **Assets** beside those of the
  scans, found by "hunt". They come every five minutes; the first time, those of all the traffic that the hunts still have.
- **News.** In the bell of the app and, as a card, on the Discord channel of **AutoAi and agent** (Settings → Notifications), whose
  switch silences the cards; its kinds, such as what waits for you, can have channels of their own. Many people read both, so what AutoAR recognises as a password or a token is hidden; it cannot know every way
  to write one into a command. Everything is told once, also after a restart, and what happens within the same minute is one card for each of these:
  - **An approval waits**: the hunt, and the host with the reason and whether the program lists it, or the command in one line, or both
    when a command waits for its host. The link
    opens the hunt where one click allows or refuses it: for a host on top of the tab **Broadcast**, for a command the tab
    **Interception approval**.
  - **A hunt needs you**: the question of an agent, or a new blocker with what was tried, the result and what it needs, as
    [listed on the tab **Broadcast**](#what-needs-you), where the link leads. What several checks need is told once. A blocker is told
    when its check is over, and one that is also a question is told as the question. In Turbo mode a question says when the check goes on
    without an answer.
  - **An AutoAi run started**.
  - **An AutoAi run ended**, or **stopped by itself** at its time limit, at the end of its budget or with an error: how long it ran, the goals
    it met, its findings by severity and the checks still open.
  - **An AutoAi run paused itself**, for example because no model answered, with what to do about it.

The columns **Status** and **Report** of the Findings page and the same two on the hunt's own pages follow each other, within a
minute too. A change on one side, in the table, with the MCP tools, by the platform or by a click in the hunt, changes the same
column on the other side and never the second column.

| Status in AutoAR | Status in the hunt |
|---|---|
| **Pending** | Pending (In progress stays) |
| **Confirmed** | Confirmed (Resolved stays) |
| **False positive** | False positive |
| **Ignored** | Ignored (Duplicate and Risk accepted stay) |
| **Fixed** | Fixed |

**Report** has the same words on both sides: Not submitted, Submitted, Accepted, Rejected, Duplicate. AutoAR has one more, **Ready to submit**,
for a confirmed bug whose [report is checked and complete](REPORTS.md) and whose proof is not in doubt. The hunt shows it as Not
submitted, and nobody sets it by hand.

The MCP tools and older entries say it in other words. They are read like this:

| Stored in AutoAR | Status | Report |
|---|---|---|
| `discovered`, `not_reviewed`, `needs_manual_review` | Pending | Not submitted |
| `validated`, `drafted`, `approved`, `true_positive`, `likely` | Confirmed | Not submitted |
| `rejected`, `false_positive` | False positive | Not submitted |
| `needs_more_impact` | Ignored | Not submitted |
| `fixed` | Fixed | Not submitted |
| `submitted` | Confirmed | Submitted |
| `resolved` | Confirmed | Accepted |
| `wontfix` | Confirmed | Rejected |
| `dup` | Confirmed, for the bug is real | Duplicate |
| The platform's answer: `submitted`, `needs_info` | | Submitted |
| `triaged`, `resolved`, `paid` | | Accepted |
| `informative`, `na` | | Rejected |
| `duplicate` | | Duplicate |

The platform's answer counts before the report of the other lines, and a person's verdict before the status. What these words
cannot say together, such as a submitted finding that is still Pending, AutoAR stores in a column of its own.

- **Who wins.** The last word. When both sides changed since the last look, AutoAR's counts.
- What the copy or an AI review wrote in AutoAR is nobody's word and is not sent. The first time, for a finding from before v7.3 or
  a bug AutoAR had before the hunt, each side fills in only what is still **Pending** or **Not submitted** on the other, and a bug
  AutoAR had before takes nothing over.
- A finding in AutoAR that stands for those of several hunts goes to all of them, and to a hunt in the archive when it is back.
- No work starts in a hunt that has ended. The engine writes a missing report later, for findings of the last three days, so one without
  a report that is closed in such a hunt is opened again only after these days, or when the hunt runs.

### What the agents can look up

The text of a hunt has only the titles of earlier findings and what became of them. For the rest the planner and the workers have
the tool `autoar_records`, which looks into AutoAR while the hunt runs:

- `known`: all about one host in one answer: the facts and findings that every check of this hunt recorded, AutoAR's findings from
  before the hunt, and what was tested there. When AutoAR does not answer, the hunt's own part still comes.
- `findings`: the program's findings by words or host, 20 at a time, with status, report and the platform's answer. A scanner's hit
  that nobody has looked at is marked as unchecked, and one that a person dismissed says so. A report that is only on the platform
  names no host, so a search by host says how many of these it left out.
- `finding`: one of them with its description, its report and its first request and response, or what the scan wrote down of its hit.
- `tests`: what was tested on a host, with the result and the date.
- `notes`: facts, observations and notes of the program's engagement in Tasks, your note on the program and your decisions about it.
- `policy`: the text of the policy in parts, and in the first one which severities pay, what is not accepted, and what the platform says
  of single assets.
- `cves`: the CVEs of CVE Radar whose description names a technology that a scan saw on the hunt's hosts, with the versions seen, whether
  there is a real PoC and whether there is a template. The name of one CVE brings its template. It is a list to check, no filter for scans.
- `leads`: the scripts in which the newest client-side scan of a host saw a candidate for DOM XSS, postMessage, open redirect or
  prototype pollution, with the place. Those with a source and a sink come first.
- `changes`: what the monitors saw change in the last 30 days.
- `reports`: the titles of your reports to the program and, on HackerOne, of the disclosed ones, also those that a private program shows only to its hunters.
- `accounts`: the test accounts for the program that this hunt was not given, by login and host.

They hold only what belongs to the hunt's program and the hosts it may test. Notes, decisions and reports come without amounts of money; the policy
stands as the program wrote it.

It only reads. AutoAR takes the program from what it stored when it started the hunt, not from what an agent asks. Passwords and
tokens are hidden from an agent, but a value in an address can remain. What comes from a
private scan is not there. What stands under another program on exactly a host of the hunt is in a list of its own, `other_programs`, as
leads: of a finding there is title, class, severity, status and host, also when an agent opens it. A finding filed under the platform
`other` counts as the program's, unless another program with the same handle is filed there.

A blind hunt does not have the tool, and AutoAR refuses its calls. A hunt that was started before AutoAR had this does not have it
either, because nothing says whether that one is blind. Nor does a chat, or a hunt that an agent started.

**A search for more names.** The public sources that list subdomains and old URLs are closed for a hunt, as they are in no scope. With
the tool `autoar_scan`, which goes with `autoar_records`, an agent asks AutoAR for one: `urls` of every domain and host that the hunt may
reach, also of one that you opened for it, and `subdomains` of a whole domain that it has with a wildcard or that you opened as a root
domain. AutoAR asks the sources only: it neither looks the names up nor opens a page, a script or a host of the target.
It is a scan in the usual queue, named after the hunt on the Scans page. There is one per domain and type in 24 hours, for all hunts, and
a hunt may start 20; a full scan of the domain in that time answers too. The agent gets the names and URLs that it may test and how many were
left out. The names are stored, and the running hunts get them among their assets as those of every scan.

### Quick runs

A quick hunt (**AutoAi → Quick runs**) is a full hunt on one address that is new. It runs in the mode Coverage with the profile
`web_api`, so it goes on after its first bug, until the address is covered or one of the limits [below](#when-a-hunt-ends-and-what-is-kept)
is reached. One that has nothing more to try waits for you, and gives its place to the next quick hunt meanwhile. In the mode Goal a hunt ends when its goal is reached, which for "find bugs" is the first one.

Only the new address counts as what it has to cover: for `*.example.com` every host under it. The other hosts of the program stay
as open as in any hunt, for an API or a sign-in that the address uses, but they are not on its list, and `autoar_scan` searches for
the address alone. An address that a pattern such as `api-*.example.com` puts in scope is on the list and still waits for your approval. New
hosts outside the scope wait for you too. A quick hunt uses the program's test accounts that have a saved sign-in, and signs up nowhere by itself.

## What needs you

On top of the tab **Broadcast** a hunt lists what stands still until a person does something. Each entry says what was **tried**, what
the **result** was, and what the hunt **needs**:

- a question of an agent. Your answer goes to that agent, which goes on with it;
- a host that waits for a click: **Allow** opens it for this hunt (see [below](#what-the-agents-can-reach));
- a check that ended with an error and can run again;
- a check that something blocked which you can give, such as a second account, a paid order or an invitation.

When an account is all that is missing, you find the ones AutoAR has for the program beside it: one click gives the hunt the
account and answers the check.

When a check asks for closed hosts, up to three have a button **Open <host>** each, which opens exactly that host for this hunt; the entry
stays until you decided about all of them or answered it. Of more hosts you tick the ones you allow, none is ticked before, and **Open
selected** opens them and answers the entry: the rest stay closed. When one of them may not open, none does; only a name without an address
stays closed alone, and the page says so. The entry says which hosts the program lists. It is an approval as any other: a host that the
program excludes, a host you refused and a private address are not offered, and the click stands under **Approval Records**. Over MCP it is
`hunt_approvals action=open_host`.

**Your own agent can stay with a hunt:** `hunt_approvals action=watch id=<hunt>` over MCP answers as soon as the hunt needs something new,
and says which call settles it. The agent gives `seen` back with its next call and stops at `over=true`. What the hunt's browser cannot do,
such as a page with a CAPTCHA, the agent can do in your real browser: you solve the CAPTCHA, it does the step and answers with what it saw.

A **file** the hunt asked for, such as an app, goes with the answer: the paper clip uploads it as in the hunt's chat, up to 512 MB, and
the answer tells the agents where it lies.

The same need stands there once, and one answer settles all checks that have it. A second answer is refused and says when the first one came
and from whom. An admin can change it: under **Answered**, **Change answer** gives the hunt the new one and tells it that the old one no longer
holds, and **Open again** lets the blocker wait once more (`hunt_approvals action=reopen`). A check that already went on with the old answer needs
a new one. A need that you answered or closed as not needed does not come back from another check: it gets your answer instead. What the target simply does not offer (its sign-up is closed, a name has no DNS entry, a host is not listed) stays a note in
the broadcast below and does not ask for you, and so does a check that only waits until another one has left its host, or that the hunt has settled since. When it is not clear
which of the two something is, it is listed. The filter **Blocker** still shows everything that stopped a check, with the answers.

**In Turbo mode** nobody is asked for decisions. One kind of question reaches you all the same: what only a person can settle, that is a
CAPTCHA that is shown, a code on a phone, a second factor, a sign-in only you can do, or a mailed code or link the hunt cannot use itself.
Only the check that asks waits, the others go on. After 30 minutes without an answer it goes on too and records what blocked it; while you
have its browser it waits, and 5 minutes more once you gave it back. The time stands still with a paused hunt; when the hunt goes on, you
have the 30 minutes again. A hunt that has reached its goals ends without waiting for you.

## Notifications and the Telegram bot

ARTEX's own **Notifications** (Slack, Teams, Telegram, mail, a webhook and others) and its **Chat bot** for Telegram, both under
**Settings ▸ AutoAi**, send nothing until you add a channel or a bot there. The links in their messages open AutoAR. For that the engine gets the
address `https://<autoar>/hunts` from AutoAR, which knows its own from `AUTOAR_PUBLIC_URL` or from an admin who opened it there.
An address you type under **Notifications** yourself stays.

## Who can see what

- **Members** use the hunts as admins do, with all their pages, settings, test accounts and recordings.
- **Admins only**: the MCP servers, and hunts on the admin's own Claude plan.
- What AutoAR copies out of a hunt for others to read, such as the texts of findings and what an agent asks for over MCP, comes
  without the passwords of test accounts and without the keys the engine recognises. It cannot know every key.
- Nobody signs in to the engine directly. It publishes no port and accepts only requests signed by AutoAR.

## What the agents can reach

Commands of agents run inside the engine's container, each hunt and each chat as a user of its own: one cannot read or stop
what belongs to another. The container has no Docker socket, no AutoAR settings and no provider keys, and the engine
refuses to start when an agent's user could read its keys or its database.

**The scope guard** makes the scope a wall. Every connection and DNS lookup goes through the engine, which lets it reach
only:

- hosts, wildcards and addresses the program lists as in scope, minus what it excludes. `*.example.com` does not include
  `example.com`, and `example.com` does not include `www.example.com`;
- a host a person approved for this hunt under **Approval Records** or on the tab **Broadcast**, or one that opened because you let
  [new hosts open by themselves](#new-hosts). Turbo mode approves none here. For a pattern such as `api-*.example.com` each host is
  approved for itself;
- the address of a host in scope under another name: a request may carry any `Host` header or server name (SNI) that is internal or that nobody
  owns, which is how hidden virtual hosts are found. The name of someone else's public site stays refused there;
- the **Hosts for every AutoAi run** in **Settings ▸ AutoAi** (`AUTOAR_HUNT_ALLOW_HOSTS` in `.env`; comma-separated, each with its
  sub-domains), for what every hunt may use, such as `crt.sh`. There are none by default. What is saved on the page counts before
  the server's file, an emptied field gives the file its say back, and a hunt that runs gets a change within a minute. The page
  refuses a host that opens AutoAR itself.

Built-in rules under **Asset Interception** close government and education sites (`.gov`, `.edu`) to every hunt. Only a hunt
whose own scope names such a host may test it: no approval opens another one, neither yours nor an automatic one. Of a pattern such as
`api-*.agency.gov` you approve each host here too, as long as AutoAR knew it when the hunt started or you named it as a target.

<a id="new-hosts"></a>
**A host the hunt needs.** An agent that needs a host outside the scope, such as the one a sign-up form sends its data to, asks for it
and goes on with other work. You get one request with the hunt, the host, the reason in the agent's words, and whether the program lists
the host. Nobody asks you for a name of the program that has no DNS entry or only a private address: the agent learns why it cannot open. For a
name of another domain AutoAR looks that up when you allow it, and says so. A request to run a tool that waited closes with its check. Allow a host only when the program lets you: AutoAR says what it knows, and the decision is yours. One click opens the host on
every port, for this hunt alone, and the planner hears of it. When a call waits for its host, the entry shows that call with all it sends:
the click opens the host on the port of the call and lets the call run, if it still waits. A host you refuse is not asked for again. At most 5 requests of a hunt wait
at a time. No request comes for a host that a block rule or the program excludes, for a private address, for AutoAR itself, or for one
that is always closed: these stay closed whatever is asked. All this is the same with the target gate off: off only means that no tool
call waits for you.

You are asked about hosts a call connects to, not about names it only sends: a URL inside the body of a raw request opens no request.
**Allow** on a name without an address opens nothing. The request closes then and says why; when the lookup only failed for the moment
it stays open, and you can press Allow again or Deny.

**Approve new hosts automatically**, in New AutoAi run and on the tab **Overview**, opens a host the moment the hunt asks for it, and at once
those that already wait. It is off until you switch it on, for one hunt at a time, and whoever may approve a host may do that. What is
excluded, private or always closed stays closed, and so does a host that you refused; one that you closed again waits for your click.
A name without an address does not open. The agent reads that nobody has looked at the host and that it may test it only when it belongs
to the program's own application. Under **Approval Records** these stand as decided by **Automatic**. An opened host is closed again as any
other approved one: `hunt_approvals action=hosts` lists them and `host_revoke` closes one. A command that waits for its host still waits
for you.

**Reading a page** (`WebFetch`) never asks you: it opens the hosts in scope, the ones you approved and the **Hosts for every AutoAi run**, and
any other host is refused at once. An agent that cannot do without such a host asks for it as above. Web search does not need the
host of a result.

A chat that belongs to no hunt starts without a host. Its agent asks you for each one it names, also in Turbo mode.

It does not matter how a command connects. Private addresses, cloud metadata, AutoAR and the database stay closed, unless
the scope lists the private network itself. A paused or finished hunt reaches nothing. UDP and ping do not work. The agent
is told about a refusal in the output of its command; all of them are in `/app/data/egress-audit/<hunt>/egress.jsonl`. A
retest works under the scope, rules and pace of the hunt that found the bug.

All of this also holds for `py_exec`, the Python session that keeps its variables and sign-ins while the hunt runs. The rules that
stop or ask about a command read its code too, and an approval shows the whole script. An admin can switch it off on the page **Tools**.

The guard uses firewall rules inside its own container, which needs the capability `NET_ADMIN` and Linux 5.2 or newer.
Without it no hunt starts. `AUTOAR_HUNT_SCOPE_GUARD=off` in `.env` runs hunts unprotected.
On a program they then keep the target gate on and Turbo off.

**Deleting.** A request that deletes, cancels, revokes or archives something is refused when a recorded answer of that host
shows that the object belongs to somebody who is not a test account of the hunt. A change (another owner, role, password) is
refused for the same reason. When no answer shows an owner, the request goes out, so a hunt can delete an object of another
customer that it never saw the owner of. The hunt's own test accounts and workspaces are not deleted either, because the rest
of the hunt needs them, and a chat without a hunt deletes nothing. After a refusal the target sees nothing, and the agent is
told why. The guard remembers what it learned for as long as the hunt is there, and knows the addresses the hunt signed up
with as the hunt's own. Write the workspace or account id of a test account into its note: then a hunt may also try the
objects of one test account under the id of the other, and the guard knows both ids as yours. Only your own words count: an
agent cannot change your note, and a line that begins with `Saved by a hunt:` is an agent's. This needs traffic capture, so
without it (**Settings ▸ AutoAi ▸ System Settings ▸ Traffic capture**) no hunt runs. It cannot see a deletion that looks like an ordinary change,
a WebSocket message, or a body above 5 MB. Of plain HTTP that is not valid it reads the first line only.

**Pace.** All hunts together send 5 requests per second to one host, 10 at the same moment after a pause. The noise profile
`quiet` (2) or `aggressive` (20) in System Settings changes that. A noise profile also writes scanning rules into the agents'
prompts, so it is off unless you set one, as in ARTEX. A host that gave a hunt nothing but the same refusal (403, 429 or a
block page), 100 times and for two minutes, gets only one request a minute of its agents until it answers otherwise; your own browser is
not held up.

**What the policy demands of every request.** AutoAR reads a header, a User-Agent and a limit of requests per second from
the stored policy, and the engine puts them on every request; only plain HTTP that is not valid goes out as a command
wrote it. When the policy leaves a place for your user name, AutoAR
fills in the one of your platform account; without one the hunt does not start and says so. For Bugcrowd, Intigriti and
private programs write the finished line, such as `X-Bug-Bounty: acme-hunter`, into the instructions.

**What cannot work here is not offered.** Some tools and skills of ARTEX need something this server does not have. Agents are not
offered them, so no run ends in one, and they come back by themselves with what they need:

| Tool or skill | Offered with |
|---|---|
| `path_access` | ARTEX's Docker sandbox, which AutoAR does not use |
| `ghidra` and the tools `ghidra_*` | a Ghidra server, which AutoAR does not include |
| `android-device` | `adb` in the engine's image that reaches a device, and that device in `ARTEX_ADB_ENDPOINTS` and `ARTEX_ADB_SERIAL` of the service `hunt` |
| `rea`, `gsc-sast` | an MCP server with the name `rea` or `gsc` that answers. `gsc` must also be shown to the agent on the page MCP. After its first connection `rea` is asked only when an agent loads the skill, and the agent is told when it does not answer |
| `cloud-k8s-audit` | `kubectl` in the engine's image |
| `ad-network-audit`, `edr-bypass-re` | a hunt whose scope lists a private network; the scope guard closes the others |

The page **Skill** says it below the name, as "Not offered: needs adb". An agent that names such a skill gets the same short answer.
Which agents see a skill stays as you set it there.

**A check can start with a skill.** Agents decide themselves when to load a skill, and workers rarely do. A skill you added can say
which checks it is made for. Add the line `fits` to the header of its `SKILL.md`, on the page **Skill** or over MCP with
`skill_file_save`:

```yaml
---
name: sql-injection
description: Find and prove SQL injection
fits: [sql injection, sqli, sql error*, time-based, injectable parameter*]
---
```

A check starts with the skill when its text has two of these words, or one of them four times, and no other skill comes near. A `*`
stands for the rest of a word. The skill stands beside the text of the check, which wins where the two differ. The check's activity then says "Started
with the skill sql-injection, which fits this check." This holds for the agent Worker and the skills you show it. Skills over 40 KB and
skills that name an MCP server are left to the agent. Remove the line to stop it. The skills that come with ARTEX have no such line.

**bbot.** The skill `bbot-recon` and its program are in the image. Worker and Penetration Testing have it, as in the original;
you can take it away on the page Skill. The sources it asks, such as `crt.sh` or `archive.org`, are outside of every scope: they
answer "no response" and the run ends without them, unless you list them under **Hosts for every AutoAi run**. An agent asks
AutoAR for such a search instead ([above](#what-the-agents-can-look-up)). Its two modules that guess
passwords are not included, and its port scan needs rights an agent does not have.

**The browser.** Worker, Penetration Testing and Vulnerability Retest have a headless Chromium with Playwright's tools: the
original's MCP server `browser`, switched on. Each run has its own, which ends with the run or after 15 minutes without use.
One needs about 300 MB, and at most 6 run at once (`AUTOAR_HUNT_MAX_BROWSERS`). It works in the folder of its agent, which can
hand it a file from there, such as a saved session, and finds the screenshots it named there. A page in scope may load scripts,
styles, fonts and images from other public hosts, and read its feature flags from the services Split, LaunchDarkly, GrowthBook,
Optimizely and ConfigCat: without them many apps stay blank. Opening or posting to a host out of scope stays refused.

The page **Browser** lists the open ones. Choose one to watch it. **Take over** lets you use it yourself, to sign in or to pass
a human check, and the agent's browser tools wait until **Hand back**. The scope holds for you as well, and the requests are
recorded like the agent's. When an agent asks you for help, the browser stays open for 30 minutes, as long as the question waits
in Turbo mode. When a chat ends its answer while you have control, it stays open for 15 minutes; the chat goes on with it at your
next message.

## Callback addresses for blind bugs

Blind SSRF, XXE, a command without output, or a script that runs only in an admin's browser show by a request from the
target. The agents' tool `dnslog` gives out addresses of AutoAR for this, such as `https://autoar.example.com/c/<id>`,
and one for a script tag.

- **AutoAR needs a public address.** Set it in **Settings ▸ AutoAi** or as `AUTOAR_PUBLIC_URL` in `.env`, or open the hunt pages
  once at that address as an admin. Settings says when it is missing; the tool then answers that it is unavailable.
- A running hunt gets each hit as a fact by itself. An address stays open for 90 days: a hit after the hunt has ended sends a
  message to the Scans & Hits channel, at most one per hunt and hour. All of them are on the **Blind XSS** page under
  **From AutoAi runs**; **Own test** marks what the hunt itself opened. Over MCP: `blind_xss action=list_callbacks`.
- AutoAR keeps the time, the sender, method, path, a few headers and the start of the body, no cookies and no page content.
  DNS lookups alone are not seen.

## Sign-ups with your Gmail

A hunt can make its own test accounts on the target, with addresses of the Gmail accounts you connect. It is off until you do three things:

1. Set `AUTOAR_HUNT_ALLOW_SENSITIVE=1` in `.env` and run `docker compose up -d autoar-api`.
2. Open **Settings ▸ Integrations**, press **Connect with Google** at **Gmail** and allow it at Google. **Add another** connects more, up to 10.
3. Switch on **Email inbox** under **Sign-in** in **New AutoAi run**, for each hunt again. While one of the three is
   missing, the line there says which.

Before the first account the button asks for a client ID and a client secret, once: Google wants every site that reads Gmail registered
by its owner. The form says how to make the client in your own Google account and which redirect address it needs. Google shows the secret
only once, and may warn at the sign-in that it has not verified the app: it is your own, so go on. A personal app
takes only the Google account that made it; for every other one Google says `client_user_mismatch`. For several mailboxes use a project
of the user type "External" and set it to "In production": in "Testing" Google ends each connection after 7 days. **Change Google app**
saves another client; accounts that are connected keep the one they were connected with.

A target can write a mail with any text, and a text can talk an agent into things. So a hunt gets two things of the mailboxes and nothing
else, whatever its agents ask for, unless you open all mail (below):

- a new address, your own with a plus and ten random letters and digits, for a sign-up on a host in its scope, 5 at first and
  more when you allow it (below). Several mailboxes take turns, and one that does not work is passed over. If you have a researcher
  address at the program's platform, it is that one instead (below);
- the 5 newest mails sent to such an address since then: sender, subject, time, the first 4000 characters of text, and the links. A
  search for such an address gives the same. No other mail, no attachments, no sending.

**All mail.** A target also mails codes and links to an account of yours that a hunt is signed in with. For these, switch on **Hunts may
read all mail** on the Gmail card. It is off at first, only a person changes it, and it holds at once, for running hunts too. Every hunt
with **Email inbox** can then look for the mails to any address, and search the connected mailboxes with plain words: the 10 newest that
match, fewer when they are long, spam too. That includes login codes and password resets of your other accounts, so connect only mailboxes
you want hunts to read. Members can open hunts and tell them what to do, so they can read all this mail too. Mails from the bounty
platforms and from Google are never shown this way, nor any whose sender cannot be read, unless a platform forwarded it to an address a
hunt signed up with; the agent is told how many were left out. Mails
you sent, also from one connected mailbox to another, and drafts are left out too. Over MCP the setting `HUNT_MAIL_ALL` can be read, not
changed.

**Researcher addresses.** Programs ask for accounts under your address at their platform, such as `you@wearehackerone.com`,
`you@bugcrowdninja.com` or `you@intigriti.me`. List yours in the last row of the Gmail card. A hunt on a program of such a platform
signs up with that address, again with a plus and ten letters and digits, and looks for its mails in all connected mailboxes. So the
platform has to forward them to one of these. Hunts on other platforms use the Gmail addresses. A team can list several at one
platform: a hunt uses the first, or the one chosen at **Email inbox** in **New AutoAi run** (`signup_address` over MCP). Connect the mailbox
of each of them, or a hunt never sees the confirmation mails. Over MCP the list is the setting `HUNT_SIGNUP_ALIASES`, with commas, and
`admin action=signup_mail` says whether the connected mailboxes work.

**More sign-ups.** A long hunt can use up its 5 addresses. It is then told to use the accounts it already has first, and to ask when a
check cannot do without another one. Its blocker shows how many are used and the button **Allow 5 more**: for this one hunt, as
often as it needs, up to 20 in all. Each time is one click and a line in the activity log. The routes:
`GET /api/hunt/engine/signups/<hunt>` answers `{"used": 5, "limit": 5, "max": 20}`, or 404 for a hunt that may not sign up, and
`POST /api/hunt/engine/signups/<hunt>/more` allows 5 more and answers with the new limit, or 409 at 20. Over MCP these are
`hunt_runs action=signups_left` and `signups_more` (`signups` tells whether a hunt can sign up, by `id` or `platform` and `handle`); answer the blocker after it, so that the hunt knows.

Each address given and each look at the mails is in the activity log, with what was looked for and how many mails there were, but nothing
of the mails. What the agents read goes to the AI models and is in the hunt's transcript, which members can open too. The accounts are
kept on the page **Test accounts**, also when the hunt is deleted.

**Two accounts first.** Most of what pays needs two accounts: what one user sees of another. A hunt that may sign up and has fewer than
two, counting the test accounts you chose and the browsers you linked, gets them before other work. Its first check finds the sign-up of
the targets, registers what is missing in two different companies or tenants, and saves each account. It says what was sent and what came
back. No account is made when the program's policy forbids it, or says that it gives none and does not send you to its own sign-up.

**Two filled companies.** The same first check then fills both companies, and so does the first check of every hunt that you give two
accounts, also one that may not sign up. It makes one object of each kind that the target offers, with a text that says whose it is, lists
the kinds that the plan refuses, and names in each company one user with the lowest role as the reference, which no other check changes.
All later checks read this in one file. They also share one sign-in for each account: who renews a session writes the new one back. The
agents are told so with every step, but nothing stops one that forgets it.

AutoAR solves no CAPTCHA and no phone check. A CAPTCHA field in a page is no reason to stop: the agent sends the form, and when a challenge
is really shown it asks you, also in Turbo mode, and you take over its browser. [Save the sign-in](#saved-sign-ins) when you hand it back, and the next
hunt does not ask again. Some sites refuse an address with a
plus, or drop what comes after it; the agent sees no mail then and asks you too. Some send the confirmation link through a host of
their mail service. The scope guard keeps that host closed, so the agent [asks for it](#what-the-agents-can-reach), and when it stays
closed, asks you to open the link from the mailbox. For a mailed code it looks in the mailbox first and asks only for a mail it cannot read.

AutoAR has Google's permission `gmail.readonly` only. The client's secret and Google's tokens are encrypted in the database with a key
that is made from `AUTOAR_HUNT_SECRET`; when you change that, connect again. **Disconnect** ends the permission for that account at Google
as well. When Google ends one, the card says so, and the others go on.

## Your own MCP servers

Add them under **AutoAi ▸ Agents ▸ MCP**, and tick there which agents see each one. The agents read what you write under
**What it is for**.

| Transport | Give | Where it runs |
|---|---|---|
| stdio | the command, its arguments, environment variables | in the hunt engine's container, as the hunt's own user and behind the scope guard: it reaches the hosts of the hunt and the **Hosts for every AutoAi run** of Settings |
| http | the address and its headers (MCP over streamable HTTP) | elsewhere; the engine itself calls it |
| sse | the address and its headers (the older transport of MCP) | elsewhere; the engine itself calls it |

The image has Node.js and Python. `npx` loads a package when it starts, so it needs `registry.npmjs.org` among the **Hosts for every AutoAi run** in **Settings ▸ AutoAi**.

Values of variables and headers are stored encrypted and never shown again. They are kept as long as the address or the command stays the
same. Arguments and addresses are shown, so give a key as a variable or a header. **Refresh** in a server's **Tools** tab starts or calls
it, lists its tools, and says in plain words why it does not answer. For that a command belongs to no hunt and reaches only
the **Hosts for every AutoAi run**.

Tick **Ask an admin before every call** for phone numbers, mailboxes, account creation or payments: such a server is used only with
`AUTOAR_HUNT_ALLOW_SENSITIVE=1` in AutoAR's environment, and every call waits for an admin's approval, also in Turbo mode. Without the
setting AutoAR switches it off again within ten minutes.

Up to v7.11 there was a second list, Settings ▸ Hunt Connectors. The servers that were on there are on the MCP page.

AutoAR's own MCP server is not one for the hunts: with it their agents could start, answer and approve hunts. It cannot be added over
MCP, and one that was added on the page is switched off within ten minutes.

## AutoAi runs over MCP

AutoAR's MCP server (Settings ▸ MCP Server) has four tools for AutoAi runs, which are called hunts in their names and arguments. A token can do what its owner can do on the pages, because every call is
the page's own request in the owner's name: what is for admins is refused to a member's token.

| Tool | What it does |
|---|---|
| `hunt_runs` | create, schedule, pause, resume, extend and archive hunts, their mode, goals, rules, scope, test accounts, checks, messages, findings, lessons, linked browsers, categories and templates |
| `hunt_approvals` | what [needs you](#what-needs-you): approve commands and hosts, answer questions, also those of a hunt in Turbo mode, close what is not needed, take a host back |
| `hunt_traffic` | search, read and replay traffic, the requests that prove a finding, rewrite rules and hooks |
| `hunt_setup` | the other pages under AutoAi: agents, prompts, triggers, tools, skills, MCP servers, interception rules, exemptions, models, proxies, settings, chats, assets, files, usage |

Your agent can run a hunt from its start to its end with them:

1. `hunt_runs action=create` with the whole New AutoAi run form in `hunt`: name, goal, instructions, limits, targets, typed and saved test
   accounts, sign-ups, host rules, time limit (0 = none). `hunt.bug_hunt` is the mode: `true`, the default, for a Bug hunt, `false` for a
   Pentest. `hunt.targets` makes the run cover only these, and with `hunt.targets_only=false` the rest of the scope too; without targets it
   covers the whole scope. `edit` with `bug_hunt` changes the mode while it runs. `status`, `credentials` and `signups_left` read it back; passwords never come out.
2. `browser_code` for [your own browser](#your-own-browser): it answers with a link. You open it and press **Connect** in the extension,
   or [your agent does](#your-own-browser).
3. `message` talks to the main agent of the hunt, `ask` asks a side question, and `hunt_setup action=chat_send` talks to an agent in
   **Chats**. With `wait=60` the same call brings the answer, for up to 120 seconds; without it the text says where the answer will be.
4. `blockers` lists what the hunt waits for. `hunt_approvals` answers one (`answer`), opens a host (`open_host`), approves or refuses a
   host or a command (`approve`, `deny`).
5. `pause`, `resume`, and `stop`, which is the same as pause.

An agent schedules a hunt with `hunt_runs action=schedule`, and only when you ask for a time or a repeat. The tool `schedules` lists the
hunts among the scans, and can pause or delete them.

Every change is in the activity log (Settings) with the token's name and what was changed, without passwords, messages and answers.

**Only a person does these, on the page:** typing or reading keys, passwords, tokens and headers (only the password of a test account
goes in, and it never comes out); adding a model or changing its key, provider, address or proxy; opening all mail to hunts; the
environment switch for sensitive tools; reading the sign-ins of a linked browser; [saving a sign-in](#saved-sign-ins) after **Hand back**;
wiping all traffic. Deleting a hunt for good needs its number a second time; archiving is the normal way. The assistant inside AutoAR only reads hunts.

## Your own browser

A Chrome, Brave or Edge of yours can work for a hunt: under **Sign-in** in **New AutoAi run**, once the program is chosen, or later under
**Linked browsers** in the hunt's **Credentials** tab. **Connect browser** has the extension, AutoAR Browser Link, and a code that works
once and for ten minutes. A browser linked in **New AutoAi run** waits for your next hunt on that program, for a day at most, and the hunt has
its sign-ins from the first second; recording a tab starts with the hunt. An agent of yours can prepare the code over MCP and gives you a
link: open it in the browser that you want to link and click the extension's icon. The code and the name of the account are filled in, and you
press **Connect** (extension 1.2.0 or newer, downloaded at the address the link has). The extension asks
Chrome for one entry of the hunt's scope at a time, when you press a button on a page of it, and for nothing outside the scope:

- **Keep signed in** sends the site's sign-in to the hunt: its cookies, also those that scripts cannot read, and the latest
  `Authorization` header of its pages. While the browser is open, changes follow within seconds. The agents test with it as that
  user, so it goes to the AI models. Agents may change the account and what it owns. A delete there is refused
  when an answer shows that the object is that user's and the hunt did not make it. Link no account that you need for real work.
- **Record this tab** copies the requests and answers of the tab into Traffic until you press **Stop**, with the `Cookie` and
  `Set-Cookie` headers as they were sent. The agents of the hunt find them there, but they do not count as requests of the hunt.
  Everybody with an account here can read them, these cookies too. Hosts outside the scope and AutoAR itself are
  never recorded. The content of images and fonts, of answers that the page itself does not read,
  and frames of another site are left out, and bodies are cut at 256 KB.

- **Let the AutoAi run use this browser** lends the whole browser, until you switch it off. The agents of the hunt open their tabs by themselves, at
  most 8, in a window of their own with the tab group **AutoAR: name of the hunt**, and read, click and type there with the tool
  `operator_browser`. You never have to open or keep a tab for them. They use it where their own browser is turned away, or where a
  sign-in exists only in yours. A check that such a check for people stopped is not recorded as blocked before one try in your browser. Lend a Chrome profile that you made for testing: the tabs have all its sign-ins. Chrome asks you once, for all sites
  (extension 1.3.0 or newer; one that was lent before needs the switch off and on again).
  - They open hosts in scope only. When a click leads elsewhere, they learn nothing of that page. A tab that a page of theirs opens is theirs too.
  - They can go on in a tab that you have open on a host in scope, for example where you signed in. They never close it or send it to another
    address, and learn nothing of your other tabs.
  - A CAPTCHA is yours to solve. They do not touch it and ask you: the tab comes to the front of the hunt's window, the extension's icon shows
    a **!**, your computer shows a notification (extension 1.3.1 or newer), and a click on it or **Show** in the popup brings you there. A check that passes by itself within some seconds, as Cloudflare's mostly does, is no question.
  - Chrome keeps everybody away from a page with a frame of another extension, and a password manager puts one at each sign-in. In the hunt's tabs
    AutoAR Browser Link empties those frames, so your password manager offers nothing there. A PDF cannot be read in these tabs.
  - While your computer sleeps or Chrome is closed the hunt goes on without the browser, and does not ask you to switch it on.
  - What the tabs send lands in Traffic like a recorded tab.
  - These requests come from your computer, not through AutoAR. So the delete check, host rules for single addresses, the rate and the header
    that a program demands do not work on them. The agents are told to sign nobody out and to delete only what the hunt made.
  - Chrome shows a bar while an agent works. Closing it takes the browser back, as the switch does. After Chrome was closed, the hunt goes on
    with it at the next start, until you switch it off.

**Your agent can do all of this itself** when it works in that browser: switch on **My agent may use this** in the extension once. Chrome
then asks you once, for all sites, because only a person can answer that question; the extension still sends nothing of hosts outside
the scope. From then on the link's page has the buttons **Connect**, **Record this tab**, **Stop recording**, **Keep signed in**,
**Let the AutoAi run use it**, **Take it back** and **Disconnect** for the agent. To record a flow from its first request, it presses **Record this tab**, opens the target in the same tab, and
comes back to the page to stop. The page shows it the open tabs in scope and no others. With the switch off, no page can use the
extension, and a browser that is linked stays linked.

A second account is a second browser profile, linked with its own name, such as attacker and victim. A hunt has at most 5 linked
browsers with 25 sites each. Who may add a test account to a hunt may link a browser to it. When pages of `app.example.org` call an API on
`api.example.org` and the scope has no wildcard for both, open the API in a tab once and keep it signed in too: until then Chrome does
not show the extension its `Authorization` header.

A **!** on the extension's icon means that AutoAR cannot be reached, that the cookies of the sign-in are gone, or that a CAPTCHA waits for you. **Remove** deletes
what was sent for a site, **Disconnect**, in the extension or on the hunt's page, all of it.

The sign-ins are stored encrypted, with a key made from `AUTOAR_HUNT_SECRET`, and no page shows them. AutoAR deletes them when you
remove the link or a site, when a site leaves the scope, when the hunt ends, and after 7 days without use. What an agent has read stays in the recordings of its
run, which everybody with an account here can open.

## Saved sign-ins

Sign in once, and later hunts on the program start signed in. There are two ways to save one:

- You take over the browser of a check, sign in, pass the CAPTCHA or enter the code, and press **Hand back**. AutoAR asks whether to
  save the sign-in and for which account. Name a text on the page that only this account shows, such as its e-mail address. Nothing is
  saved without your click.
- An agent that signed in itself saves it for the account it used.

Saved are the cookies and what the page stores in the browser, for the hosts in scope. A sign-in page on another host is kept only when
you opened that host for the hunt and tick it. The cookies of checks for bots are left out: such a check belongs to one browser, and
a new one is for you again.

One browser is one account. A check that compares two accounts starts its browser anew for each. Before a check uses a sign-in, its
browser opens the page that showed the account and looks for the text. When it is gone, the sign-in counts as **expired**: the agent signs in
once with the password of the account, and when that does not work it asks you. It is told to test nothing as that account until
then, because every answer would look clean. A site that is down or blocks the address says nothing, so the sign-in stays as it is.

What the site renews is saved again. Two hunts that use one account at the same time can end each other's sign-in on a site that
allows only one. Some sites also end it when the address changes from which the requests come: AutoAR notes the proxy it was saved over
and names a change.

**Test accounts** shows which account has a sign-in, for which site, whether it worked at the last check and when, and you remove it
there or with `test_accounts action=forget_sign_in`. Deleting the account deletes it too. It is stored encrypted, with a key made from
`AUTOAR_HUNT_SECRET`; no page, log or MCP tool shows it. The agents work with it, so it goes to the AI models, and it is in the
recordings of a run, which members can open too. Save none of an account that you need for real work.

## Your own AI program

ARTEX's MCP server lets Claude Code or another program read the hunts, their findings, coverage and reports. Build it once
with Go 1.26, and use a token of your account. This makes one, typed into the console of the browser in which you are signed in to
the dashboard. It reads what you may read, for 30 days, and ends earlier when you sign out, change your password or lose your account.
It changes nothing: the tools that start a hunt or a retest answer that the token only reads. To let a program change
hunts, give it AutoAR's own MCP server: [AutoAi runs over MCP](#autoai-runs-over-mcp).

```js
fetch('/api/auth/token', { method: 'POST', headers: { Authorization: 'Bearer ' + localStorage.autoar_local_token } }).then(r => r.json()).then(r => console.log(r.token))
```

```bash
(cd artex && go build -trimpath -o dist/artex-mcp-server ./cmd/artex-mcp-server)
claude mcp add artex -e ARTEX_URL=https://<autoar>/hunt -e ARTEX_TOKEN=<token> -- "$PWD/artex/dist/artex-mcp-server"
```

## Switches of the original

Set them in `.env` and run `docker compose --profile hunt up -d`. Until then they are off, without a limit, or as the table says.
[`env.example`](../env.example) has every name.

| In `.env` | What it does |
|---|---|
| `ARTEX_TAMPER_HOOKS_ENABLED=true` | **Evidence ▸ Traffic ▸ Hooks**: small Go programs you write change requests and answers on their way. What comes out must still be in scope and pass the delete guard |
| `ARTEX_TASK_BUDGET_TOKENS`, `_TURNS`, `_COST` | The most one hunt may use. Close to it, no new step starts and the hunt sums up. `_COST` needs the prices on the LLM page. Also in **Settings ▸ AutoAi**, without a restart: what is saved there counts before `.env`, and a hunt that runs keeps the limits it started with until the engine restarts. Then those saved now count, with what it already used |
| `ARTEX_INTENT_BUDGET_TOKENS`, `_TURNS`, `_COST` | The same for one step of a worker |
| `ARTEX_BUDGET_CACHE_FACTOR=0.1` | How much a token read from the prompt cache counts in these token limits, from 0 to 1. Without it: 1, like any other |
| `ARTEX_TARGET_BACKOFF=off` | A host that answers "too many requests" no longer gets a pause. Without it: on |
| `ARTEX_NOT_FOUND_STORM=400` | After so many "not found" answers in a row a command is warned, at four times as many it is stopped. `off` for neither. Without it: 400 |
| `ARTEX_MIN_PLAN_HEARTBEAT_S=600` | The shortest time between two rounds of the planner that a hunt may ask for, in seconds, at least 60. Without it: 600 |
| `ARTEX_RSI_LESSONS=inject` | Planner and workers read lessons from the findings and retests of earlier hunts. `shadow` only notes which ones they would read |
| `ARTEX_ARCHIVE_STORAGE=s3`, `ARTEX_ARCHIVE_S3_…` | Archived hunts go to a bucket instead of the engine's disk |
| `ARTEX_NOTIFY_PRIVATE_ENDPOINTS` | `host:port` of a notification server of your own in a Tailscale or carrier network. Other private addresses work without it |
| `ARTEX_LLM_PRIVATE_ENDPOINTS` | `host:port` of a private model server that the LLM page may ask for its models and test |
| `ARTEX_GLOBAL_EGRESS_PROXY_INSECURE_TLS=1` | The **Global proxy** of System Settings may be an `https://` one whose certificate no known authority signed. Since v7.2.0 it is refused without this |
| `OTEL_EXPORTER_OTLP_ENDPOINT` and other `OTEL_…` | Sends the times and sizes of every model call to your collector |

## The world model

One more container of the original, off by default. It publishes no port, has no way out and no Docker socket.
Only the engine talks to it; commands of agents cannot, as long as the scope guard is on.

It learns from the requests of your hunts which answer to expect, and shows on a hunt what surprised it. It takes
up to 2 GB. Put `ARTEX_JEPA_TOKEN=` with the output of `openssl rand -hex 32` in `.env`, then:

```bash
docker compose --profile hunt --profile jepa up -d
```

It knows nothing until you train it on recorded requests, after some hunts:

```bash
docker compose run --rm jepa-train
docker compose restart jepa
```

It only watches, until you set `ARTEX_JEPA_MODE=active`: then workers get its hints, and a WebFetch it expects nothing from is
held back once.

Two others of the original are not here: Ghidra, which takes programs apart, and REA for reverse engineering, which ARTEX starts
as a container for each task through the Docker socket.

## When a hunt ends, and what is kept

A hunt ends when its goals are reached or its time limit is over, as in ARTEX. AutoAR adds:

- after 1000 checks it pauses. Resume it for another 1000;
- while no model answers it waits, 30 minutes at most between two tries, and goes on when one does. After 24 hours it pauses;
- when planning runs out of time 10 times in a row it pauses;
- hunts that were running go on by themselves after a restart or an update, and so do reports that were being written;
- a report that failed is written again when the hunt ends.

The engine deletes every hour: captured traffic older than 30 days (System Settings, 0 keeps it for ever) and the oldest
above 10 GB of bodies; log lines older than 30 days; and of a hunt that ended 30 days ago its working transcripts and files
over 1 MB, unless a finding names them. Findings with their requests, reports, facts, coverage and the main chat stay.

## Backups

When AutoAR's daily database backup is on (`R2_BACKUP_BUCKET_NAME` and the `R2_*` keys, see `env.example`), it includes
the engine's database, as a file of its own. To restore one, stop the engine first:

```bash
docker compose stop hunt
docker compose exec autoar-api autoar db backups
docker compose exec autoar-api autoar db restore --key autoar-hunt-db/<name>/<time>.dump --yes --force
docker compose --profile hunt up -d hunt
```

The engine's files are not in it. Copy the keys once, and the data too when you want to keep captured traffic and
transcripts:

```bash
docker compose cp hunt:/app/keys ./hunt-keys
docker compose cp hunt:/app/data ./hunt-data
```

Keep `hunt-keys` as private as a password: without `secret.key` the secrets stored in the database cannot be read.

Keep `AUTOAR_HUNT_SECRET` as well. AutoAR encrypts the passwords of the saved test accounts with it: after a change they do not open
until the old one is back, or until you save the account with its password again.

## Updates

Run AutoAR and the engine from the same version, and update them together: `git pull`, then
`docker compose --profile hunt up -d --build`, with `--profile jepa` too if you use the world model. The engine updates its
database at start, and an older version refuses a newer database, so make a dump first. With the bundled Postgres:

```bash
(umask 077; docker compose exec -T postgres pg_dump -U autoar -Fc artex > artex.dump)
```

Paused hunts stay paused. Agents, prompts and skills you changed are kept, untouched ones follow the new version. The first
start after v7.0.0 also puts back what that version had changed in ARTEX's agents.

To go back, the older version needs that dump. Put it into a new database and swap the two; what hunts did since the update
stays in `artex_newer`:

```bash
docker compose --profile hunt stop hunt autoar-api
docker compose exec -T postgres psql -U autoar -d postgres -c 'CREATE DATABASE artex_older OWNER artex'
docker compose exec -T postgres pg_restore -U autoar -d artex_older --exit-on-error < artex.dump
docker compose exec -T postgres psql -U autoar -d postgres \
  -c 'ALTER DATABASE artex RENAME TO artex_newer' -c 'ALTER DATABASE artex_older RENAME TO artex'
git checkout v<older version> && docker compose --profile hunt up -d --build
```

Keep the dump of every update until the new version has proven itself: the next dump is one of the newer database.

## Troubleshooting

`docker compose logs --tail 100 hunt` shows the reason for almost everything below.

| What you see | What to do |
|---|---|
| The page says that Hunt is not set up | `AUTOAR_HUNT_URL` is empty, or `autoar-api` was not recreated after `.env` changed |
| `cannot start task: the scope guard ... could not be set up` | Take the `cap_add` list of the current `docker-compose.yml` and recreate the container. The message says what is missing |
| A host you own is refused as out of scope | Allow it on the hunt's tab **Broadcast** when the hunt asks for it, add it to the program's scope, approve it under **Approval Records**, or list it in **Settings ▸ AutoAi** under **Hosts for every AutoAi run**, which opens it to all hunts |
| `all 6 browsers are in use by other workers` | Use fewer workers, or raise `AUTOAR_HUNT_MAX_BROWSERS` and the memory limit |
| `AUTOAR_HUNT_SECRET is missing or shorter than 32 characters` | Set it in `.env` and recreate both containers |
| `The hunt engine refused AutoAR's sign-in` | The two containers have different secrets, or their clocks differ by more than two minutes |
| `password authentication failed` or `permission denied to create database` | Repeat step 1, or correct `AUTOAR_HUNT_DATABASE_URL` |
| `agent isolation self-test failed` | The line names what an agent could reach. Often Postgres accepts connections without a password (`trust`): change it to `scram-sha-256` |
| Hunts start, but nothing happens | No model answers, and a line above the hunts says so. **Settings ▸ AI Providers** says why: correct it there and press **Test** |
| `abnormal exit (code=137)` under load | The engine ran out of memory: raise `AUTOAR_HUNT_MEMORY` or use fewer workers |
