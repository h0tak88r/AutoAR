# Hunt engine

The hunt engine runs whole hunts on a program: a planner splits the goal into steps, workers run them with
real tools, and every finding keeps the request and response that prove it. It is a modified copy of
[ARTEX](https://github.com/BaaRai/ARTEX) (source in [`artex/`](../artex/), see [NOTICE](../NOTICE.md)) that runs
in its own container. You use it from AutoAR: same address, same login, same menu. Its findings are copied into
AutoAR's Findings.

What arrives in Findings: a proven finding with its report, title, CVSS score, request, response and a curl command,
labelled reportable, and one notification. A finding whose proof is not complete arrives as a lead under
"not reportable", with what is missing; when a later check of the hunt proves it, it becomes reportable. Findings the
hunt rejected or closed as duplicates arrive there too, already closed, with the reason and without a notification: pick
the label "Not reportable" to see them. When the verdict changes later (a retest, an edit in the hunt), the finding moves
with it, unless a person labelled it in AutoAR: that label stays.
A bug AutoAR already has gets a comment instead of a second entry. A finding waits up to 30 minutes for its report.

While it is off, the menu keeps the older built-in Hunt Runs page.

## Turn it on (Docker Compose)

You need about 3 GB of disk for the image, more for the build and for captured traffic, and 4 to 6 GB of free memory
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

## Which model does what

| Part of a hunt | Model | AutoAR setting |
|---|---|---|
| Goals, planner, chat | `claude-opus-5-6` | `HUNT_PLANNER_MODEL` |
| Brainstorming | `claude-mythos-5-2` | `HUNT_BRAINSTORM_MODEL` |
| Workers and everything else | `deepseek-v4.1-flash` | `HUNT_WORKER_MODEL` |

One hunt may ask Claude for 500 planning calls (`HUNT_PLANNER_MAX_CALLS`, also in Settings; `0` is no limit). After that the
worker model plans and the hunt says so. Questions you ask in the chat do not count.

All calls go through AutoAR; the engine holds no provider key. `claude-*` models run on the admin's Claude plan (the
token from `claude setup-token`, saved under **Claude Code** in **Settings ▸ AI Providers**), so only in hunts an admin
started. In a member's hunt, without a token, and when the plan's limit is reached, the worker model does that part
too. The worker model uses the keys on the same page, in this order: OpenRouter, CommandCode, OpenCode Zen, DeepSeek.
A key that is missing or failing is skipped, so save at least one.

A provider without credit, or one that refuses the key, is left alone for 30 minutes and then tried again; after a rate
limit for as long as it asks. The bell tells an admin once which provider it is, what the hunts go on with and what to do,
and again when no model answers and the hunts wait. The same notice comes at most every 12 hours. The monitoring channel
hears of it too, without the provider.
**Settings ▸ AI Providers** marks the provider until it answers. A new key is used at once; after you added credit, press
**Test** there.

An admin changes the three models in **Settings ▸ AI Providers ▸ Hunt models**. Any name that does not start with
`claude-` runs DeepSeek V4.1 Flash. The hunt pages show the model that really answered.

## Who can see what

- **Members** can use every hunt feature: start, pause and stop hunts, findings, traffic, assets, chat, approvals.
- **Admins only**: the engine's settings and stored secrets, choosing test accounts for a hunt, and the Claude plan.
- Nobody signs in to the engine directly. It publishes no port and accepts only requests signed by AutoAR.

## What the agents can reach

Agent commands run inside the engine's container as an unprivileged user. The container has no Docker
socket, no AutoAR settings and no provider keys. At every start the engine checks that this user cannot read its keys,
its environment or its database, and refuses to start if it can. Scope and the hunting rules come from the program in
AutoAR.

**Hunts are kept apart.** Every hunt and every chat runs as a user of its own, so an agent that a target talks into something
cannot read, change or stop what belongs to another hunt: its files, saved output, sessions and processes. A retest may also
read the hunt that found the bug. Temporary files go to a folder of the hunt; the shared `/tmp` is closed to agents. Folders
from before 7.0.0 are handed over at the first start. One thing stays visible: the command lines of running processes.

**The scope guard** makes the scope a wall, not a rule. Every connection and DNS lookup of an agent's command goes through
the engine, which lets it reach only:

- hosts, wildcards and addresses the program lists as in scope, minus everything it excludes. `*.example.com` does not
  include `example.com`, and `example.com` does not include `www.example.com`. A range such as `203.0.113.10-203.0.113.50`
  counts as the networks it consists of;
- a host you approved for this hunt on its Approvals page. For a pattern such as `api-*.example.com` you approve each host;
- the hosts in `AUTOAR_HUNT_ALLOW_HOSTS` in `.env` (comma-separated, each with its sub-domains), for what every hunt may use,
  such as `crt.sh` or `pypi.org`. There are none by default: callbacks come to AutoAR itself, not to a public server.

It does not matter how a command connects: without the proxy, by address, over IPv6, after a redirect, or from a process
left behind. A paused or finished hunt reaches nothing, and its open connections end within seconds. Hunts do not reach each
other's local servers. Private addresses, cloud metadata, AutoAR and the database stay closed, unless the scope lists the
private network itself. A refusal is shown to the agent, in the hunt's activity and in
`/app/data/egress-audit/<hunt>/egress.jsonl`.

**A retest** (the button Retest on a finding) works under the hunt that found the bug: the same hosts, exclusions, rules and
pace, the same test accounts and sign-ins, and the same limits on deleting. It asks for nothing that hunt did not have to ask
for. When it does need an approval, the finding page says which one and leads to Approvals. If that hunt was deleted, the
retest asks for each host and has no test accounts. A retest that reproduces a lead makes it proven, and the report is written
again from what the retest saw.

**Deleting.** With the scope guard and the traffic recording on, the engine's proxy also reads each request for a deletion:
the method DELETE, a method override in a header or parameter, a path, action, field or GraphQL mutation that says delete,
cancel, revoke or archive, and each part of a batch. It passes one only for an object that, as far as the recorded answers of
that host show,

- the same hunt created: the id came back in the answer to its request, in the redirect, or in the next list beside a text
  the hunt wrote, and no answer had shown it before;
- a declared test account owns: an answer names its login or its user id as the owner, and no answer names somebody else. To
  be a member, an assignee or a commenter is not enough; or
- is the sender's own by its address, such as `/cart`, `/session`, a like or `/subscription/cancel`.

Anything else gets a 403 from the engine, the target sees nothing, and the agent is told why. In doubt it refuses, for
example "select all", a second host name, or the test account itself. Reading the object with its owner's session first
often settles the doubt.

A change (PUT, PATCH, another owner, role, password or email address) is refused only when the last answer that showed the
object names a stranger as its owner. An owner nobody knows does not stop it, so tests between two test accounts go on.

The proxy cannot see a deletion that looks like an ordinary change, an import that replaces what is there, a mass update
that names nothing, a WebSocket message, or a parameter in a body above 5 MB: only the agents' rules cover those. With the
recording or the guard off, the older rules on the text of a command apply again.

All agents of all hunts together send 5 requests per second to one host. After two seconds without a request to that host, 10
may go out at the same moment, which race condition tests need; the next ones wait for their turn again. An admin can choose
2 per second (4 at once) or 20 (40 at once) instead: the noise profile `quiet` or `aggressive` in the engine's settings.

**What the program's policy demands of every request.** AutoAR reads three things from the stored policy: a header every
request must carry, a User-Agent, and a limit of requests per second. The engine puts them on every request of the hunt
itself, for commands, the browser and its own look at the targets, and keeps below the limit. The agents do not have to
think of it. When the policy leaves a place for your user name (`X-Bug-Bounty: <your HackerOne username>`), AutoAR fills in
the user name of your account on that platform from **Settings → Bug Bounty Platform Accounts**. It never makes a name up: without one
the hunt does not start and says which header is missing. Write the finished line (`X-Bug-Bounty: acme-hunter`) into the
instructions of the hunt to set it yourself; that line wins. The start page shows what AutoAR found in the policy. HackerOne
and YesWeHack deliver the policy with the program. For Bugcrowd, Intigriti and private programs, put the rules into the
instructions.

What this changes for the tools: UDP and ping do not work, and every request must name an allowed host, so a test with a
foreign `Host` header is one you make yourself, with AutoAR's `raw_http`; agents of a hunt do not have that tool.
Connections other than HTTP count towards the limit once each.

Traffic capture must stay on in the engine (**System Settings → Traffic capture**), as AutoAR sets it. Without it the guard
cannot read requests inside TLS, so no hunt, chat or retest starts or resumes. When an admin switches it off, running and
queued hunts pause with that reason and chats stop. The hunts go on by themselves when it is on again.

**The browser.** The agents that test (`worker`, `pentest`, `retester`) have a headless Chromium for pages that need
JavaScript, sign-in forms and the proof that an XSS runs. They load the skill `browser` first; an agent that does not
pays about 150 tokens per request for it. AutoAR switches it on once. To switch it off, disable the MCP server `browser`
and hide the skill in the engine's settings; that choice stays.

- Every run has its own browser, which starts with the first page, holds two accounts apart, and ends with the run, after
  a call that takes longer than 60 seconds, or after 5 minutes without one. Its requests appear in the hunt's traffic.
- One browser needs about 300 MB, three about 850 MB. At most 6 run at once: `AUTOAR_HUNT_MAX_BROWSERS` in `.env`
  changes that.
- A page in scope may load scripts, styles, fonts and images from any other public host the program does not exclude. Only
  over https on port 443, by GET, at most 20 MB each, at the same pace, without cookies or sign-in headers. This holds for the
  browser only, not for commands. These requests are not in the hunt's traffic or Coverage, only in the `egress.jsonl` above, as
  `page-part`.
- Opening, framing, posting to and fetching from a host out of scope stay refused, also after a redirect.
- WebSockets that ask for a subprotocol (GraphQL subscriptions, for example) do not connect. Downloads and screenshots are off.

The engine sets the guard up with firewall rules inside its own container, which needs the capability `NET_ADMIN` and
Linux 5.2 or newer; the rules do not touch the host. If that fails, hunts are refused with the reason.
`AUTOAR_HUNT_SCOPE_GUARD=off` in `.env` runs them unprotected.

## Callback addresses for blind bugs

Blind SSRF, XXE, a command without output, or a script that runs only in an admin's browser show by a request from the target.
For each place it tests, a hunt gets an address of its own from AutoAR, such as `https://autoar.example.com/c/<id>`, and one
for a script tag. There is nothing to install. If a DNSLog server is set in the engine's settings, hunts use that instead.

- **AutoAR needs a public address.** Set `AUTOAR_PUBLIC_URL` in `.env`, or open the hunt pages once at that address as an
  admin: AutoAR then remembers it. Without one, agents are told that callbacks are unavailable and go on with other checks.
- An address belongs to its hunt or chat and stays open for 90 days, also after the hunt has ended. What arrives is on the
  **Blind XSS** page under **From hunts**, with a link to the hunt. A hit the hunt has not read itself also sends a message
  to the Scans & Hits channel: one per address, however many hits follow, and at most one per hunt and hour.
- AutoAR keeps the time, the sender, method, path, a few headers and the start of the body. The script tells only the page it
  ran on, without the query, and the browser: no cookies, storage or page content.
- **Own test** marks what the hunt's own tools and browser opened; it proves nothing. A callback proves a finding only when it
  came from outside, after the recorded request that carried the address, and for XSS only when the script ran.
- DNS lookups alone are not seen, so a place that takes a host name but no URL cannot be tested this way.

## What comes back to AutoAR

Every minute AutoAR copies from the engine: findings into Findings, what the workers tested into Coverage, and keys a
target leaked into Found Secrets, which the page **Leaked keys** shows (admin only). There is one row per value and host,
and it says what the value opens, or that nobody tried. When a hunt waits for an answer or an approval, it sends one
notification in the app and on the monitoring channel.

**Leaked keys** lists what opens something first, then what nobody tried, then the rest. Values are masked. Reveal and Copy
read one value, which the audit log records; the value goes away when you leave the page. The first time a hunt shows that
a key opens something, AutoAR says so once in the app and on the monitoring channel, without the value. Members see
neither the page nor that notice.

A hunt asks you only for what a person alone has: the code of a second factor, or the session cookie after you signed in
yourself where a captcha or a single sign-on stands in the way. It asks once per host and goes on with everything else
meanwhile. No agent tries to solve a captcha. When nothing is left but your answer, the notification says what the hunt
waits for.

A test in Coverage says which methods the hunt really sent and with how many accounts. An access control test stays
**In progress** while the app has a write method for that path that nobody sent, or only one account was used. The next hunt
starts with those.

## Your own MCP servers

Add them under Settings > Hunt Connectors, each with its token. Every hunt gets them. **Test** says within seconds whether the server answers with
this address and token and how many tools it has. **Edit** changes one; an empty token field keeps the saved token, unless the address changes. Tick **Sensitive** for phone
numbers, mailboxes, account creation or payments: such a server is used only with `AUTOAR_HUNT_ALLOW_SENSITIVE=1` in
AutoAR's environment, and every call waits for an admin's approval, also in Turbo mode.

## When a hunt ends, and what is kept

A hunt ends or pauses by itself, and its activity says why. AutoAR also tells you when one paused itself.

| What happens | The hunt |
|---|---|
| The goals are reached, or the time limit is over | ends |
| The planner has no more checks to add, or the last 40 checks brought nothing new | ends |
| 1000 checks in one run | pauses; resume it for another 1000 |
| No model answers (an error, a usage limit) | waits 1, 5, 15, then 30 minutes between tries and goes on when one answers, or at once when you resume it; pauses after 24 hours |
| The planner model refuses the hunt, or gives nothing usable three times | pauses |
| Only checks and approvals that need you are left, or nothing moved for 24 hours | pauses |

A check that makes the same call 50 times in a row is ended, and the planner tries another way.

So that the disk does not fill up, the engine deletes every hour:

- captured traffic older than 30 days (**Settings** of the engine, 0 keeps it for ever), and the oldest when all bodies
  together pass 10 GB, which take up to 40 GB on disk with the search index;
- of a hunt that ended 30 days ago: files over 1 MB, unless a finding names them, the working transcripts of planner and
  workers, and, when it has no findings, the long outputs in its activity;
- log lines older than 30 days.

Findings with the requests that prove them, reports, facts, coverage, the main chat and the log of what each hunt
connected to always stay.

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

## Updates

Run AutoAR and the engine from the same version, and update them together: `git pull`, then
`docker compose --profile hunt up -d --build`. The engine updates its database at start, and an older version refuses a
newer database, so make a dump first. With the bundled Postgres:

```bash
(umask 077; docker compose exec -T postgres pg_dump -U autoar -Fc artex > artex.dump)
```

A running hunt survives the update. The engine stops its agents, and after the start it takes up every hunt that was
running; a step that was cut off is done again. Paused hunts stay paused. Skills you created or edited are kept, and
untouched ones follow the new version.

## Troubleshooting

`docker compose logs --tail 100 hunt` shows the reason for almost everything below.

| What you see | What to do |
|---|---|
| The menu still shows Hunt Runs | `AUTOAR_HUNT_URL` is empty, or `autoar-api` was not recreated after `.env` changed |
| `cannot start task: the scope guard ... could not be set up` | Take the `cap_add` list of the current `docker-compose.yml` and recreate the container. The message says what is missing |
| A host you own is refused as out of scope | Add it to the program's scope, approve it on the hunt's Approvals page, or list it in `AUTOAR_HUNT_ALLOW_HOSTS` |
| `all 6 browsers are in use by other workers` | Use fewer workers, or raise `AUTOAR_HUNT_MAX_BROWSERS` and the memory limit |
| `AUTOAR_HUNT_SECRET is missing or shorter than 32 characters` | Set it in `.env` and recreate both containers |
| `The hunt engine refused AutoAR's sign-in` | The two containers have different secrets, or their clocks differ by more than two minutes |
| `password authentication failed` or `permission denied to create database` | Repeat step 1, or correct `AUTOAR_HUNT_DATABASE_URL` |
| `agent isolation self-test failed` | The line names what an agent could reach. Often Postgres accepts connections without a password (`trust`): change it to `scram-sha-256` |
| Hunts start, but nothing happens | No model answers, and a line above the hunts says so. **Settings ▸ AI Providers** says why: correct it there and press **Test** |
| `Callbacks are unavailable` in a hunt's activity | The rest of the line says why. Usually `AUTOAR_PUBLIC_URL` is missing, or holds a private address |
| `abnormal exit (code=137)` under load | The engine ran out of memory: raise `AUTOAR_HUNT_MEMORY` or use fewer workers |
