# AutoAR — Automated Attack & Reconnaissance Platform

**Reconnaissance, vulnerability scanning, findings, and reporting for authorized security testing.**

[![Go](https://img.shields.io/github/go-mod/go-version/h0tak88r/AutoAR?logo=go&logoColor=white)](https://golang.org/)
[![License](https://img.shields.io/badge/license-AGPL--3.0-green)](LICENSE)
[![Last commit](https://img.shields.io/github/last-commit/h0tak88r/AutoAR)](https://github.com/h0tak88r/AutoAR/commits/master)
[![Stars](https://img.shields.io/github/stars/h0tak88r/AutoAR?style=social)](https://github.com/h0tak88r/AutoAR/stargazers)

AutoAR is a Go platform for bug bounty hunters and penetration testers. It connects reconnaissance, vulnerability scanning, asset inventory, findings, report drafting, and result storage in one CLI and web dashboard.

The pipeline covers subdomain enumeration, live-host detection, DNS takeover checks, nuclei scanning, JavaScript analysis, GitHub exposure, mobile application analysis, and continuous monitoring. Non-empty result files can be uploaded directly to Cloudflare R2.

AutoAR keeps its data in PostgreSQL; the Docker Compose file brings one. The dashboard uses native Go JWT authentication, Supabase is not required. See [Dashboard authentication](docs/DASHBOARD_AUTH.md).

![AutoAR overview dashboard with attack-surface metrics and AI usage tracking](image.png)

## Feature highlights

| Area | Capabilities |
| --- | --- |
| Reconnaissance | Subdomain enumeration from 15+ sources, live-host detection, technology fingerprinting, port scanning, URL collection, and CNAME discovery |
| Vulnerability scanning | Nuclei, technology-aware CVE scans, XSS and SQL injection tooling, GF patterns, Firebase checks, S3 exposure, backup discovery, and 100+ service misconfiguration checks |
| DNS takeover | CNAME, NS, Azure/AWS, DNSReaper, dangling-IP, and Cloudflare CF-1016 dangling-record detection |
| Client-side analysis | JavaScript secrets and endpoints plus candidates for DOM XSS, postMessage, open redirects, prototype pollution, and unsafe storage |
| Programs and platforms | Multi-account scope synchronization for HackerOne, Bugcrowd, Intigriti, YesWeHack, and other configured sources, with payout, response speed and per-asset bounty terms, asset-type filters and policy search |
| Asset Inventory | A read-only, cross-account inventory of web, API, mobile, desktop, source-code, smart-contract, hardware, and other program assets, with scope and current/removed filters |
| Assets | Everything AutoAR knows about its targets on one page: programs, domains, subdomains, IPs, endpoints, JavaScript files, open ports and apps, each list with its number. One search (`tech=nginx AND status==200`) works in every list, a click leads from a program down to its endpoints, and any list can be copied or downloaded |
| CVE Radar and PoC-day | Track published CVEs and PoCs with an AI read of each PoC; on request, race an official or pull-request template, or run your own (Run nuclei template), on fingerprint-targeted hosts. A blocklist drops fake-PoC publishers and exploit advertisers |
| Nuclei templates on every sweep | The scan page shows the template a nuclei sweep ran (pasted YAML, a race pass, a watcher run or a bundled template), with copy and download |
| Findings and reports | One list of what scans, hunts and people found, each with a label, a report and comments; manual and bulk entry, platform report synchronization, and Discord delivery. Shared with team members |
| Team access | Admin and member roles. Members see every dashboard page except Money Management, and every scan except private ones; settings, stored keys and admin actions stay the admin's. An admin can make a scan **private**: it and everything from it are hidden from members |
| AI Agent and reports | Dashboard chat with platform tools, per-user chats, Markdown/JSON chat export, report generation, configurable providers, an optional admin-only Claude Code provider, and explicit cost controls |
| Hunt engine | Whole hunts run by agents on a program: goals, planner, workers and an exploration graph that shows who works on what, with captured traffic, approvals, chat and evidence for each finding. Its findings land in Findings. Optional, in its own container (a modified ARTEX) |
| Program announcements | The announcements your Bugcrowd programs publish, in one list with unread marks and notifications |
| Tasks | One board for to-do tasks and hunting engagements: status columns, checklists, a notes timeline and linked findings, also driven over MCP |
| Blind XSS | Hosted payloads and a collector for blind XSS fires, with page, DOM, cookie and storage capture; fires post to the Scans & Hits webhook |
| Hunt coverage and leaked secrets | Record which host, area and bug class were tested and how it went, list the gaps, and track the keys targets leaked, over MCP, until they are shown to work |
| Monitoring | Subdomain and URL change tracking with persistent history and webhook notifications |
| Nuclei Template Watch | Alerts for newly published templates and optional automatic runs against live hosts; informational templates remain alert-only |
| Security Lab | Search dorks, SSRF payloads, XSS references, JWT analysis, regex tooling, dependency-confusion triage, and takeover references |
| Mobile auditors | Browser-based APK, IPA, and ADB analysis with manifest, binary, certificate, tracker, secret, and MASVS-oriented checks |
| Money Management | Accounts, holdings, stock P&L, cash flow, bounty analytics, transaction imports, currency conversion, and exchange or platform synchronization |
| MCP Integration | Read-only stdio exploration plus an authenticated HTTP API for findings, programs, scans, scope checks, and whitelisted automation |
| Storage and settings | Cloudflare R2 result uploads, database backups, persistent dashboard settings, multi-key providers, and scan timeouts |

### Security Lab

Security Lab provides browser-based references and analysis tools without starting a scan. It includes recon dorks, SSRF payloads, an XSS cheat sheet, JWT analysis, a regex workbench, dependency-confusion triage, and DNS takeover references.

![AutoAR Security Lab recon dorks](docs/screenshots/security-lab-dorks.png)

### Mobile application auditors

APK Auditor parses DEX files, Android manifests, signing certificates, trackers, and secrets. IPA Auditor inspects property lists and Mach-O strings with iOS security rules and secret signatures. ADB Auditor provides live device inspection through WebUSB and ADB. Local APK and IPA analysis runs in the browser.

<p align="center">
  <img src="docs/screenshots/apk-auditor.png" width="32%" alt="APK Auditor" />
  <img src="docs/screenshots/ipa-auditor.png" width="32%" alt="IPA Auditor" />
  <img src="docs/screenshots/adb-auditor.png" width="32%" alt="ADB Auditor" />
</p>

### Findings, reporting, and automation

Findings combines scanner output, what hunts found, manual findings, and synchronized platform reports in one list. Each finding has a label, a severity, a program, a report and comments. AutoAR writes the report with the captured requests in full, checks it, and says when it is [ready to submit](docs/REPORTS.md). It does not submit reports to bug bounty platforms.

Findings are shared by the team. Members add, edit, label and delete findings, comment, write reports, sync platform reports and send findings to Discord. They do not see bounty amounts.

When a scan finishes, its vulnerability hits go into Findings. The new ones of medium severity and up are posted to the **Findings** Discord webhook (`WEBHOOK_FINDINGS`, falling back to the monitor webhook) in one message per scan: severity, title, host and link, the worst first. **Send to Discord** on a finding posts that one, with its report as a file. Links need the public address of AutoAR: `AUTOAR_PUBLIC_URL`, or the one an admin last opened it at. To stop all of it, mute the channel in **Settings → Notifications**.

Scope Autopilot can plan and launch capped scans when program assets change. HackerOne scope updates are read by a continuous sweep that stays under H1's published 50 requests/minute limit on structured scopes (`H1_SCOPE_RPM`, default 40, capped at 45; `H1_SCOPE_WATCH=off` leaves HackerOne to the two-hourly catalog sync), so an update reaches Discord within one sweep, about 25 minutes for ~950 programs. The same sweep stores what each program has in and out of scope, which hunts and the scope check go by; the catalog sync does that for the other platforms, each in a process of its own with its own time limit. CVE Radar alerts carry the public PoC link and the AI's read of it; you review the PoC, then Race an official template or use **Run nuclei template** (also a scan type) with your own. Admins can re-run the AI review over the CVEs alerted in the last 14 days from the CVE Radar page (**AI re-review alerted CVEs → Discord**, `POST /api/cve-radar/rereview`); the web-surface ones with a real PoC are posted to the monitoring channel in one message. The **Ran before** column says whether anything ran against each CVE. Admins can click it to mark a CVE **Ran** (you tested it yourself, and it leaves the auto-race worklist), **Not run**, or **Auto** to go back to what the runs say. The mark also drives the filter and the counts, and agents can set it with MCP `cves action=mark`. Nuclei Template Watch announces new templates and can run eligible templates automatically.

### Assets

The **Assets** page lists everything AutoAR knows about its targets: what scans and hunts found and what the programs' scopes name. One search works in every list:

| Search | Finds |
|---|---|
| `login` or `"two words"` | the text anywhere in the list |
| `tech=nginx AND status>=200 AND status<300` | `=` contains, `==` is exactly, `!=` does not contain; `>` `>=` `<` `<=` for `status` and `port` |
| `(domain==example.com OR program==acme) AND live=true` | `AND`, `OR` and brackets; `AND` binds tighter |

Fields: `domain` (with `==` also everything below a root domain), `root_domain`, `ip`, `url`, `title`, `tech`, `status`, `port`, `service`, `cname`, `record_type` (`CNAME`, `A`, `AAAA`), `method`, `path`, `param`, `app`, `bundle_id`, `platform`, `program`, `source`, `live`. A field that a list does not have finds nothing in it.

| Request | Answer |
|---|---|
| `GET /api/assets?tab=subdomains&q=…&live=1&page=1&size=50` | One page, newest first, with the exact total. `tab` is `programs`, `domains`, `subdomains`, `ips`, `endpoints`, `js`, `ports` or `apps`; `size` is 25, 50, 100 or 200. A search that cannot be read answers 400 with `error` and `at`, the place of the mistake |
| `GET /api/assets/counts` | The size of every list, at most a minute old |
| `GET /api/assets/export?tab=…&q=…` | Every match as plain text, one per line |

Agents search the same lists with MCP `corpus action=search`. Members get what admins get, without endpoints and JavaScript files that only private scans found.

The open ports are the ones that port scans and hunts found. Scans of ports start on the **Monitor** page, in the card Port Monitor: watch a target, or **Scan all live hosts now**.

### Team access and private scans

AutoAR has two roles. **Admins** reach everything. **Members** see every dashboard page except **Money Management**, and Settings shows them only the Users tab, to change their own password.

- **Scans.** Members see every scan, whoever started it (an admin, another member or the system), open its results, logs and R2 files, and launch, stop, pause, resume, rescan, edit and delete scans.
- **Everything else is shared too.** Findings, Hunts, the AI agent, Tasks, the Coverage Map, Programs, Test accounts (without the passwords), CVE Radar and PoC-day, Monitor, the R2 Browser, Report Templates and Blind XSS work for a member as for an admin. In the hunt engine the pages with settings and secrets are the admin's ([who can see what](docs/HUNT_ENGINE.md#who-can-see-what)).
- **Admin only.** Money Management, every setting (users, backups, the audit log, AI providers and MCP tokens among them) and the stored secrets: API keys, platform accounts (password reveal, TOTP), program credentials, the passwords of test accounts, found secrets and outbound proxies. The same holds through a member MCP token, which also cannot edit report templates or delete tasks.
- **Blind XSS.** Members see each report's page, headers and DOM, but the captured cookies, localStorage, sessionStorage and custom-JS output are masked, as for a member MCP token.

An admin can make a scan **private** with the **Private** switch when launching it (scan wizard, global nuclei sweep), later from the scan's **Edit** dialog, with `PATCH /api/scans/:id {"private": true}`, or with `run_scan private=true` on an admin MCP token. A private scan and everything it produced are hidden from members everywhere: scan lists and dashboard counts, the Findings list and its counts, finding and scan pages by id (404), the R2 Browser (the scan's objects), Coverage Map finding counts, findings on Tasks cards, Scope Autopilot runs, the digest preview, program pages, member MCP tools and a member's AI agent. Admins see a **private** badge on the scan. Everything else stays shared, so use the switch for private work only.

### AI agent

The **AI Agent** page is a chat with an agent that calls AutoAR's platform tools: findings, scans, programs, scope checks, CVEs, coverage, tasks. It reads the bundled skill guides and can post to Discord. Each chat belongs to the user who started it. **Export .md** downloads a readable transcript (your messages, the agent's answers, every tool call with its arguments and the tool results). **.json** downloads the same turns as structured data. The API is `GET /api/ai/agent/session/:id/export?format=md|json`.

An admin's agent also has a shell and workspace files. Its commands run in a scratch workspace as an unprivileged user without the server's secrets in their environment. A member's agent has no shell or files: only the platform tools a member MCP token may use, and nothing from private scans.

### Hunt engine

An optional engine that runs whole hunts on a program: a planner splits the goal, workers test it with real tools
inside the program's scope, risky actions wait for approval, and findings land in Findings with their requests and
responses. A hunt starts with the hosts the scans know, and the ones it finds are saved with theirs. It runs in its own
container and is off by default. It is a modified copy of
[ARTEX](https://github.com/BaaRai/ARTEX). Setup, models, access and backups: [docs/HUNT_ENGINE.md](docs/HUNT_ENGINE.md).

### Tasks

**Tasks** is one board for plain to-do tasks and hunting engagements. A task is a to-do: a title, status, priority, due date, tags, optional steps and notes. An engagement is a program you hunt: platform, program URL, and a methodology checklist it starts with. Both move through Not started, In progress, On hold and Done, keep a notes timeline and can link findings. Filter the board by type, platform or text. Agents read and update the same board with the MCP `tasks` tool (`kind=task|engagement`).

Every **New program** alert the program watch posts to Discord also adds an engagement card for that program: Not started, the methodology checklist, the program link, tags `new-program` and `bounty` or `vdp`, and High priority for a bounty program. A program that already has a card (same program URL) gets no second one. The card does not name which of your platform accounts can see the program. Set `PROGRAM_TASKS=off` (setting or env) to keep the alerts without the cards.

### Coverage Map

**Workspace → Coverage Map** lists every engagement as one compact row, like a database view:
each program you have a Tasks card for, and each program the agents recorded coverage on. A row
shows the platform, status, checklist progress, what the agents tested (done, open, blocked),
findings and the last activity. Search and filter by platform or status; the page refreshes
itself while it's open. Agents fill in the coverage through the MCP `coverage` tool: AutoAR hunt
mode, or any agent connected to the ASM MCP (OpenCode, Claude Code).

Open a row for its toggles:

- **Details**: platform, program link, status, priority, dates and the engagement id.
- **Checklist**: the card's steps with checkboxes (the methodology, yours, the agents'), a box to
  add a step, and every test the agents recorded, open work first. A blocked test shows the
  agent's reason: fix it (an account, a WAF allowance), press **Cleared it**, and it becomes
  *retry*, which agents pick up first in `coverage action=todo`.
- **Notes**: the card's timeline and a box to add a note.
- **Hosts**: each host with the classes tested on it, the hosts nobody tested yet, and a form to
  record a test you did by hand.
- **Findings**: the findings linked to the card.

Tests an agent recorded without a platform show on the program's row when only one platform has
that program. **Remove** (in Details) deletes the engagement: its Tasks card and the tests the
agents recorded on its program. Findings stay. A program the agents tested but that has no card yet
gets one the first time you add a step or a note. **Copy for an agent** copies a few lines to paste to an agent in another session: it reads
the engagement with `tasks action=get id=<engagement id>` (the card, its checklist and notes, the
coverage still open and the live hosts nobody tested), works the unticked steps, records each test
with `coverage action=record`, ticks steps with `tasks action=check`, adds the steps it plans with
`tasks action=add_step` and logs progress with `tasks action=note`. Before a program has a card,
`platform|program` (e.g. `h1|acme`) works as the id. Members use the page like admins, and also
read and record coverage through the MCP.

### Money Management

Money Management keeps financial tracking separate from security findings. It supports manual and synchronized accounts, crypto and stock holdings, stock P&L, bounty analytics, income and spending reports, statement imports, and currency conversion. Direct platform payouts remain in bounty analytics; owned-account transfers and dividends are excluded from the three-source cash-flow totals.

For networks where Binance or Bybit rejects the AutoAR host, `scripts/money_relay.py` can run on another trusted machine. It fetches exchange balances, deposit and withdrawal history (transfers between Bybit users included) and finished Bybit P2P orders locally, then uploads normalized records through the authenticated `money import_relay` MCP action. Supply the SSH target and dashboard URL at runtime; the relay does not create a local credential or financial-data file. P2P orders need the key's P2P read permission; without it the relay warns and imports the rest.

```bash
python3 scripts/money_relay.py --ssh <user@host> --url <https://dashboard>
```

### Recording proxy

An optional local HTTP(S) recording proxy captures every request/response of your own in-scope testing to the `captured_traffic` store, so each exchange can be listed, replayed, and attached to a finding as a replayable PoC. Listings redact headers and bodies (prefix+length), `reveal` is admin-only and audited, and attaching to a finding scrubs auth headers out of the evidence. It is off by default — enable it and install the operator-local MITM CA per [docs/RECORDING_PROXY.md](docs/RECORDING_PROXY.md).

## MCP Integration

AutoAR provides two MCP interfaces for different use cases.

### Read-only CLI server

`autoar mcp` starts a stdio JSON-RPC 2.0 server using protocol `2024-11-05`. It exposes six read-only tools for exploring existing results:

| Tool | Purpose |
| --- | --- |
| `list_scans` | Scans, active first: queued (waiting for a free scan slot, starts on its own), running, paused; then finished ones. Filter with `status` |
| `get_scan` | Read one scan |
| `list_scan_files` | List result files for a scan |
| `get_file_content` | Read a paginated text or JSON result file |
| `list_findings` | List parsed findings for a scan |
| `search_findings` | Search findings across scans |

Example client configuration:

```json
{
  "mcpServers": {
    "autoar": {
      "command": "autoar",
      "args": ["mcp"],
      "env": {
        "DB_TYPE": "postgresql",
        "DB_HOST": "postgresql://autoar:autoar@127.0.0.1:5432/bughunt?sslmode=disable"
      }
    }
  }
}
```

`DB_HOST` is the address of AutoAR's PostgreSQL. This one is the Docker Compose file's, seen from the same machine.

### Authenticated dashboard server

The API also exposes a JSON-RPC endpoint at `POST /mcp`. It uses a dedicated bearer token managed by an administrator. Capabilities are grouped into a small set of action-dispatched **umbrella tools** so the surface stays compact: an admin can drive the whole platform through it — findings, reports, programs (info/add/accounts/decisions/intel), assets, scope checks, CVE/PoC workflows, tasks and engagements, hunt coverage (incl. the coverage map, resolve/skip), the Monitor page (`monitor_targets` with `kind=subdomain|port|hunter|url|js`, plus the change feed), submissions, report templates, found secrets, platform accounts, program credentials, test accounts, blind XSS, Security Lab, Money Management, whitelisted scan launches, and an `admin` tool for database backups, the bounty digest, AI providers, runtime metrics and MCP token management. `scan_detail` returns the nuclei template a scan ran.

An admin can also issue **member tokens**. A member token lists and calls only the hunting and workflow tools (findings, scans, programs, CVEs, corpus incl. the search over all assets, coverage, monitor targets, tasks, notifications, Security Lab, and submissions with bounty amounts hidden): no settings, platform accounts, credentials, found secrets, money, the `admin` tool, report-template edits or task deletion. It never sees private scans or their findings, and its notification list leaves out money, credential and leaked key notices. It reads and controls (`scan_control`: cancel, pause, resume, edit) every shared scan.

An OpenCode/Claude Code skill that teaches an agent to drive this MCP ships in [`docs/skills/asm-platform/SKILL.md`](docs/skills/asm-platform/SKILL.md); drop it into your agent's skills directory (the dashboard's own AI agent reads skills from `/app/skills/<name>/SKILL.md`).

This interface deliberately has no shell tool and no report-submission tool. Intrusive options such as denial-of-service checks, arbitrary write tests, and server file-path inputs are not exposed.

AutoAR also includes an `mcp-discovery` scan module for identifying exposed MCP endpoints on authorized targets. It fingerprints common MCP paths and records advertised tools in structured scan results.

---

## Complete command reference

<details>
<summary><b>Open the CLI and dashboard command reference</b></summary>

`autoar --help` is the source of truth; everything listed here is a command the binary
actually registers. Features that are reachable only from the dashboard / REST API are
listed under [Dashboard & API-only features](#dashboard--api-only-features).

### Workflows (Start Here)

```
autoar domain run      -d <domain>           Full end-to-end workflow, in order: subdomains → CNAMEs →
                       [--skip-ffuf]         live hosts → tech → ports → URLs → client-side (JS) → DNS
                                             takeover → MCP discovery → AEM → WordPress confusion →
                                             dependency confusion → S3 → backup files → misconfig →
                                             reflection → GF patterns → nuclei → FFUF

autoar subdomain       -s <subdomain>        Focused deep-dive on a single subdomain: live check →
                       [--skip-ffuf]         CNAMEs → tech → ports → URLs → JS secrets → AEM → DNS →
                                             S3 → backup → MCP discovery → zerodays → WordPress
                                             confusion → dependency confusion → katana → Dalfox XSS

autoar recon run       -d <domain>           Unified recon only: subdomains → live hosts → tech → CNAMEs
```

### Reconnaissance

```
autoar recon subdomains -d <domain>          Enumerate subdomains (passive sources + Subfinder)
autoar recon livehosts  -d <domain>          Detect live hosts via httpx
autoar recon cnames     -d <domain>          Collect all CNAME records
autoar recon urls       -d <domain>          Collect URLs and JS files (Wayback, gau, katana)
autoar recon tech       -d <domain>          Detect web technologies
autoar recon ports      -d <domain>          Port scan with naabu

autoar github-wordlist  -o <org>             Build a fuzzing wordlist from a GitHub org's ignore files.
                                             Needs the GITHUB_TOKEN setting or env var. Writes
                                             <results>/github-<org>/wordlists/.
```

### Vulnerability Scanning

```
autoar vuln nuclei      -d <domain>          Run Nuclei templates on all live hosts
autoar vuln reflection  -d <domain>          Scan for XSS/injection reflection points (kxss)
autoar vuln dalfox      -d <domain>          Advanced XSS scanning with Dalfox
autoar vuln sqlmap      -d <domain>          SQL injection testing with SQLMap
autoar vuln gf          -d <domain>          Grep for interesting patterns (SQLi, SSTI, LFI, etc.)
autoar vuln misconfig   -d <domain>          Service misconfiguration checks (100+)

autoar firebase scan    -d <domain>          Fingerprint Firebase on live hosts and test Realtime DB /
                        -s <subdomain>       Firestore / Storage for unauthenticated exposure
                        [--live-hosts <f>]   Scan hosts from a file (one per line)
                        [-t <threads>]       Concurrency (default: 20)
                        [--aggressive]       Also run WRITE tests — authorized engagements only

autoar zerodays scan    -d <domain>          Smart CVE scanning based on detected tech
                        -s <subdomain>       Scan a specific subdomain
                        [-t <threads>]       Thread count (default: 50)
                        [--silent]           Output only vulnerable hosts

autoar backup           -d <domain>          Hunt for exposed backup files on a domain

autoar s3 scan          -b <bucket_name>     Scan a specific bucket for access
```

### DNS Takeover Detection

```
autoar dns takeover    -d <domain>           Comprehensive DNS takeover scan (all methods)
                       [-s <subdomain>]      Target a single subdomain directly (skips enumeration)
                       [--live-hosts <f>]    Path to a live-hosts file
autoar dns cnames      -d <domain>           CNAME takeover detection
autoar dns ns          -d <domain>           Nameserver takeover detection
autoar dns azure-aws   -d <domain>           Azure/AWS cloud service takeover
autoar dns dnsreaper   -d <domain>           DNSReaper-based detection (requires Docker)
autoar dns dangling-ip -d <domain>           Dangling IP detection
autoar dns cf1016      -d <domain>           Cloudflare 1016 Dangling DNS — auto-enumerates subdomains,
                                             then scans all for CF-1016 dangling records. Saves
                                             structured JSON findings + writes live status to DB.
                       [-s <subdomain>]      Scan a single subdomain directly
                       [-t <threads>]        Thread count (default: 100)
```

### Client-side Scanning (formerly "JavaScript scan")

Collects a target's JavaScript and runs the JS-secrets and client-side source/sink patterns over it
(DOM XSS sources/sinks/flows, open-redirect sinks, postMessage listeners, prototype pollution, eval,
credentials in storage). A root domain covers every subdomain; a host covers only that app.

```
POST /scan/clientside  {"domain": "example.com"}       every subdomain's JS   (old name: /scan/js)
POST /scan/clientside  {"domain": "app.example.com"}   that host's JS only
MCP  run_scan {type: "clientside", target: ...}  →  clientside_results {scan_id}
```

### CSP Gadget Chain

A read-only sweep for the preconditions of a stored one-click XSS chain that needs three things on
one page: Mermaid rendering user diagrams, a library that turns a clicked element's `data-*`
attributes into a script load (jquery-ujs `data-remote` / `data-url` / `data-type="script"`), and a
CSP that lets that script run. For each live host it reads the root page and a few same-host pages,
the CSP header and `<meta>`, and the first-party JavaScript; parses `script-src` (falling back to
`default-src`); flags wildcard and scheme sources, `unsafe-inline`, `unsafe-eval` and
`strict-dynamic`; and probes each JSONP gadget host a CSP allows once per run, with a harmless
callback name, to see whether it reflects it as JavaScript. The gadget list is curated from public
sources cited in `internal/scanner/cspgadget/gadgets.go`. Hosts are ranked top / high / medium / low.
The results are candidates to test by hand with your own test accounts, never findings, and
`import_scan_findings` skips them. Hosts marked out of scope, or in a paused program, are never requested.

```
POST /scan/csp-gadget  {"domain": "example.com"}   every live host of the domain
POST /scan/csp-gadget  {"all": true}               every live host of every program
MCP  run_scan {type: "csp_gadget", target: ...}  (or corpus=true)  →  scan_results {scan_id}
```

### Dashboard & API-only features

These exist and are maintained, but they are driven from the web dashboard and the REST
API (and `run_scan` over MCP) rather than from the CLI:

| Feature | Where it runs |
|---|---|
| **ASR** — high-depth recon modes | Dashboard scan type / `POST /scan/asr` |
| **FFUF fuzzing** | Dashboard scan type; also an automatic phase of `autoar domain run` |
| **GitHub secret scanning** (repo + org) | Dashboard scan type / `POST /scan/github` |
| **AEM discovery and scanning** | Phase of `autoar domain run` and `autoar subdomain`; dashboard scan type |
| **Dependency confusion** + WordPress variant | Phase of `autoar domain run` and `autoar subdomain`; dashboard scan type |
| **Misconfig service list / template update** | Dashboard Misconfigs page / REST API |
| **Keyhack** — API key validation templates | Dashboard / `GET /api/keyhack/*` |
| **S3 bucket permutation enumeration** | Phase of `autoar domain run` (the CLI exposes only `s3 scan` for one bucket) |
| **Monitors** — subdomain + URL change daemons | Dashboard Monitors page / REST API |
| **Platform scope fetching** | Dashboard Platforms page / REST API |
| **Results-directory cleanup** | Dashboard / `POST /scan/cleanup` |
| **JWT analysis** | Security Lab → JWT Analyzer |
| **Lite workflow** | Removed — use `autoar recon run` or `autoar domain run` |

### Mobile Application Analysis (APK Auditor)

The **APK Auditor** is a fully browser-based static analysis tool available at `/ui/apkauditor/`.

**Drag & Drop Analysis (no server required):**
- Drop any APK to instantly decompile DEX and run regex-based findings in the browser
- Parsed binary AndroidManifest (exported components, permissions, SDK, backup flags, deep links)
- Certificate analysis (debug keys, expired certs, weak algorithms)
- 38+ tracker & SDK detection from DEX strings
- Full in-browser file explorer (XML, JSON, images, .so files with hex view)
- Regex presets and bulk pattern scans for secrets/tokens across code and resources
- OWASP MASVS aligned reporting — one-click export

> **Want to MITM an app's HTTPS traffic?** The auditor is static-analysis only — kept deliberately lightweight (all in-browser, no heavy server-side Java toolchain). To prepare an APK for interception, patch it locally with [apk-mitm](https://github.com/niklashigi/apk-mitm) (`npx apk-mitm app.apk`), install the patched build on your test device, then drop it back into the auditor if you want to analyze it.

> **The APK Auditor never creates records in the main Scans dashboard** — it runs in its own context.

### Mobile Application Analysis (IPA Auditor)

The **IPA Auditor** is a browser-based iOS static analysis tool available at `/ui/ipaauditor/`.

**What it covers:**
- IPA parsing in-browser (no upload required for local analysis)
- Info.plist extraction, URL schemes, entitlement/permission indicators
- Mach-O binary string extraction with security pattern matching
- Findings tab generated from:
  - native iOS security rules (ATS, storage, crypto, webview/runtime checks)
  - regex preset secret scans
  - imported APX regex signatures from APK Auditor (200 patterns)
- Combined findings coverage is now 200+ regex signatures plus core iOS rules
- Explorer mode for source/resources with line-level finding navigation

> **Important:** Auditor findings are signatures for triage and manual validation, not guaranteed exploitability.

### Dependency Confusion

Dependency-confusion checks (npm/PyPI/RubyGems manifests pulled from live hosts) and the
WordPress plugin/theme variant run as phases inside `autoar domain run` and
`autoar subdomain`, and as scan types from the dashboard and REST API. They have no
standalone CLI command.

### Bug Bounty Platform Scope Fetching

Scope is fetched from the **dashboard (Platforms page)** and the REST API, which run the
fetch in a child process so a platform-side error can't take the server down. There is
no user-facing `autoar scope` command.

**Dashboard — Platforms page:**

The web dashboard includes a dedicated **Platforms** page (sidebar → Programs & Assets → Platforms) that:
- Shows color-coded cards for each platform with credential status
- Lets you paste credentials or relies on env vars (`H1_TOKEN`, `BUGCROWD_TOKEN`, `YWH_TOKEN`, `INTIGRITI_TOKEN`)
- Fetches all in-scope root domains with one click
- Provides per-domain **+ Add** (saves it as a root domain on the **Assets** page) and **> Scan** (opens new scan)
- **+ Add All** saves all domains in one bulk request
- **Copy List** copies to clipboard (works on both HTTP and HTTPS)

### Subdomain & URL Monitoring

The monitoring daemons use a dedicated `last_run_at` DB column, persist every detected
change to `monitor_changes` for history, and send webhook alerts automatically. Set
`MONITOR_WEBHOOK_URL` in your `.env` to any webhook endpoint (Discord webhook URLs work
out of the box).

Monitors are managed from the **dashboard (Monitors page)** and the REST API — adding,
starting and stopping targets goes through there, which is also what owns the daemons'
running state. There is no `autoar monitor` CLI command; the daemons start automatically
with `autoar api` for every target already marked running.

### Nuclei Template Watch (PDCP)

A daemon (started automatically in API mode when a PDCP key is configured) polls the
ProjectDiscovery Cloud Platform API every 30 minutes for **newly published nuclei templates**:

- **Alerts** to `MONITOR_WEBHOOK_URL` (Discord) with template name, severity, CVE IDs and a GitHub link.
- **Auto-runs** new templates against **all live hosts** in the DB (same engine as *Run Nuclei Template*).
  Runs appear on the Scans page as `nuclei-watch-<timestamp>`. Info-severity templates (panels,
  tech-detects) are **alert-only** and never auto-run.
- Watermark is persisted in the settings DB — restarts don't re-announce old templates. The first
  run baselines silently. Each batch is deduped by template ID (the API returns public + draft
  revisions) and capped at 10 templates staged/run per cycle.

```env
PDCP_API_KEY=...                          # required; same ProjectDiscovery key list as CHAOS_API_KEY
NUCLEI_TEMPLATE_WATCH_INTERVAL_MINUTES=30 # floor 5
NUCLEI_TEMPLATE_AUTORUN=off               # "off" = notify only, never auto-run
NUCLEI_TEMPLATE_WATCH=off                 # "off" = disable the watcher entirely
```

> The key can also be stored from the dashboard (Settings) — it's DB-backed and survives redeploys.

### Database & Results

```
autoar db backup                               Create a database backup
                       [--upload-r2]           Also upload the backup to Cloudflare R2
```

> Schedule this (cron / Dokploy schedule) on any deployment you care about — see
> [Backups & growth](#backups--growth-production). Domain/subdomain listing and
> deletion, and clearing the results directory, are available from the dashboard
> and the REST API rather than the CLI.

### Utilities

```
autoar check-tools         Verify all required tools are installed
autoar setup               Install all AutoAR dependencies
autoar completion <shell>  Generate a shell completion script
autoar help                Show help
```

### Server Mode

```
autoar api                 Start the REST API server + web dashboard
autoar mcp                 Start the MCP server (scan/finding exploration for AI assistants)
autoar catalog-sync        Run one program-catalog sync pass
                       [--source <name>]  Only this source: as93, sa, it, ywh, bc or h1
                       [--out <file>]  Write the JSON summary to a file instead of stdout
```

</details>

---

## AI-assisted security workflows

AutoAR's AI layer defaults to the **official [DeepSeek API](https://platform.deepseek.com)** (`deepseek-flash`). One provider is active at a time; OpenCode Zen, OpenCode Go, Command Code, OpenRouter, Z.ai (GLM) and Google Gemini are optional alternatives you can switch to from the dashboard. There is no silent fallback — requests go to the provider you picked, and only providers you list as fallbacks are tried after it (see **Fallback** below); every failure is reported.

### What the AI powers

| Feature | Where |
| ------- | ----- |
| Dashboard AI Agent with platform tools, per-user chats and chat export | AI Agent page |
| AI vulnerability reports for selected findings (one or many) | Scan detail → select rows → **AI report** |
| [Report of a finding](docs/REPORTS.md), written, checked and corrected until it is ready to submit | Finding → **Write report**, `POST /api/findings/:id/report`, MCP `write_finding_report` |
| Report endpoints for scan results | `POST /api/findings/report`, `/api/findings/report-batch` |
| Ranking of release/changelog pages to monitor | Monitor → **Suggest from domain** |

Scan evidence sent to the model is treated as untrusted (it comes from the target), and the prompts tell the model never to follow instructions inside it.

### Setting it up (dashboard — recommended)

1. Create a key at [platform.deepseek.com/api_keys](https://platform.deepseek.com/api_keys).
2. Open **Settings → AI Providers**, paste it into **DeepSeek (official)** and click **Save key**. The key is stored in the database (it survives redeploys) and is never sent back to the browser.
3. Click **Test connection** — it sends a one-word prompt and shows the model, latency and reply.
4. Optional: change the model (**Load models** lists what your key can use), or pick a different **Active provider**.

### Setting it up (env seed)

```env
AI_PROVIDER=deepseek        # deepseek | opencode | opencode-go | commandcode | openrouter | zai | gemini
AI_FALLBACK=                # optional, e.g. commandcode,opencode-go — tried in order when the active provider fails
DEEPSEEK_API_KEY=sk-...
DEEPSEEK_MODEL=             # optional; defaults to deepseek-flash
```

Env values are copied into the settings DB on first boot; after that the DB (i.e. the dashboard) is the source of truth.

| Provider (`AI_PROVIDER`) | Key | Model override | Default model |
| ------------------------ | --- | -------------- | ------------- |
| `deepseek` (default) | `DEEPSEEK_API_KEY` | `DEEPSEEK_MODEL` | `deepseek-flash` |
| `opencode` | `OPENCODE_API_KEY` | `OPENCODE_MODEL` | `deepseek-v4.1-flash-free` |
| `opencode-go` | `OPENCODE_GO_API_KEY` | `OPENCODE_GO_MODEL` | `subq-savant-1.4-free` |
| `commandcode` | `COMMANDCODE_API_KEY` | `COMMANDCODE_MODEL` | `recursive/flint-v1.1:free` |
| `openrouter` | `OPENROUTER_API_KEY` | `OPENROUTER_MODEL` | `z-ai/glm-5.3:free` |
| `zai` | `ZHIPU_API_KEY` | `ZAI_MODEL` | `glm-4.5-air` |
| `gemini` | `GEMINI_API_KEY` | `GEMINI_MODEL` | `gemini-2.5-flash` |
| `claudecode` (admin-only) | `CLAUDE_CODE_OAUTH_TOKEN` | `CLAUDE_CODE_MODEL` | the CLI's default |

**Claude Code.** The `claudecode` provider runs the `claude` CLI on the operator's own Claude plan, with the token `claude setup-token` prints (paste it in **Settings → AI Providers → Claude Code**). Because the plan is one person's, it serves only AI calls an admin started from the dashboard. Members, MCP clients and background jobs use the normal provider chain, and Claude Code is never the active provider or a fallback.

**Several keys per provider.** Add as many keys as you like to a provider in **Settings → AI Providers** (in an env seed: `COMMANDCODE_API_KEY=key1,key2`). AutoAR stays with one key until the provider refuses it (HTTP 401, 402, 403 or 429, or a message that the credit is used up), then sends the same call with the next key at once. The key that failed rests: 30 minutes without credit or when it is rejected, less for a rate limit. Hunts do the same. The page shows which key is in use and why another rests, and **Test** tries every key.

**Fallback.** By default a failed AI call (rejected key, quota, outage) is reported and nothing else is tried. To keep the AI features running when the active provider fails, list other providers in **Settings → AI Providers → Fallback providers** (`AI_FALLBACK`, comma-separated IDs). They are tried in that order, providers without a key are skipped, and the error of a call that fails everywhere names every provider's failure. OpenCode Zen's free models answer only inside the OpenCode app (HTTP 429 from other clients); use an OpenCode Go key or Command Code's `:free` models for free calls from AutoAR.

---

## Installation

<details>
<summary><b>Open Docker, Dokploy, manual-build, and Go-install instructions</b></summary>

### Option 1 — Docker (Primary & Recommended)

The easiest way to run AutoAR with all dependencies (Go, Nuclei, FFUF, APK Auditor tools, etc.) pre-installed. Requires [Docker](https://docs.docker.com/get-docker/) and [Docker Compose V2](https://docs.docker.com/compose/).

1. **Clone & Configure:**
   ```bash
   git clone https://github.com/h0tak88r/AutoAR.git && cd AutoAR
   cp env.example .env
   ```

2. **Set the login** in `.env`, the server does not start without one. API keys can wait: the dashboard has a page for them.
   ```env
   DASHBOARD_USER=admin
   DASHBOARD_PASSWORD=your_strong_password_here
   ```

3. **Launch** AutoAR and its PostgreSQL. AutoAR waits for the database and makes its tables:
   ```bash
   docker compose --profile localdb up -d --build
   ```

4. **Open** `http://localhost:8000/ui/` and sign in.

To use a PostgreSQL server of your own instead, set `DB_HOST` in `.env` to its address and leave out `--profile localdb`:

```env
DB_HOST=postgresql://username:password@host:5432/bughunt
```

### Option 1b — Dokploy (VPS deployment with Traefik)

AutoAR runs well on a single VPS managed by [Dokploy](https://dokploy.com): Dokploy builds the
`Dockerfile` from the public Git repository, and Traefik — Dokploy's
bundled reverse proxy — terminates TLS for your domain and routes to the `autoar-api` service.
PostgreSQL runs as a second Dokploy service with its own volume; no ports need to be published for
it (the app talks to it over the internal Docker network).

Setup outline:

1. Create a Dokploy **project** → application pointing at your repo's `master` and the `Dockerfile`.
2. Create a **PostgreSQL service** in the same project; set `DB_TYPE=postgresql` and
   `DB_HOST=postgresql://<user>:<pass>@<postgres-service>:5432/bughunt?sslmode=disable` in the
   application env. Schema init happens automatically on boot.
3. Attach your domain (e.g. `autoar.example.com`) — Traefik gets a Let's Encrypt cert and adds an
   HTTP→HTTPS redirect.
4. Set `DASHBOARD_USER` / `DASHBOARD_PASSWORD` / `AUTOAR_JWT_SECRET` in the app env — the server
   refuses to start with a public bind and no auth.

Production checklist (things to get right on a public VPS):

- **Don't publish the API port.** If the service publishes `8000` on the host, the dashboard is
  reachable over plain HTTP on the raw VPS IP, bypassing Traefik's TLS. Let Traefik reach the
  service over the internal network instead.
- **Persist results.** Mount a volume at `/app/new-results` (or a host bind) if you want scan
  output files and rescan template files to survive redeploys. Without a volume, container
  rebuilds wipe local files — R2 uploads and DB rows survive either way.
- **Back up the database.** Dokploy's volume backups are opt-in. Either enable them for the
  Postgres volume or schedule `autoar db backup --upload-r2` (uploads a DB dump to your R2 bucket).
  Do one of these — Postgres holds all scans, subdomains, settings and monitor history.
- **Set `POSTGRES_PASSWORD`** (don't rely on defaults) and keep the Postgres port unpublished.
- **Add resource limits** (`deploy.resources.limits`) — nuclei/ffuf bursts can otherwise starve
  other stacks on the box.



### Option 2 — Manual Build

```bash
git clone https://github.com/h0tak88r/AutoAR.git
cd AutoAR

# Install Go dependencies
go mod tidy

# Build the binary
go build -tags netgo -o autoar ./cmd/autoar/

# Verify it works
./autoar help
```

It needs a PostgreSQL database. With Docker you can take the Compose file's: `cp env.example .env`, then
`docker compose --profile localdb up -d --wait postgres`. Set the login in `.env` as above, and:

```env
DB_HOST=postgresql://autoar:autoar@127.0.0.1:5432/bughunt?sslmode=disable
AUTOAR_RESULTS_DIR=./new-results
```

`./autoar api` starts the API and the dashboard.

</details>

---

## Configuration

<details>
<summary><b>Open environment, provider, storage, and dashboard configuration</b></summary>

> **Dashboard-first (recommended).** Most settings below can be set from the web dashboard
> **Settings** page instead of `.env` — platform accounts, subfinder/recon provider keys, the
> monitor webhook, Cloudflare R2 storage, AI keys/models, and scan timeouts. Anything set there is
> **stored in the database and survives redeploys**, so the matching environment variables become
> optional. On boot AutoAR seeds any env-only value into the DB once (so you can then drop it from
> your deployment) and the DB value wins thereafter. Truly required in `.env`: the database
> connection (`DB_TYPE`/`DB_HOST`), server bind (`API_HOST`/`API_PORT`), dashboard login
> (`DASHBOARD_USER`/`DASHBOARD_PASSWORD`, `AUTOAR_JWT_SECRET`), and runtime paths — these bootstrap
> the app before the DB exists. See [Dashboard Settings](#dashboard-settings) below.

Copy `env.example` to `.env` and fill in your values (or configure via the dashboard):

```bash
cp env.example .env
```

### Core Config

```env
# Server mode (the API server also serves the web dashboard)
AUTOAR_MODE=api

# Results storage directory
AUTOAR_RESULTS_DIR=./new-results

# PostgreSQL database
DB_TYPE=postgresql
DB_HOST=postgresql://autoar:autoar@postgres:5432/bughunt?sslmode=disable
```

### Monitor Webhook (Optional)

The monitoring daemon posts change alerts to a webhook of your choice. Leave it unset to disable notifications.

```env
# Any webhook endpoint — Discord webhook URLs work out of the box (payload is {"content": "..."})
MONITOR_WEBHOOK_URL=https://discord.com/api/webhooks/...
```

> Or set it in **Settings → Notifications** — it's stored in the DB and survives redeploys, so the env var isn't required.

### Cloudflare R2 Storage (Highly Recommended)

AutoAR automatically uploads every non-empty result file to R2 and prints a public URL in the scan output. AI assistants can see and share these links directly.

```env
USE_R2_STORAGE=true
R2_BUCKET_NAME=autoar
R2_ACCOUNT_ID=your_cloudflare_account_id
R2_ACCESS_KEY_ID=your_r2_access_key_id
R2_SECRET_KEY=your_r2_secret_key
R2_PUBLIC_URL=https://pub-xxxx.r2.dev   # Your bucket's public URL
```

Creating R2 Credentials:

1. Cloudflare dashboard → R2 → Create Bucket
2. Account Settings → API Tokens → Create R2 Token (read+write)
3. Enable public access: Bucket Settings → Public Access → Allow

> Or configure all of the above in **Settings → System → Cloudflare R2** — the fields are DB-backed
> (survive redeploys) and applied live on save, so you can switch buckets or rotate keys without a
> redeploy and without setting any `R2_*` env vars.

### API Keys for Maximum Subdomain Coverage

All keys are optional but recommended. AutoAR uses whichever are provided.

> Prefer the dashboard: **Settings → Platforms & Keys** manages the recon/subfinder provider keys
> (multiple keys per provider, add without replacing via the `+` action) and the bug-bounty platform
> accounts (multiple accounts per platform, each with **Test / Edit / enable / delete**). Everything
> is DB-backed and survives redeploys — a stored value overrides the env of the same name. The env
> vars below are just an alternative / initial seed.

```env
# Subdomain enumeration sources
GITHUB_TOKEN=...
SECURITYTRAILS_API_KEY=...
SHODAN_API_KEY=...
VIRUSTOTAL_API_KEY=...
CERTSPOTTER_API_KEY=...
CHAOS_API_KEY=key1,key2,...               # ProjectDiscovery keys (Chaos + PDCP are one list): requests rotate, a 401/403/429 key fails over
FOFA_EMAIL=...
FOFA_KEY=...
URLSCAN_API_KEY=...
BEVIGIL_API_KEY=...
WHOISXMLAPI_API_KEY=...
ZOOMEYEAPI_API_KEY=...
QUAKE_API_KEY=...
FULLHUNT_API_KEY=...
INTELX_API_KEY=...        # free accounts only work on the free instance
# INTELX_HOST=            # paid IntelX instance; blank = free.intelx.io

# Bug bounty platforms (Programs page + Platforms page)
H1_USERNAME=...          # HackerOne
H1_TOKEN=...             # HackerOne API token
BUGCROWD_TOKEN=...       # Bugcrowd _crowdcontrol_session_key cookie
INTIGRITI_TOKEN=...      # Intigriti researcher API token (INTIGRITI_API_KEY also accepted)
YWH_TOKEN=...            # YesWeHack JWT

# AI analysis — only ONE key is needed
#  Recommended (free): OpenCode Zen (no credit card required)
#    Sign up at https://opencode.ai/zen · uses deepseek-v4.1-flash-free automatically
DEEPSEEK_API_KEY=sk-...   # Default AI provider (official DeepSeek API); or set it in Settings ▸ AI Providers
# OPENCODE_MODEL=         # Optional override; see https://opencode.ai/zen/v1/models

# Optional: OpenRouter for premium / alternative models
OPENROUTER_API_KEY=...
# OPENROUTER_MODEL=        # Optional override; defaults to z-ai/glm-5.3:free

# Optional fallback: direct Gemini API
GEMINI_API_KEY=...
```

### Scan Tuning

Rates and thread counts are options of each scan. Timeouts of the scan phases:

```env
# Seconds, 0 = no timeout
AUTOAR_TIMEOUT_MISCONFIG=1800
AUTOAR_TIMEOUT_NUCLEI=0
```

> Per-phase scan timeouts are also editable in **Settings → Scan Timeouts** (DB-backed as
> `timeout_<phase>`; the DB value wins over `AUTOAR_TIMEOUT_<PHASE>`).

**Restarts and deploys don't lose scans.** When AutoAR restarts, scans with a checkpoint
(domain and subdomain workflows, global nuclei and php2shell sweeps) continue where they
stopped. Every other scan that was running or waiting for a slot starts again from the
beginning, with the same scan id, settings and owner; queued ones go back in the queue.
AutoAR saves how each scan was launched so it can do this. A scan stays failed only when
someone had paused or was stopping it, or when its settings weren't saved (scans started
before v5.57.0 restart with default options when the target was their only setting). The
Discord monitor channel lists what was resumed, restarted, or left failed.

**Parallel scans.** Settings ▸ Scans & Timeouts ▸ **Parallel scans** sets how many scans run at
once (1–50, default 8); the rest wait in the queue and start in order as slots free up. A
change applies at once without a restart: raising it starts queued scans now, lowering it
lets the running ones finish. It is stored as `AUTOAR_MAX_CONCURRENT_SCANS` (also settable
with the MCP `settings` tool). `AUTOAR_SMALL_VPS` no longer lowers it.

**What fills the Assets page.** The scans, the hunts, the JS monitor and the captured traffic. A
worker in the background collects the endpoints and script files they found, within a minute or
two after a scan has ended, so no scan waits for it. After an update it first goes through what is
on disk already, which takes some minutes, and goes on where it was after a restart. Numbers, ids
and long names in a path are folded (`/orders/{id}/items`), and the values of parameters are never
kept. The probes keep the address of every host they meet. For live hosts without one, AutoAR asks
public DNS resolvers, never the target: at most 100 names a second, the newest hosts first, and a
name without an address again after 30 days. `ASSET_ADDRESSES=off` (setting or env) pauses these
questions, and without it they go on where they were.

<a id="dashboard-settings"></a>
### Dashboard Settings

The web dashboard **Settings** page is the primary way to configure a running instance. Every value
here is written to the database (so it survives container/Dokploy redeploys that reset `.env`); the
matching env var becomes an optional seed. Tabs:

| Tab | What you manage |
| --- | --- |
| **Platforms & Keys** | Bug-bounty accounts — multiple per platform (HackerOne, Bugcrowd, Intigriti, YesWeHack), each with **Test / Edit / enable / delete** (editing keeps a stored secret when the field is left blank). External aggregator keys (Shodan, Chaos) and the **Subfinder provider keys** (multi-key, `+` to append without replacing). |
| **AI Providers** | OpenRouter / OpenCode / Gemini keys and the two model overrides — masked, blank keeps the saved value. |
| **Scan Timeouts** | Per-phase timeouts (nuclei, misconfig, katana, xss, …). |
| **Notifications** | Monitor webhook URL (Discord-compatible). |
| **System** | **Cloudflare R2 storage** (account ID, keys, bucket, public URL, enable toggle — applied live on save), plus system status and API endpoints. |

Secrets are never returned by the API — inputs render masked and show a "set / not set" badge; submit
a blank field to keep the stored value or a new value to overwrite.

</details>

---

## Quick start with Docker

```bash
# 1. Setup
git clone https://github.com/h0tak88r/AutoAR.git && cd AutoAR
cp env.example .env
# Edit .env: set DASHBOARD_USER and DASHBOARD_PASSWORD

# 2. Start the stack (API + Dashboard + Postgres)
docker compose --profile localdb up -d --build

# 3. Run a scan via Docker
docker compose exec autoar-api autoar domain run -d example.com

# 4. Access the Dashboard
# Open http://localhost:8000/ui/ in your browser
```

---

## Results Directory Structure

All scan results are saved to `./new-results/` and automatically uploaded to R2 if configured:

```
new-results/
├── <domain>/
│   ├── subs/
│   │   ├── subdomains.txt          All discovered subdomains
│   │   └── live-subs.txt           Alive hosts
│   ├── ports/
│   │   └── port-scan.txt           Open ports per host
│   ├── nuclei/
│   │   └── nuclei-results.txt      Vulnerability findings
│   ├── js/
│   │   └── js-endpoints.txt        Extracted JS endpoints & secrets
│   ├── urls/
│   │   └── all-urls.txt            Collected URLs
│   ├── misconfig/
│   │   └── misconfig-scan-results.txt
│   ├── backup/
│   │   └── backup-files.txt        Discovered backup files
│   └── wp-confusion/               WordPress confusion results
├── s3/<domain>/                    S3 bucket scan results
└── github/<owner>/                 GitHub scan results
```

When **R2 is enabled**, each file is uploaded immediately after writing and the URL is printed:

```
 R2 Result: new-results/example.com/subs/subdomains.txt
   URL: https://pub-xxxx.r2.dev/new-results/example.com/subs/subdomains.txt
```

---

## AI assistant integration

MCP-compatible AI assistants can control the authorized reconnaissance pipeline through natural language:

> *"Scan all subdomains of example.com and check for DNS takeovers"*
> *"Run a full domain scan on target.com and share me the results"*
> *"Check if api.example.com has any JavaScript secrets"*

The AI automatically calls the right AutoAR commands, waits for results, and shares R2 links directly in your chat.

The integration runs over AutoAR's MCP server — start it with `autoar mcp` (see
[Server Mode](#server-mode)) and point your assistant at it.

---

## Docker and Compose deep dive

<details>
<summary><b>Open architecture, profiles, volumes, and container configuration</b></summary>

### Architecture and internal structure

AutoAR follows a strictly decoupled, package-based architecture designed for enterprise scaling and clean dependency management:

- **`cmd/autoar/`**: The main entry point. All binaries and commands start here.
- **`internal/api/`**: The core backend source of truth. Manages all scan states (`ActiveScans`), database operations, REST endpoints, and orchestration. The web dashboard UI is served from here.
- **`internal/cmd/`**: The Cobra command layer — every `autoar` CLI subcommand is registered here.
- **`internal/utils/`**: Centralized, shared logic (binary paths, helper functions, logging, env loading). This acts as the foundational layer to strictly prevent circular imports between packages.

---

The repository includes a multi-stage **Dockerfile** and a **docker-compose.yml** that manages the API server (which also serves the Dashboard UI) and an optional PostgreSQL container.

### Environment Variables in Docker

Docker services automatically load variables from the `.env` file in the root directory.

| Variable | Recommended for Docker |
| -------- | ---------------------- |
| `AUTOAR_RESULTS_DIR` | `/app/new-results` (mounted as volume) |
| `DB_TYPE` | `postgresql` |
| `DB_HOST` | `postgresql://autoar:autoar@postgres:5432/bughunt?sslmode=disable` |

### PostgreSQL Integration

AutoAR's Docker stack includes a PostgreSQL container (profile `localdb`), so you need no server of your own.

1. **Persistence:** Data is stored in the `autoar-pgdata` Docker volume.
2. **Access:** You can access the DB via `docker exec -it autoar-postgres psql -U autoar -d bughunt`.
3. **Migration:** No manual migration needed; AutoAR handles schema initialization on startup.

### Service Profiles

| Service / Profile | Services Started | Use Case |
| ----------------- | ---------------- | -------- |
| `autoar-api` (no profile) | `autoar-api` | API server + dashboard (uses an external/remote DB) |
| `localdb` | `postgres` | Start the bundled PostgreSQL container |
| `hunt` | `hunt` | Start the [hunt engine](docs/HUNT_ENGINE.md); needs its own database and settings first |
| `ghidra`, `jepa` | `ghidra`, `jepa` | [Optional parts](docs/HUNT_ENGINE.md#ghidra-and-the-world-model) of the hunt engine |

**Example:**
```bash
# Run the API + dashboard together with a local PostgreSQL container
docker compose --profile localdb up -d
```

### Path Mapping & Volumes

`docker-compose.yml` mounts into the `autoar-api` container:
- the `results-data` Docker volume at `/app/new-results` (scan outputs)
- `./regexes` at `/app/regexes`, read-only
- the Docker socket, which the dnsreaper scanner needs

The Nuclei templates and wordlists are part of the image.

### Typical `.env` for Docker Full Stack

```env
AUTOAR_MODE=api
AUTOAR_RESULTS_DIR=/app/new-results
DB_TYPE=postgresql
DB_HOST=postgresql://autoar:autoar@postgres:5432/bughunt?sslmode=disable
USE_R2_STORAGE=true
DEEPSEEK_API_KEY=sk-...   # or pick another provider in Settings ▸ AI Providers
```

</details>

---

## Database

<details>
<summary><b>Open PostgreSQL and backup guidance</b></summary>

AutoAR keeps its data in a PostgreSQL database and makes its tables on the first start:

```env
DB_TYPE=postgresql
DB_HOST=postgresql://username:password@host:5432/bughunt
```

The Docker Compose file has one (`--profile localdb`), see [Installation](#installation).

### Using Supabase (Free Cloud Postgres)

1. Create a project at [supabase.com](https://supabase.com)
2. Get connection URI from Settings → Database
3. Use the pooled connection string:
  ```env
   DB_HOST=postgresql://postgres.xxx:password@aws-eu.pooler.supabase.com:6543/postgres?sslmode=require
  ```

### Backups & growth (production)

- **Backups:** `autoar db backup --upload-r2` creates a DB dump and (optionally) uploads it to your
  R2 bucket. Schedule it (cron / Dokploy schedule) on any deployment you care about — scan history,
  subdomains, settings and monitor state all live in the DB. With `AUTOAR_HUNT_PG_DSN` set, the hunt
  engine's database is backed up in the same job as its own file; stop the engine and restore it with
  `autoar db restore --key autoar-hunt-db/<name>/<time>.dump --yes --force`.
- **Growth:** `subdomains`, `scan_artifacts` and `monitor_changes` grow without bound by design.
  On long-running instances, prune old rows periodically (e.g. delete scans older than N months and
  run `VACUUM`/`pg_repack` on Postgres) — 800k+ subdomain rows are normal for active targets.

</details>

---

## Troubleshooting

<details>
<summary><b>Open common setup and runtime fixes</b></summary>

### No terminal logs?

The API server logs to `api.log` by default. To see live output:

```bash
tail -f api.log
# or set LOG_LEVEL=debug in your .env
```

### Missing Tools?

Run the built-in check:

```bash
./autoar check-tools
./autoar setup    # Auto-install missing dependencies
```

### BuildError: `pcap.h: No such file or directory`

Install `libpcap-dev`:

```bash
sudo apt-get install -y libpcap-dev   # Debian/Ubuntu
sudo yum install -y libpcap-devel     # RHEL/CentOS
brew install libpcap                  # macOS
```

### R2 Uploads Not Working?

1. Verify `USE_R2_STORAGE=true` in `.env`
2. Check `R2_BUCKET_NAME`, `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_KEY` are all set
3. Ensure your bucket has **public access enabled** in Cloudflare R2 settings
4. Check the bucket allows the access key's permissions (object read/write)

### Database Connection Refused

Ensure:

- The DB_HOST URL is correct and the server is running
- Network allows connections (firewall rules, VPN)
- For Supabase: use the **pooler** (port 6543) not the direct port (5432)

### Program/Scope Fetches Fail with 401

The Programs page refresh logs `[PROGRAMS] Intigriti fetch failed: ... (401)` (or similar for other
platforms) when a stored platform token expired or was rotated. Fix it in **Settings → Platforms &
Keys** — edit the account, paste the fresh token, and use **Test** to verify. Stale-token failures
don't clear existing cached programs (last-known-good scope is preserved).

### Scan Results Missing After a Redeploy

Scan output files live under `/app/new-results` inside the container. If no volume is mounted
there, a container rebuild wipes them (DB records and R2 uploads survive). Mount a volume at
`/app/new-results` to keep files across redeploys — see the Dokploy checklist above.

</details>

---

## GitHub releases

The application version is defined in [internal/version/version.go](internal/version/version.go) without a `v` prefix. To publish a release:

1. Update `const Version` and commit the change.
2. Run `./scripts/tag-release.sh vX.Y.Z` from the repository root.

The script pushes the current branch and an annotated tag. The [release workflow](.github/workflows/release.yml) builds Linux binaries, attaches archives, generates release notes, and publishes `ghcr.io/<owner>/autoar` and `ghcr.io/<owner>/autoar-hunt` for the tag.

To rebuild the image for an existing tag after a failed Docker job, run the **Release** workflow manually with that tag. This does not move the tag or recreate the GitHub release.

---

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Commit your changes: `git commit -m 'feat: add my feature'`
4. Push and open a Pull Request

---

## Legal Disclaimer

AutoAR is intended for **authorized security testing only**. Only use it on targets where you have explicit written permission, or on bug bounty programs where the target is in-scope. Unauthorized scanning of systems you do not own is illegal.

The authors of AutoAR assume no liability for misuse of this tool.

---

## License

GNU Affero General Public License v3.0 (AGPL-3.0) — see [LICENSE](LICENSE). The hunt engine in `artex/` is a
modified copy of ARTEX, also AGPL-3.0; [NOTICE.md](NOTICE.md) lists the copyright holders. Releases up to v6.2.1 were
published under the MIT license and stay available under it.

---



[GitHub repository](https://github.com/h0tak88r/AutoAR)

