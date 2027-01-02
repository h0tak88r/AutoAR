# AutoAR — Automated Attack & Reconnaissance Platform

**Reconnaissance, vulnerability scanning, findings, and reporting for authorized security testing.**

[![Release](https://img.shields.io/github/v/release/h0tak88r/AutoAR?label=version)](https://github.com/h0tak88r/AutoAR/releases/latest)
[![Go](https://img.shields.io/github/go-mod/go-version/h0tak88r/AutoAR?logo=go&logoColor=white)](https://golang.org/)
[![License](https://img.shields.io/badge/license-AGPL--3.0-green)](LICENSE)
[![Last commit](https://img.shields.io/github/last-commit/h0tak88r/AutoAR)](https://github.com/h0tak88r/AutoAR/commits/master)
[![Stars](https://img.shields.io/github/stars/h0tak88r/AutoAR?style=social)](https://github.com/h0tak88r/AutoAR/stargazers)

AutoAR is a Go platform for bug bounty hunters and penetration testers. It connects reconnaissance, vulnerability scanning, asset inventory, findings, report drafting, and result storage in one CLI and web dashboard. With its optional hunt engine, AI agents hunt on a program by themselves, inside its scope.

The pipeline covers subdomain enumeration, live-host detection, DNS takeover checks, nuclei scanning, JavaScript analysis, GitHub exposure, mobile application analysis, and continuous monitoring.

AutoAR keeps its data, the result files of the scans included, in PostgreSQL; the Docker Compose file brings one. Cloudflare R2 is optional and takes only the database backups. The dashboard uses native Go JWT authentication, Supabase is not required. See [Dashboard authentication](docs/DASHBOARD_AUTH.md).

![AutoAR overview dashboard with attack-surface metrics and AI usage tracking](image.png)

## New in 7.37.3

- **Found keys are masked everywhere:** the results of the Docker and GitHub scans kept each key whole in a second field. New results do not have it, and AutoAR removes it once from everything stored: result files, findings and their reports. Backups made before still have it.
- **Docker Exposure:** a Docker profile that links to its own GitHub account no longer makes its images those of `github.com`.

## New in 7.37.2

- **Docker Exposure and scan nodes:** images are read on this server, which has the memory for it, and requests to a target's hosts go out through a scan node. Before, TruffleHog ran on the nodes beside nuclei and used up the memory of small ones, which ended both; and a scan of all programs sent its requests from this server.
- **One finding per key:** it lists the other files and layers with the same key. A key in a library's own files is not a finding, even when it works: `ethers` and others ship public ones.

## New in 7.37.1

- **Docker Exposure misses fewer images:** in a scan of every program, a company that only has country domains (`example.bg`, `example.ro`) is recognised by each of them, and a search that Docker Hub cuts short keeps the results it gave.

## New in 7.37.0

- **Docker exposure over all programs, as one scan:** tick **Every in-scope domain of every program** in **New scan ▸ Docker Exposure**, for all platforms or one. It is one scan like the global nuclei sweep: it says how many domains are done, can pause, and goes on after a restart. It asks the registries once for a company's name, however many country domains its program lists, and only requests hosts that are in scope.
- **Far fewer wrong findings from Docker Exposure**, for one domain too: a key is a finding only when its provider confirms it; the others are in the scan's file of unconfirmed keys. Checksums, test keys and examples in the files of installed packages are left out. Somebody else's repository that only mentions the domain no longer counts as the company's. Risky build steps are in a file to look through.
- **Open registries and Docker APIs** that the scan finds now reach Findings. They only were on the scan's page before.
- **Over MCP:** `bulk_scan` (or `run_scan type=docker corpus=true`) starts that one scan. It used to start one per domain, stopped at 100 a call, started the same ones again on the next call and saw only the first 500 scope entries of a platform.
- **Keys found in images** name the company's domain as their host, not `hub.docker.com`.

## New in 7.36.2

- **News of reports only for admins:** a new state, severity, bounty or comment on a report shows on the bell of admins, whoever sent the report. Members keep the rest of their bell. The usernames on the platforms in **Settings ▸ Users** are gone, because only this used them.

## New in 7.36.0

- **Ai-Review before Discord:** AutoAR's AI looks at a nuclei hit before its message goes out. Live alerts, the summary of a scan and a finding sent to Discord say `Ai-Review: valid`, `DP` (not the bug) or `Not-Sure`. AutoAR also asks the host without the payload, and the AI compares both answers.
- **Live check of hits:** with **AutoAi ▸ Quick runs ▸ Nuclei hits** (off at first) a run of at most an hour tests a high or critical hit, and its result is a comment on the finding.
- **Only one AI provider:** **Use only …** in **Settings ▸ AI Providers** (off at first) sends every AI call to the active provider, those of AutoAi runs and of admins too: no fallback and no Claude plan. The keys stay saved.
- **CVE-2026-162896** runs in a stricter version of AutoAR's own, because the published template matches sites without OAuth2 Proxy.
- **No very low findings in a Bug hunt:** every AutoAi run is a Bug hunt unless a person picks Pentest. XS-Leaks, timing oracles, missing headers and the like are refused when they are recorded, and the same flaw on another route joins the first finding. Runs that exist keep their mode.

## New in 7.35.0

- **The bell, for each person:** news of a report shows only to the people on it: whoever sent it and the collaborators. AutoAR compares the usernames on the report with the AutoAR username and with the names that an admin enters in **Settings ▸ Users ▸ Edit**. Reports read with an account that is nobody's go to the admins.
- What you have read stays unread for the others. An MCP member token that has the name of a user reads the bell of that user.
- **Settings ▸ Notifications** says now that its switches are for Discord and do not change the bell.

## New in 7.34.0

- **Disclosed reports:** AutoAR tells you on the bell and on Discord when a report of one of your private HackerOne programs is disclosed. In **Settings ▸ Scans & Timeouts ▸ Disclosed reports** you can watch the programs you reported to as well, or every program. The first look tells nothing old.
- **Over MCP:** `programs action=disclosures` gives the last ones, or those of one program with `handle`.
- **The check for duplicates sees disclosed reports again:** it asked HackerOne with a search word that finds nothing any more, so no report was ever compared with a disclosed one, and hunts did not see them either. It also reads past the first 50 now and asks with each of your accounts.

## New in 7.33.0

- **Two modes for a run:** **Bug hunt**, the new default, spends no time on what can only end in a low and records none. **Pentest** tests and records everything. Choose it in New AutoAi run, or change it on the tab Overview while the run goes on. Runs that exist stay in Pentest.
- **A run on some assets only:** untick the others and the run covers just the ticked ones.
- **No accounts:** a switch for programs that allow none. The run tests what works without signing in and never asks you for an account.
- **Clear names:** an **AutoAi run** is AutoAR's own agents on a target, a **quick run** is one on a new address, and the **AutoAR Agent** is the chat that checks reports and findings. Your agent can choose the mode and the targets over MCP.
- **Change an answer:** an admin can correct what somebody answered to a blocker, or open the blocker again. A need that you answered once does not come back from another check.
- **Fewer requests that lead nowhere:** nobody asks you to open a name of the program that has no DNS entry or only a private address, and the waiting request of a finished check closes.
- **The lent browser:** pages with an SVG drawing no longer break it, a CAPTCHA that waits shows a notification of your computer, and a check that a bot protection stopped is tried there before it counts as blocked.
- **Hidden virtual hosts** can be tested: a request to a host in scope may carry any internal or unowned `Host` name.
- **False positives of a scan as a group:** one label over MCP takes all hits of one template on one host, and after five of them the next hits are rejected by themselves.
- **To do once:** download the extension again (1.3.1) and reload it in Chrome, which asks for notifications.

## New in 7.32.0

- **A lent Chrome works by itself:** the agents of a hunt open their tabs in a window of their own with a tab group that has the hunt's name, follow the tabs that a page opens, and can go on in a tab that you have open on a host in scope. They never close yours.
- **Sign-in pages with a password manager:** Chrome kept the hunt away from every page with a frame of another extension. AutoAR Browser Link now empties those frames in the hunt's tabs.
- **Fewer questions about the browser:** a Cloudflare check that passes by itself is no question any more, and a computer that sleeps is not taken for a browser that you switched off. When a check needs you, **Show** in the popup opens its tab.
- **To do once:** download the extension again (1.3.0) from the hunt's page, reload it in Chrome, then switch **Let the hunt use this browser** off and on. Chrome asks for all sites.

## New in 7.31.0

- **Quick hunts are full hunts:** a quick hunt ended with its first bug. It now covers all of the new address, for a wildcard every live host under it, and goes on after each finding. Only that address is on its list of what to test; the program's other hosts stay reachable for an API or a sign-in that it uses, and nothing opens that was closed before. One that has nothing more to try and waits for you gives its place to the next.

## New in 7.30.3

- **One flaw on many routes is one finding:** a hunt recorded the same flaw again for every route behind it, so one weak decryption helper could fill the Findings page. The next route now joins the first finding, which lists it under "Also on" and keeps its proof. A worse impact, another host, and bugs that belong to one route, such as IDOR, XSS and injections, stay findings of their own.

## New in 7.30.2

- **No approvals for hosts inside a payload:** a hunt asked to open the host `x` because a test value such as `https://x'or'1'='1.example.com` stood in the body of a raw request. It now asks only for hosts that a request connects to or that can route it. What is checked when the request is sent is the same as before.
- **Allow on a name without an address** closes the request and says why, instead of failing again and again.

## New in 7.30.1

- **A CAPTCHA solved for a hunt's workers:** a worker that meets a CAPTCHA on a page in scope asks for the token with the new `captcha_solve` tool. AutoAR solves it with the solver set in Settings (2captcha, anti-captcha or capsolver) and the key stays there. Sensors that keep their own challenge in the browser, such as PerimeterX, are not solved this way.

## New in 7.30

- **Lend a hunt your Chrome:** one switch in the browser extension, and the hunt's agents open tabs of their own in a Chrome profile that you made for testing. A CAPTCHA there waits for you.
- **Your agent links the browser itself:** once you allow it in the extension, it connects the browser, records a tab and keeps a site signed in without you.
- **Your agent stays with a hunt:** over MCP it hears at once when the hunt needs a decision, and settles it.

All versions with their changes are on the [releases page](https://github.com/h0tak88r/AutoAR/releases).

## How AutoAR works

AutoAR is one Go program with a PostgreSQL database. It serves the dashboard and the API, runs the scans and watches your programs. A second, optional container runs hunts with AI agents.

### The big picture

```mermaid
flowchart LR
  you["You<br/>dashboard in the browser"]
  mcp["Your AI assistant<br/>over MCP"]
  cli["Command line<br/>autoar ..."]

  subgraph app["AutoAR (port 8000)"]
    http["Dashboard, API<br/>and MCP server"]
    agent["AutoAR Agent"]
    jobs["Scans, monitors<br/>and schedulers"]
  end

  subgraph optional["Hunt engine (optional)"]
    hunt["AI agents, recording proxy<br/>and scope guard"]
  end

  db[("PostgreSQL<br/>assets, findings, results")]
  hdb[("PostgreSQL<br/>hunts")]
  targets["Targets"]
  platforms["Bug bounty platforms"]
  ai["AI providers"]
  discord["Discord"]
  r2[("Private R2 bucket<br/>optional backups")]

  you --> http
  mcp --> http
  cli --> db
  cli --> targets
  http --> agent
  http --> jobs
  http -->|"signed requests"| hunt
  hunt -->|"asks for AI models"| http
  http --> db
  http --> ai
  jobs --> db
  jobs --> targets
  jobs --> platforms
  jobs --> discord
  jobs -->|"daily dump"| r2
  hunt --> hdb
  hunt --> targets
```

- The browser never talks to the hunt engine directly: its pages come through AutoAR, behind the same login.
- By default the hunt engine asks AutoAR for its AI models, so the provider keys stay in AutoAR.
- The command line is the same program. It runs scans and reads the database without the API in between.
- A hunt is held to the scope of its program. A scan you start yourself goes to the target you give it.

### One scan, from start to finding

```mermaid
flowchart TD
  ui["Dashboard or API"] --> check["Check the request<br/>and give it a scan ID"]
  mcp["MCP: run_scan"] --> check
  auto["Schedulers: new scope,<br/>new nuclei templates"] --> slot
  check --> slot{"Scan slot free?<br/>default 8"}
  slot -->|"no"| queue["Queued"]
  queue --> run
  slot -->|"yes"| run["Running"]
  run -->|"nuclei hits, live"| rows[("Result rows")]
  run -->|"result files"| files[("Files on disk<br/>and in PostgreSQL")]
  files -->|"read into rows"| rows
  rows --> page["Scan page<br/>results, progress, log"]
  run --> done["Finished"]
  done -->|"completed or timed out,<br/>checked every minute"| import["Import vulnerability hits<br/>without duplicates"]
  import --> findings["Findings<br/>as Pending"]
  done --> discord["Discord"]
  import -->|"new, medium and up"| discord
  restart["AutoAR restarts"] -->|"resume or start again<br/>with the same scan ID"| slot
```

### A full domain scan

`domain_run` works through four phases. The steps inside a phase run side by side, as many at once as the setting for parallel scans allows, and each phase waits for the one before it.

```mermaid
flowchart TD
  start(["domain_run example.com"]) --> subs["Phase 1: Subdomains<br/>passive sources, subfinder"]
  subs --> cnames["CNAME records<br/>dnsx"]
  subs --> live["Live hosts<br/>httpx"]
  cnames --> two(["Phase 2 done"])
  live --> two
  two --> map["Technologies<br/>and open ports"]
  two --> urls["URLs, JavaScript<br/>secrets and sinks"]
  two --> dns["DNS takeover<br/>and S3 buckets"]
  two --> apps["AEM, WordPress<br/>and MCP servers"]
  two --> files["Backup files,<br/>dependency confusion,<br/>cloud misconfig"]
  map --> three(["Phase 3 done"])
  urls --> three
  dns --> three
  apps --> three
  files --> three
  three --> refl["Reflected<br/>parameters"]
  three --> gf["GF patterns"]
  three --> nuclei["Nuclei"]
  three --> ffuf["FFuf, 403 bypass<br/>can be skipped"]
  refl --> done(["Results and findings"])
  gf --> done
  nuclei --> done
  ffuf --> done
```

`subdomain_run` runs these steps for one host, without the subdomain search and the 403 bypass. It adds zero-day checks, a Katana crawl, JavaScript endpoints and Dalfox.

### An AutoAi run

```mermaid
flowchart TD
  new["New AutoAi run<br/>program, goal, test accounts"] --> scope["AutoAR checks the scope"]
  assets["Known assets<br/>hosts, ports, endpoints"] --> scope
  scope --> goals["Goal Decomposer<br/>splits the goal"]
  goals --> plan["Planner<br/>decides the next steps"]
  dream["Dreamer (optional)<br/>new ideas"] -.-> plan
  plan -->|"steps"| work["Workers<br/>test the target"]
  work -->|"what they learned"| plan
  work -->|"every tool call"| rules{"Rules"}
  rules <-->|"asks"| person["You approve"]
  rules --> guard["Scope guard"]
  guard --> proxy["Recording proxy<br/>keeps the pace and<br/>every web request"]
  proxy --> target["Target"]
  work -->|"a finding"| report["Report writer"]
  report --> proof["Proof check"]
  proxy -->|"recorded traffic"| proof
  work -->|"within a minute"| findings["Findings in AutoAR<br/>as Pending"]
  proof -->|"proven"| confirmed["Confirmed"]
  findings --> confirmed
  plan -->|"goals reached"| done(["Run finished"])
```

In-scope hosts, ports and endpoints that a hunt discovers go to your Assets, and the next hunt on that program starts with them. It is also told what became of the bugs AutoAR already has there, and its agents can look up those findings and earlier tests while they work.

### What runs by itself

```mermaid
flowchart TD
  platforms["Bug bounty<br/>platforms"] --> scope["Scope watch<br/>5 minutes to 2 hours,<br/>by platform"]
  platforms --> sync["Account sync<br/>reports, rewards"]
  feeds["CVE and<br/>exploit feeds"] --> radar["CVE Radar<br/>every 5 minutes"]
  templates["Nuclei<br/>templates"] --> watch["Template watch<br/>every 30 minutes"]
  monitored["Targets<br/>you monitor"] --> monitors["Monitors: subdomains,<br/>URLs, JavaScript, ports"]
  scope -->|"new assets"| pilot["Scope autopilot"]
  pilot --> scans["Scans"]
  scope -->|"new assets"| new{"Really new?"}
  monitors -->|"new live<br/>subdomains"| new
  new -->|"yes"| quick["Quick run"]
  new -->|"not sure"| you["You decide"]
  you --> quick
  quick --> findings
  radar -->|"after you approve"| scans
  watch -->|"merged,<br/>medium and up"| scans
  scans -->|"every minute"| findings["Findings"]
  sync --> db[("Database")]
  monitors --> db
  findings --> db
  db -->|"daily, optional"| backup[("Private<br/>R2 bucket")]
```

### The life of a finding

```mermaid
flowchart TD
  sources["Scans, hunts, MCP agents<br/>and entries you add"] --> pending["Pending<br/>repeats are merged"]
  pending -->|"not a bug"| no["False positive<br/>or Ignored"]
  pending -->|"proven by a hunt or by you"| confirmed["Confirmed"]
  pending -->|"retest: gone"| fixed["Fixed"]
  confirmed -->|"retest: gone"| fixed
  pending -.->|"draft, or when you ask"| write["Report is written from<br/>the recorded requests"]
  confirmed --> write
  write --> check{"Report check<br/>evidence, wording,<br/>duplicates"}
  check -->|"needs fixes,<br/>up to 3 rounds"| write
  check -->|"duplicate or no bug"| stop["Do not submit"]
  check -->|"passed"| ready["Ready to submit"]
  ready -->|"you submit it"| submitted["Submitted"]
  platform["Reports from<br/>your platforms"] --> submitted
  submitted -->|"platform's answer,<br/>every 15 minutes"| answer["Accepted, Rejected<br/>or Duplicate"]
```

AutoAR never submits a report by itself. It reads the platform's answer through the link of the report, on HackerOne, Bugcrowd, YesWeHack, Cantina and JetBrains (YouTrack): the finding takes over the state, the severity and that a bounty was awarded, and the bell and Discord say when one of them changes (never the amount). On JetBrains they also say when somebody writes a comment, and an agent reads the whole report over MCP (`submissions action=read`). On HackerOne it also takes over the usernames of the collaborators, and follows the reports teammates share with you. The search box of Findings finds them by name.

## Feature highlights

| Area | Capabilities |
| --- | --- |
| Reconnaissance | Subdomain enumeration from 15+ sources, live-host detection, technology fingerprinting, port scanning, URL collection, and CNAME discovery |
| Vulnerability scanning | Nuclei, technology-aware CVE scans, XSS and SQL injection tooling, GF patterns, Firebase checks, S3 exposure, backup discovery, public Docker images of a target, CSP gadget chains, and checks for misconfigured services |
| DNS takeover | CNAME, NS, Azure/AWS, DNSReaper, dangling-IP, and Cloudflare CF-1016 dangling-record detection |
| Client-side analysis | JavaScript secrets and endpoints plus candidates for DOM XSS, postMessage, open redirects, prototype pollution, and unsafe storage |
| Assets | Everything AutoAR knows about its targets on one page: programs, scope, domains, subdomains, IPs, endpoints, JavaScript files, open ports and announcements, each list with its number. A search like `tech=nginx AND status==200`, links from a program down to its endpoints, and every list can be copied or downloaded |
| Programs and scope | Multi-account scope synchronization for HackerOne, Bugcrowd, Intigriti, YesWeHack, and other configured sources, with payout, response speed and per-asset bounty terms, asset-type filters and policy search. The scope of all accounts is one read-only list: web, API, mobile, desktop, source code, smart contracts, hardware and other assets, in or out of scope, current or removed |
| Scheduled scans | Any scan, or a nuclei template, at a set time: once or every day, week or month (**New scan → Schedule**). **CVE templates** runs a few CVEs each time, every CVE once, for example 5 a day once they are 30 days old. An agent sets them with the MCP tool `schedules` |
| Scheduled AutoAi runs | An AutoAi run on a program at a set time, once or every day, week or month (**New AutoAi run → Start later**). Each run reads the program's scope again; a paused program is left out and you are told. They are in the same list on the Scans page |
| CVE Radar and PoC-day | Track published CVEs and PoCs with an AI read of each PoC; on request, run an official or pull-request template on all live targets, after you read it, edit it or replace it, and approve it. A click on any CVE opens it: say whether it ran and whether it is validated or a false positive, and save your own template on it. Saving starts nothing; every run of that CVE then uses it. An agent does the same over MCP, and its template waits for your approval. Every PoC is read before it counts: fakes, empty or deleted repositories and adverts are turned down, a check that only reads a version is kept and labelled so, and a CVE you remove stays removed |
| Quick runs | A full AutoAi run on one address that is new: a new live subdomain, or what a platform adds to a scope (**AutoAi → Quick runs**, both off at first). It covers all of the address, for a wildcard every host under it, goes on after the first bug and has no time limit. AutoAR first finds out whether the address is really new. HackerOne's word counts; for the other platforms it compares the scope with what it remembers, reads it again after half an hour, looks at the host and asks the AI. What stays unclear waits for you on the page, and so does the first hunt on a program that AutoAR reads through HackAdvisor (BI.ZONE, Standoff365 and others), because that gives no rules. With **Nuclei hits** (off at first) a run of at most an hour tests a high or critical nuclei hit live, unless the AI ruled it out, at most 3 for one template in one scan; the result is a comment on the finding. They run on the DeepSeek model of an OpenScale Unlimited plan only, never on the Claude plan, 1 to 4 at once. Over MCP: `hunt_runs action=quick_list`, `quick_start`, `quick_decide`, `quick_settings` |
| Nuclei templates on every sweep | The scan page shows the template a nuclei sweep ran (pasted YAML, a race pass, a watcher run or a bundled template), with copy and download. A template that nuclei cannot load is refused when you start or schedule the scan, with nuclei's reason |
| Findings and reports | One list of what scans, hunts and people found, each with a label, a report, comments and files; manual and bulk entry, a finding for every report you sent to a platform, and Discord delivery. Shared with team members |
| Team access | Admin and member roles. Members have every page except four: Users, MCP Server, Keys and Money Management. An admin can make a scan **private**: it and everything from it are hidden from members |
| AutoAR Agent and reports | Dashboard chat with platform tools, per-user chats, Markdown/JSON chat export, report generation, configurable providers, an optional admin-only Claude Code provider, and explicit cost controls |
| AutoAi, the hunt engine | Whole runs of agents on a program, as a **Bug hunt** (no lows) or a **Pentest** (everything), on the whole scope or on the assets you tick: goals, planner, workers and an exploration graph that shows who works on what, with captured traffic, approvals, chat and evidence for each finding. Its findings land in Findings. Optional, in its own container (a modified ARTEX) |
| Test accounts | The logins on targets that people added or hunts registered, in one table, **Test accounts** in the menu. **Import** takes them from a .txt or .csv file |
| Program announcements | The announcements your Bugcrowd programs publish, in one list with unread marks and notifications (**Assets → Announcements**) |
| Disclosed reports | Tells of reports that your private HackerOne programs disclosed, or all programs if you like, with the program, severity and weakness |
| Tasks | Your to-dos, and an engagement for each program you hunt: what was tested, noticed and proven, its steps, notes, hosts and linked findings. Your own agent works them over MCP with one tool |
| Blind XSS | Hosted payloads and a collector for blind XSS fires, with page, DOM, cookie and storage capture; fires post to the Scans and hits channel on Discord |
| Leaked secrets | Track the keys targets leaked, over MCP, until they are shown to work |
| Monitoring | Watches subdomains, URLs, open ports, JavaScript files and HackerOne hunters, and sends changes to Discord |
| Nuclei Template Watch | Alerts for newly published templates and optional automatic runs against live hosts. Templates below medium severity or not merged yet wait in a task for your review |
| Security Lab | Reference and analysis tools for testing by hand, from checks for leaked API keys to search dorks |
| Mobile auditors | Browser-based APK, IPA, and ADB analysis with manifest, binary, certificate, tracker, secret, and MASVS-oriented checks |
| Money Management | Accounts, holdings, stock P&L, cash flow, bounty analytics, transaction imports, currency conversion, and exchange or platform synchronization |
| MCP Integration | Read-only stdio exploration plus an authenticated HTTP API for findings, programs, scans, scope checks and whitelisted automation, and for hunts from start to end: goal, instructions, rules, test accounts, a linked browser, approvals, blockers and talks with the agents. An agent can stay with one hunt: `hunt_approvals action=watch` answers as soon as the hunt needs something |
| Search | Ctrl+K finds programs, domains, findings and CVEs from every page |
| Storage and settings | Result files in the database, backups on Cloudflare R2, persistent dashboard settings, multi-key providers, and scan timeouts |

### Security Lab

Security Lab is one page with a tab for each tool. None of them starts a scan: Keyhacks (how to check whether a leaked API key works, per provider), JWT Analyzer, Regex Workbench, Dependency Confusion, SSRF Payloads, XSS Cheat Sheet, Recon Dorks and Takeover Reference.

![AutoAR Security Lab recon dorks](docs/screenshots/security-lab-dorks.png)

### Mobile application auditors

Mobile is one page with a tab for each auditor. APK Auditor parses DEX files, Android manifests, signing certificates, trackers, and secrets. IPA Auditor inspects property lists and Mach-O strings with iOS security rules and secret signatures. ADB Auditor provides live device inspection through WebUSB and ADB. Local APK and IPA analysis runs in the browser.

<p align="center">
  <img src="docs/screenshots/apk-auditor.png" width="32%" alt="APK Auditor" />
  <img src="docs/screenshots/ipa-auditor.png" width="32%" alt="IPA Auditor" />
  <img src="docs/screenshots/adb-auditor.png" width="32%" alt="ADB Auditor" />
</p>

**Credits:** all three are the work of [Sandeep Wawdane](https://github.com/thecybersandeep). The originals, with their own sites:

- [APK Auditor](https://github.com/thecybersandeep/apkauditor), [apkauditor.com](https://apkauditor.com)
- [IPA Auditor](https://github.com/thecybersandeep/ipaauditor), [ipaauditor.com](https://ipaauditor.com)
- [ADB Auditor](https://github.com/thecybersandeep/adbauditor), [adbauditor.com](https://adbauditor.com)

They are licensed [CC BY-NC-ND 4.0](https://creativecommons.org/licenses/by-nc-nd/4.0/), not under AutoAR's licence. The copies here were changed for AutoAR: the dashboard's look and themes, more secret patterns and a few fixes.

### Findings, reporting, and automation

Findings combines scanner output, what hunts found, manual findings, and your reports on HackerOne, Bugcrowd, YesWeHack, Cantina and JetBrains in one list. The reports are read every 15 minutes. One that no finding has a link to gets a finding of its own; Found by names who sent it, Shared with everybody else on it. HackerOne names a report that a teammate sent only when you got a bounty for it; for the others, paste the links of the reports into Bulk add, one per line. Each finding has a label, a severity, a program, a report, comments and files. AutoAR writes the report with the captured requests in full, checks it, and says when it is [ready to submit](docs/REPORTS.md). It does not submit reports to bug bounty platforms.

Findings are shared by the team. Members add, edit, label and delete findings, comment, write reports, sync platform reports and send findings to Discord. They do not see bounty amounts.

When a scan finishes, its vulnerability hits go into Findings. The new ones of medium severity and up are posted to the **Findings** channel on Discord in one message per scan: severity, title, host, link and Ai-Review, the worst first. AutoAR's AI looks at a hit before its message goes out, the live alert of a nuclei hit too, and **Ai-Review** says what came of it: `valid`, `DP` (not the bug) or `Not-Sure` (no answer within 5 minutes, or nothing to go by). For that AutoAR also asks the host without the payload and the AI compares both answers. **Send to Discord** on a finding posts that one, with its report as a file. **Remind me** sends it to Discord and the bell at a day and time you set, once or every day, week, 2 weeks, month, 3 months or year until you remove the reminder. Links need the public address of AutoAR: `AUTOAR_PUBLIC_URL`, or the one an admin last opened it at. To stop all of it, mute the channel in **Settings → Notifications**.

AutoAR's AI looks at new hits and writes their reports: with a provider that bills by the call at nuclei hits of medium severity and up, 30 per scan; with an OpenScale Unlimited plan at every hit from low severity up, 500 per scan. A finding then says **AI: confirmed** or **AI: not this bug**, with the reason, and the list can be filtered by it. The status stays yours to set.

Scope Autopilot can plan and launch capped scans when program assets change (**Assets → Programs → Actions**). HackerOne scope updates are read by a continuous sweep that stays under H1's published 50 requests/minute limit on structured scopes (`H1_SCOPE_RPM`, default 40, capped at 45; `H1_SCOPE_WATCH=off` leaves HackerOne to the two-hourly catalog sync), so an update reaches Discord within one sweep, about 25 minutes for ~950 programs. The same sweep stores what each program has in and out of scope, which hunts and the scope check go by; the catalog sync does that for the other platforms, each in a process of its own with its own time limit. CVE Radar alerts carry the public PoC link and the AI's read of it; you review the PoC, then Race an official template or use **Run nuclei template** (also a scan type) with your own. With `CVE_SCAN_APPROVAL` on (the default) a race sends nothing until an admin has approved its template on the CVE Radar page; agents cannot approve. Admins can re-run the AI review over the CVEs alerted in the last 14 days from the CVE Radar page (**AI re-review alerted CVEs → Discord**, `POST /api/cve-radar/rereview`); the web-surface ones with a real PoC are posted to the CVE Radar channel in one message. The **Ran before** column says whether anything ran against each CVE. Admins can click it to mark a CVE **Ran** (you tested it yourself, and it leaves the auto-race worklist), **Not run**, or **Auto** to go back to what the runs say. The mark also drives the filter and the counts, and agents can set it with MCP `cves action=mark`. New nuclei templates are announced and run by the [Nuclei Template Watch](#nuclei-template-watch-pdcp).

### Assets

The **Assets** page lists everything AutoAR knows about its targets: what scans and hunts found and what the programs' scopes name. Its tabs are Programs, Scope, Domains, Subdomains, IPs, Endpoints, JavaScript, Open ports and Announcements. **Add program** on the Programs tab takes a private program or one that runs on no platform: its scope and rules, which hunts, scans and the scope check then go by. **External** in the platform list are paying programs that none of your platforms has, mostly of companies that run their own; they come from the public list [bug-bounties.as93.net](https://bug-bounties.as93.net). They are only shown: **Add program** in the panel of one opens the form with what the list knows of it, and once you have checked it and saved it, it can be hunted and scanned like the others. Programs, Scope and Announcements have a word search and filters; the search of the others reads:

| Search | Finds |
|---|---|
| `login` or `"two words"` | the text anywhere in the list |
| `tech=nginx AND status>=200 AND status<300` | `=` contains, `==` is exactly, `!=` does not contain; `>` `>=` `<` `<=` for `status` and `port` |
| `(domain==example.com OR program==acme) AND live=true` | `AND`, `OR` and brackets; `AND` binds tighter |

Fields: `domain` (with `==` also everything below a root domain), `root_domain`, `ip`, `url`, `title`, `tech`, `status`, `port`, `service`, `cname`, `record_type` (`CNAME`, `A`, `AAAA`), `method`, `path`, `param`, `app`, `bundle_id`, `platform`, `program`, `source`, `live`. A field that a list does not have finds nothing in it.

| Request | Answer |
|---|---|
| `GET /api/assets?tab=subdomains&q=…&live=1&page=1&size=50` | One page, newest first, with the exact total. `tab` is `programs`, `domains`, `subdomains`, `ips`, `endpoints`, `js`, `ports` or `apps` (the mobile apps in the scopes); `size` is 25, 50, 100 or 200. A search that cannot be read answers 400 with `error` and `at`, the place of the mistake |
| `GET /api/assets/counts` | The size of every list, at most a minute old |
| `GET /api/assets/export?tab=…&q=…` | Every match as plain text, one per line |

Agents search the same lists with MCP `corpus action=search`. Members get what admins get, without endpoints and JavaScript files that only private scans found.

The **Actions** menu of a tab holds what you can do there. Programs: find a program by name or domain (a root domain also finds a program that lists only its subdomains; paused ones and those a platform no longer lists are marked), sync the catalog, scan for test credentials, the scope watch, Scope Autopilot and the Hall of Fame. Domains: [import from a platform](#bug-bounty-platform-scope-fetching). Subdomains: import a list, or get the subdomains that ProjectDiscovery's Chaos knows of a domain.

The open ports are the ones that port scans and hunts found. Scans of ports start on the **Monitor** page, in the card Port Monitor: watch a target, or **Scan all live hosts now**.

### Team access and private scans

AutoAR has two roles. **Admins** reach everything. **Members** have everything too, except four pages: **Users**, **MCP Server** and **Keys** in Settings, and **Money Management**. They neither see these nor change anything there.

- **Scans.** Members see every scan, whoever started it (an admin, another member or the system), open its results, logs and files, and launch, stop, pause, resume, rescan, edit and delete scans.
- **Everything else is shared too**, with what is stored there: Findings, AutoAi, the AutoAR Agent, Tasks, Assets, Test accounts, CVE Radar, Monitor, Security Lab, Blind XSS, found secrets, program credentials, and in Settings the platform accounts, AI providers with their keys, notifications, scan nodes, proxies and the connected Gmail. Add only people you trust with all of it.
- **Admin only.** The four pages, and what would lead into them: the activity log, the backups with their storage account, what you earned on a program, the news of reports on the bell, the MCP servers of the hunt engine, and the shell of the AutoAR Agent. The same holds through a member MCP token.

An admin can make a scan **private** with the **Private** switch when launching it (scan wizard, global nuclei sweep), later from the scan's **Edit** dialog, with `PATCH /api/scans/:id {"private": true}`, or with `run_scan private=true` on an admin MCP token. A private scan and everything it produced are hidden from members everywhere: scan lists and dashboard counts, the Findings list and its counts, finding and scan pages by id (404), the finding counts and linked findings of Engagements, Scope Autopilot runs, the digest preview, program pages, member MCP tools and a member's AI agent. Admins see a **private** badge on the scan. Everything else stays shared, so use the switch for private work only.

### AutoAR Agent

The **AutoAR Agent** page is a chat with an agent that calls AutoAR's platform tools: findings, scans, programs, scope checks, CVEs, tasks. It reads the skill guides you mount at `/app/skills/<name>/SKILL.md` (the image has none) and can post to Discord. Each chat belongs to the user who started it. **Export .md** downloads a readable transcript (your messages, the agent's answers, every tool call with its arguments and the tool results). **.json** downloads the same turns as structured data. The API is `GET /api/ai/agent/session/:id/export?format=md|json`.

An admin's agent also has a shell, workspace files and the external MCP servers you add with `POST /api/mcp/servers`. Its commands run in a scratch workspace as an unprivileged user without the server's secrets in their environment. A member's agent has no shell or files: only the platform tools a member MCP token may use, and nothing from private scans.

### Hunt engine

An optional engine that runs whole hunts on a program: a planner splits the goal, workers test it with real tools
inside the program's scope, risky actions wait for approval, and findings land in Findings with their requests and
responses. A hunt starts with the hosts the scans know, and the ones it finds are saved with theirs. It runs in its own
container and is off by default. It is a modified copy of
[ARTEX](https://github.com/BaaRai/ARTEX). Setup, models, access and backups: [docs/HUNT_ENGINE.md](docs/HUNT_ENGINE.md).

### Tasks

**Tasks** has your to-dos and the programs you hunt in one table. A **task** is anything you want to
do: type its title in the last line of the table, or press **New task** for a due date, tags and a
note. An **engagement** is one program: those you add with **New engagement**, and those an agent
recorded a test on. A row shows the type, platform, status, steps done, what was tested (done, open,
blocked), findings and the last activity. Click a cell to change it; search, filter by type, group,
show it as a board, and save views of your own. The page refreshes itself while it's open.

A task opens as one short page: its steps, notes and findings, with its fields (status, priority,
dates, tags) at the side. An engagement also has its platform, program link and test accounts there,
and these tabs:

- **Overview**: what waits on you, the steps (the methodology, yours, the agents') and the notes. A
  blocked test shows the agent's reason: fix it (an account, a WAF allowance), press **Cleared it**,
  and it becomes *retry*, which agents pick up first.
- **Tests**: every test the agents recorded, open work first, and **Record a test** for one you did
  by hand.
- **Observations and facts**: what somebody noticed and nobody has proven yet, and what a request
  proved. **Make it a fact** moves one over. The same text is kept once.
- **Findings**: the findings linked to it. Link and unlink them by number.
- **Hosts**: each host with the classes tested on it, and the hosts nobody tested yet.

**Your own agent** (Claude Code, OpenCode or any MCP client) works a task or an engagement with one tool,
`tasks`. **Copy for an agent** copies the few lines to paste into it:

| What the agent does | Call |
| --- | --- |
| Adds a to-do | `action=add name=…` |
| Reads everything about a card, and what is still open | `action=get id=<its id>` |
| Notes something it has not proven | `action=observe id=… text=…` |
| Notes something a request proved | `action=fact id=… text=…`, or `observation=<number>` for one that is now proven |
| Records its tests, clean ones too | `action=record id=… rows=[{host, area, class, result, detail}]` |
| Ticks and adds steps, logs progress | `action=check`, `action=add_step`, `action=note` |
| Links the findings it filed | `action=link id=… ids=[…]` |

`platform|program` (e.g. `h1|acme`) works as the id too, and the first thing written makes the
engagement if the program has none. `engagements` and `coverage`, the tool's former names, still answer
an agent that knows them, but are no longer listed. Members use the page and the tool like admins.
Deleting a card, a step, a note or a fact asks for its id a second time.

Tests an agent recorded without a platform show on the program's row when only one platform has
that program. **Remove** (the bin at the top) deletes the engagement's steps, its notes and the tests the
agents recorded on its program. Findings stay, and so do a program's observations and facts: they are
there again when the program gets an engagement later.

Every **New program** alert the program watch posts to Discord also adds an engagement for that program: Not started, the methodology checklist, the program link, tags `new-program` and `bounty` or `vdp`, and High priority for a bounty program. A program that already has one (same program URL) gets no second one. It does not name which of your platform accounts can see the program. Set `PROGRAM_TASKS=off` (setting or env) to keep the alerts without the engagements.


### Money Management

Money Management keeps financial tracking separate from security findings. It supports manual and synchronized accounts, crypto and stock holdings, stock P&L, bounty analytics, income and spending reports, statement imports, and currency conversion. Direct platform payouts remain in bounty analytics; owned-account transfers and dividends are excluded from the three-source cash-flow totals.

AutoAR syncs Binance and Bybit by itself every hour, HackerOne and YesWeHack once a day and EGX prices every three hours, so the page has no button for them. Each account shows when it was last synced, or why it does not sync. Two things need you: **Update Thndr** for your shares, and **Import statement** for nsave and QNB. An agent reads the same states with `money action=overview`.

When Binance or Bybit fails twice in a row, an hour apart, the Money channel on Discord gets a warning with the reason, and a second message when it works again.

For networks where Binance or Bybit rejects the AutoAR host, `scripts/money_relay.py` can run on another trusted machine. It fetches exchange balances, deposit and withdrawal history (transfers between Bybit users included) and finished Bybit P2P orders locally, then uploads normalized records through the authenticated `money import_relay` MCP action. Supply the SSH target and dashboard URL at runtime; the relay does not create a local credential or financial-data file. P2P orders need the key's P2P read permission; without it the relay warns and imports the rest.

```bash
python3 scripts/money_relay.py --ssh <user@host> --url <https://dashboard>
```

### Recording proxy

An optional local HTTP(S) recording proxy captures every request/response of your own in-scope testing to the `captured_traffic` store, so each exchange can be listed, replayed, and attached to a finding as a replayable PoC. Listings redact headers and bodies (prefix+length), `reveal` is audited, and attaching to a finding scrubs auth headers out of the evidence. It is off by default — enable it and install the operator-local MITM CA per [docs/RECORDING_PROXY.md](docs/RECORDING_PROXY.md).

## MCP Integration

AutoAR provides two MCP interfaces for different use cases.

### Read-only CLI server

`autoar mcp` starts a stdio JSON-RPC 2.0 server using protocol `2024-11-05`. It exposes six read-only tools for exploring existing results:

| Tool | Purpose |
| --- | --- |
| `list_scans` | Finished scans (completed, failed, cancelled, timed out), newest first; `limit` is 20 unless given, at most 100 |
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

The API also exposes a JSON-RPC endpoint at `POST /mcp`. It uses a dedicated bearer token managed by an administrator. Capabilities are grouped into a small set of action-dispatched **umbrella tools** so the surface stays compact: an admin can drive the whole platform through it — findings, reports, programs (info/add/accounts/decisions/intel), assets, scope checks, CVE/PoC workflows, tasks and engagements, hunt coverage (incl. the coverage map, resolve/skip), the Monitor page (`monitor_targets` with `kind=subdomain|port|hunter|url|js`, plus the change feed), submissions, report templates, found secrets, platform accounts, program credentials, test accounts, blind XSS, the announcements of programs, Security Lab, Money Management, whitelisted scan launches, the hunts and all pages under AutoAi (`hunt_runs`, `hunt_approvals`, `hunt_traffic`, `hunt_setup`, with the rights the token's owner has on the page), and an `admin` tool for database backups, the bounty digest, AI providers with their usage and quota, health, the activity log, checks of the saved keys, the outbound proxies (never with their login), and MCP token management. What only a person does on the page is left out: approving a CVE scan, signing in, typing or reading passwords and keys of accounts, clearing all scans and deleting domains. A test (`mcp_routes_test.go`) fails when a page gets a route that no MCP action does and no reason stands beside it. `scan_detail` returns the nuclei template a scan ran.

Tools for testing by hand send only to hosts in scope: `raw_http`, `race_http` (bursts for race conditions), `waf_bypass` and `captcha_bypass_test`. Beside them, `identity_diff` compares the requests of two accounts for access-control bugs, `captured_traffic` lists and replays what the [recording proxy](#recording-proxy) saw, `apk_recon` looks into Android apps without running them, `graph` is a map of a target's assets that agents draw, and `knowledge_pack` has a test checklist per bug class.

An admin can also issue **member tokens**. A member token does what a member can do on the pages: every tool except `money` and `captcha_solve`, and of `settings` and `admin` nothing that belongs to Users, MCP Server or Keys, nor the backups and the activity log. It never sees private scans or their findings, bounty amounts, or notices about money. It reads and controls (`scan_control`: cancel, pause, resume, run again, edit, delete) every shared scan.

An OpenCode/Claude Code skill that teaches an agent to drive this MCP ships in [`docs/skills/asm-platform/SKILL.md`](docs/skills/asm-platform/SKILL.md); drop it into your agent's skills directory.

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
                                             confusion → dependency confusion → misconfig → katana →
                                             GF patterns → JS endpoints → reflection → FFUF →
                                             nuclei → Dalfox XSS

autoar recon run       -d <domain>           Unified recon only: subdomains → live hosts → tech → CNAMEs
```

### Reconnaissance

```
autoar recon subdomains -d <domain>          Enumerate subdomains (passive sources + Subfinder)
autoar recon livehosts  -d <domain>          Detect live hosts via httpx
autoar recon cnames     -d <domain>          Collect all CNAME records
autoar recon urls       -d <domain>          Collect URLs and JS files (Wayback, Common Crawl, OTX,
                                             URLScan, VirusTotal)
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
autoar vuln misconfig   -d <domain>          Check for misconfigured services (templates/services.json)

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
autoar dns dnsreaper   -d <domain>           DNSReaper-based detection (needs Docker on the host;
                                             skipped inside the AutoAR container)
autoar dns dangling-ip -d <domain>           Dangling IP detection
autoar dns cf1016      -d <domain>           Cloudflare 1016 Dangling DNS — auto-enumerates subdomains,
                                             then scans all for CF-1016 dangling records. Saves
                                             structured JSON findings + writes live status to DB.
                       [-s <subdomain>]      Scan a single subdomain directly
                       [-t <threads>]        Thread count (default: 100)
```

### Client-side Scanning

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

### Swagger / OpenAPI

Give it the address of an API's document (`swagger.json`, `openapi.yaml`) or of the page that shows it
(Swagger UI, ReDoc and others), several at once if you like. It reads the document, builds a fitting
request for every endpoint (path, query, headers and body from the examples, defaults and types it
gives) and sends it without a login. An endpoint that answers with data is a hit. A web page, an empty
answer, an error in the text, or an answer that is the same for any path is not.

| Severity | What was seen |
|---|---|
| high | refused at first, then open with a header such as `X-Forwarded-For` |
| medium | open, although the document says it needs a login |
| low | open, with fields such as an email or a token in the answer |
| info | open |

Hits go to the scans channel on Discord, or to a webhook of the scan's own. From low up they become
findings, with the curl command and the answer. The page of the scan also lists every endpoint that was
tested. POST, PUT, PATCH and DELETE are only sent when you ask for it, because they can change data;
they use ids that nobody should have. Hosts marked out of scope, or in a paused program, are never requested.

```
POST /scan/swagger  {"urls": ["https://example.com/swagger.json"], "webhook": "https://…", "changes": false}
MCP  run_scan {type: "swagger", target: ...}  (or urls=[…])  →  scan_results {scan_id}
```

AutoAR does the same by itself, only with requests that read, for each document that nuclei finds
(`API_DOCS_AUTOTEST=off` switches that off).

### Dashboard & API-only features

These exist and are maintained, but they are driven from the web dashboard and the REST
API (and `run_scan` over MCP) rather than from the CLI:

| Feature | Where it runs |
|---|---|
| **ASR** — high-depth recon modes | Dashboard scan type / `POST /scan/asr` |
| **Discover Assets** and **Root Pipeline** — enumerate one or many root domains, optionally with nuclei | Dashboard scan types |
| **Port scan of every live host** | Dashboard scan type Open Ports |
| **FFUF fuzzing** | Dashboard scan type; also an automatic phase of `autoar domain run` and `autoar subdomain` |
| **JS endpoints** — API paths in a domain's JavaScript | Dashboard scan type / `POST /scan/js-endpoints`; phase of `autoar subdomain` |
| **MCP discovery** — exposed MCP servers | Dashboard scan type / `POST /scan/mcp-discovery`; phase of `autoar domain run` and `autoar subdomain` |
| **GitHub secret scanning** | One repository: dashboard scan type / `POST /scan/github`. An organization: `POST /scan/github_org` |
| **Docker exposure** — a target's public images on Docker Hub, GHCR and Quay, searched for secrets | Dashboard scan type / `POST /scan/docker`; every in-scope domain of all programs in one scan with the box in the wizard, `{"all": true}` or MCP `bulk_scan` |
| **AEM discovery and scanning** | Phase of `autoar domain run` and `autoar subdomain` |
| **Dependency confusion** (npm, PyPI and RubyGems manifests on live hosts) + WordPress plugins and themes | Phases of `autoar domain run` and `autoar subdomain`; by hand in Security Lab → Dependency Confusion |
| **S3 bucket permutation enumeration** | Phase of `autoar domain run` and `autoar subdomain`; `POST /scan/s3` with a `domain` (the CLI exposes only `s3 scan` for one bucket) |
| **Keyhacks** — how to validate an API key | Security Lab → Keyhacks / `GET /api/keyhacks`, `GET /api/keyhacks/search`, `POST /keyhack/validate` |
| **JWT analysis** | Security Lab → JWT Analyzer |
| **[Monitors](#monitoring)** | Dashboard Monitor page / REST API |
| **[Platform scope fetching](#bug-bounty-platform-scope-fetching)** | Assets → Domains → Actions → Import from a platform / `POST /api/scope/fetch` |

### Mobile Application Analysis (APK Auditor)

The **APK Auditor** is a fully browser-based static analysis tool, a tab of the Mobile page (`/mobile/apk`).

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

The **IPA Auditor** is a browser-based iOS static analysis tool, a tab of the Mobile page (`/mobile/ipa`).

**What it covers:**
- IPA parsing in-browser (no upload required for local analysis)
- Info.plist extraction, URL schemes, entitlement/permission indicators
- Mach-O binary string extraction with security pattern matching
- Findings from 43 iOS rules (ATS, storage, crypto, webview and runtime checks) and about 220 secret patterns, 200 of them shared with the APK Auditor
- Explorer mode for source/resources with line-level finding navigation

> **Important:** Auditor findings are signatures for triage and manual validation, not guaranteed exploitability.

### Bug Bounty Platform Scope Fetching

**Assets → Domains → Actions → Import from a platform** fetches the scope of your programs on HackerOne,
Bugcrowd, Intigriti, YesWeHack, BI.ZONE or bugbounty.sa, or of the public programs on Immunefi: as root
domains or as the scope is written, and only of paying, private or public programs if you want. Copy the
list, add its root domains to Assets all at once or one by one, or start a scan on one.

It uses the account saved in **Settings → Platforms** or in the environment (`H1_USERNAME` and
`H1_TOKEN`, `BUGCROWD_TOKEN`, `YWH_TOKEN`, `INTIGRITI_TOKEN`). Without one it asks for a login, which it
uses once and does not keep. There is no `autoar scope` command.

### Monitoring

The **Monitor** page watches subdomains, URLs, open ports, JavaScript files and HackerOne hunters (their
reputation and resolved reports). Changes go to the Monitors channel of the
[notifications](#discord-notifications-optional); those of subdomains, URLs and ports also stay on the page
as a history. Add and remove targets there, over the REST API or with MCP `monitor_targets`; there is no
`autoar monitor` command. The monitors run inside `autoar api` and go on after a restart.

### Nuclei Template Watch (PDCP)

A daemon (started automatically in API mode when a PDCP key is configured) looks every 30 minutes for
**newly published nuclei templates** in two places: the template index of the ProjectDiscovery Cloud
Platform, and on GitHub the list of templates added to nuclei-templates. The index shows new pull requests,
GitHub shows what was merged, also when the template was announced as a pull request before or the index is
behind. A `GITHUB_TOKEN` in Settings is used when there is one.

- **Alerts** go to the Monitoring channel with template name, severity, CVE IDs and a GitHub link. A
  template that was a pull request is announced once more when it is merged.
- **Auto-runs** new templates against **all live hosts** in the DB (same engine as *Run Nuclei Template*)
  when they are merged into nuclei-templates, of medium severity or higher, and pass a safety check.
  Runs appear on the Scans page as `nuclei-watch-<timestamp>`.
- **The others** (low and info, pull requests not merged yet, held by the safety check) become steps on
  a task under **Tasks** for you to review. When a pull request is merged, the note of its step says so.
- What was seen is kept in the settings DB, so a restart announces and runs nothing twice. The first
  run baselines silently. Each batch is deduped by template ID (the API returns public + draft
  revisions). One sweep takes at most 10 templates; the others run in the next one, after it.
- When nothing new came for two days, one message says so. It names the index when that is behind
  GitHub, and GitHub when it cannot be read.

The auto-run, its severity and the drafts, CVE Radar and the race pass are also in **Settings ▸ Scans & Timeouts**. What is saved there counts before `.env` and takes effect without a restart; an emptied field gives `.env` its say back.

```env
# Required; the same list of ProjectDiscovery keys as CHAOS_API_KEY
PDCP_API_KEY=...
# Minutes between two looks, at least 5
NUCLEI_TEMPLATE_WATCH_INTERVAL_MINUTES=30
# off = announce only, never run by itself
NUCLEI_TEMPLATE_AUTORUN=on
# The lowest severity that runs by itself: info, low, medium, high or critical
NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY=medium
# on = pull requests that are not merged yet run too; needs CVE_SCAN_APPROVAL=off
NUCLEI_TEMPLATE_AUTORUN_DRAFTS=off
# off = no to-dos for what waits for a review
REVIEW_QUEUE=on
# off = no watch at all
NUCLEI_TEMPLATE_WATCH=on
```

> The key can also be stored from the dashboard (Settings) — it's DB-backed and survives redeploys.

### Database & Results

```
autoar db backup                               Write a dump of the database to ./backups
                       [--upload-r2]           Upload it to the private R2 bucket
                                               (R2_BACKUP_BUCKET_NAME) instead
autoar db backups                              List the backups in that bucket, newest first
autoar db restore      --yes                   Replace the database with the newest backup
                       [--key <key>]           Take this backup instead of the newest
                       [--force]               Also when the database already holds scans or findings
```

> With R2 set up AutoAR makes the backups by itself, see
> [Backups & growth](#backups--growth-production). Listing and deleting domains and subdomains is
> done in the dashboard and the REST API rather than the CLI.

### Utilities

```
autoar check-tools         Verify all required tools are installed
autoar setup               Install all AutoAR dependencies
autoar completion <shell>  Generate a shell completion script
autoar help                Show help

For every command:
  -l, --log-level <level>  debug, info, warn or error (default: info)
  -v, --version            Show the version
```

### Server Mode

```
autoar api                 Start the REST API server + web dashboard
autoar mcp                 Start the MCP server (read scans and findings with an AI assistant)
autoar catalog-sync        Run one program-catalog sync pass
                       [--source <name>]  Only this source: as93, sa, it, ywh, bc or h1
                       [--out <file>]  Write the JSON summary to a file instead of stdout
```

</details>

---

## AI-assisted security workflows

AutoAR's AI layer defaults to the **official [DeepSeek API](https://platform.deepseek.com)** (`deepseek-flash`). One provider is active at a time; OpenCode Zen, OpenCode Go, Command Code, OpenScale, Vercel, 100millionseek, OpenRouter, Z.ai (GLM) and Google Gemini are optional alternatives you can switch to from the dashboard. **Free models** is a choice of its own that switches between everything they offer for free. There is no silent fallback — requests go to the provider you picked, and only providers you list as fallbacks are tried after it (see **Fallback** below); every failure is reported.

### What the AI powers

| Feature | Where |
| ------- | ----- |
| AutoAR Agent on the dashboard, with platform tools, per-user chats and chat export | AutoAR Agent page |
| AI vulnerability reports for selected findings (one or many) | Scan detail → select rows → **Report selected (AI)** |
| [Report of a finding](docs/REPORTS.md), written, checked and corrected until it is ready to submit | Finding → **Write report**, `POST /api/findings/:id/report`, MCP `write_finding_report` |
| Report endpoints for scan results | `POST /api/findings/report`, `/api/findings/report-batch` |
| Ranking of release/changelog pages to monitor | Monitor → URL Monitor Targets → **AI-assisted URLs** |
| Reading the public PoCs of new CVEs | CVE Radar |
| The agents of the [hunt engine](docs/HUNT_ENGINE.md#the-agents-and-their-models) | Hunt |

Scan evidence sent to the model is treated as untrusted (it comes from the target), and the prompts tell the model never to follow instructions inside it.

### Setting it up (dashboard — recommended)

1. Create a key at [platform.deepseek.com/api_keys](https://platform.deepseek.com/api_keys).
2. Open **Settings → AI Providers**, paste it into **DeepSeek (official)** and click **Add**. The key is stored in the database (it survives redeploys) and is never sent back to the browser.
3. Click **Test** — it sends a one-word prompt and shows the model, latency and reply.
4. Optional: change the model (**List** loads what your key can use), or pick another provider under **Active** and click **Use**.

### Setting it up (env seed)

```env
# deepseek | opencode | opencode-go | commandcode | openscale | vercel | 100millionseek | openrouter | zai | gemini | free
AI_PROVIDER=deepseek
DEEPSEEK_API_KEY=sk-...
# Optional; defaults to deepseek-flash
DEEPSEEK_MODEL=
# Optional, e.g. commandcode,opencode-go: tried in order when the active provider fails
AI_FALLBACK=
# Optional: on lets only the active provider answer, also for AutoAi runs: no fallback, no Claude plan
AI_ONLY_ACTIVE=
# Optional: 1 lets AI_PROVIDER=free use models that train on what they get
AI_FREE_TRAINING=
# Optional: on takes Command Code's calls from your credits, never from the plan
COMMANDCODE_USE_MOAT=
```

Env values are copied into the settings DB on first boot; after that the DB (i.e. the dashboard) is the source of truth.

| Provider (`AI_PROVIDER`) | Key | Model override | Default model |
| ------------------------ | --- | -------------- | ------------- |
| `deepseek` (default) | `DEEPSEEK_API_KEY` | `DEEPSEEK_MODEL` | `deepseek-flash` |
| `opencode` | `OPENCODE_API_KEY` | `OPENCODE_MODEL` | `deepseek-v4.1-flash-free` |
| `opencode-go` | `OPENCODE_GO_API_KEY` | `OPENCODE_GO_MODEL` | `deepseek-v4.1-flash` |
| `commandcode` | `COMMANDCODE_API_KEY` | `COMMANDCODE_MODEL` | `deepseek/deepseek-v4.1-flash` |
| `openscale` | `OPENSCALE_API_KEY` | `OPENSCALE_MODEL` | `deepseek/deepseek-v4.1-flash` |
| `vercel` | `AI_GATEWAY_API_KEY` | `VERCEL_MODEL` | `deepseek/deepseek-v4.1-flash` |
| `100millionseek` | `MILLIONSEEK_API_KEY` | `MILLIONSEEK_MODEL` | `deepseek-v4.1-flash-free` |
| `openrouter` | `OPENROUTER_API_KEY` | `OPENROUTER_MODEL` | `z-ai/glm-5.3:free` |
| `zai` | `ZHIPU_API_KEY` | `ZAI_MODEL` | `glm-4.5-air` |
| `gemini` | `GEMINI_API_KEY` | `GEMINI_MODEL` | `gemini-2.5-flash` |
| `free` | the keys above | — | every free model of `opencode-go`, `commandcode`, `openrouter` and `opencode` |
| `claudecode` (admin-only) | `CLAUDE_CODE_OAUTH_TOKEN` | `CLAUDE_CODE_MODEL` | `opus` |

**Only one provider.** **Use only …** in **Settings → AI Providers** (`AI_ONLY_ACTIVE=on`, off by default) sends every AI call to the active provider and to nothing else: no fallback, no Claude plan for an admin's calls, and no other provider for the agents of AutoAi runs, whatever is chosen for them. The keys stay saved. When that provider does not answer, AI features fail and AutoAi runs wait. Quick runs need OpenScale to be the active one. A model that somebody added on the engine's own page LLM is not covered, because its calls do not go through AutoAR.

**Claude Code.** The `claudecode` provider runs the `claude` CLI on the operator's own Claude plan, with the token `claude setup-token` prints (paste it in **Settings → AI Providers → Claude Code**). Because the plan is one person's, it serves only AI calls an admin started from the dashboard, and hunts an admin started. Members, MCP clients and background jobs use the normal provider chain, and Claude Code is never the active provider or a fallback.

**AutoAi models.** **AutoAi → Agents** sets the provider and the model of each hunt agent, for example Opus for the planner, Mythos for the Dreamer and DeepSeek for the workers. An agent without a choice is on Automatic. **Use my … plan** in **Settings → AI Providers**, for OpenCode Go, 100millionseek, Vercel and Command Code, runs the agents on Automatic on DeepSeek V4.1 Flash with all keys of that plan and leaves the Claude plan alone. The number of planning calls a hunt may make on the Claude plan (500 by default) is there too. 100millionseek may share what it gets as training data, so hunts use it only once you switch it on or choose it for an agent. See [The agents and their models](docs/HUNT_ENGINE.md#the-agents-and-their-models).

**Several keys per provider.** Add as many keys as you like to a provider in **Settings → AI Providers** with its **+** (in an env seed: `COMMANDCODE_API_KEY=key1,key2`). AutoAR stays with one key until the provider refuses it (HTTP 401, 402, 403 or 429, or a message that the credit is used up), then sends the same call with the next key at once. The key that failed rests: 30 minutes without credit or after HTTP 401, 5 minutes after 403, one minute after a rate limit. Hunts do the same. The page shows which key is in use and why another rests, and **Test** tries every key.

**OpenScale's Unlimited plan.** It bills no call, but it answers 8 at once and takes 100 a minute. When it is busy, AutoAR asks again every few seconds for up to 5 minutes (hunts: 2 minutes) before it goes to a key without a plan or to the next provider, so a busy moment does not cost money. AutoAR's own calls use at most 4 of the 8 places, the rest is for the hunts. A refused key or an ended plan is not waited for.

**Command Code's MOAT API.** Command Code takes a call from the plan's allowance first and from your credits after that. With **Use the MOAT API** on its row in **Settings → AI Providers** (`COMMANDCODE_USE_MOAT=on`, off by default) every call, those of the hunts too, is paid from your credits at the members' prices, never from the plan, and has no 5-hour or weekly limit. The keys and models stay the same, and the calls of **Free models** do not change.

**Free models.** Choose **Free models** as the active provider (`AI_PROVIDER=free`), or list `free` as a fallback, and AutoAR works through the free models of OpenCode Go, Command Code, OpenRouter and OpenCode Zen, whichever you have a key for. The providers' own model lists say which there are and what they cost, read again every hour, so a new one is used, and one that is retired or starts to cost is dropped, without an update. Command Code's list has no prices: there the `:free` in the name counts. When a model is at its limit, retired, not answering, refusing the task or sending something other than what was asked for, the same call goes to the next one at once. The one that failed rests: a minute, twice as long after each further failure up to an hour, and six hours when it was retired or charged for a call. After that it is asked after the others for six hours. **Settings → AI Providers → Free models** shows which one is in use and why others rest, and **Test** tries them all again. Models too small to write a report are left out.

Most free models are free because their makers train on what they get, the "Contributor" ones among them, and AutoAR sends reports with raw requests, tokens and program names. They are therefore off until you switch on **Also use models that train on what you send** (`AI_FREE_TRAINING=1`). Without it AutoAR uses only models whose provider says that it does not train on them, and tells OpenRouter to leave out hosts that collect data. With it, those still come first.

**Quota.** **Settings → AI Providers** shows for every key how much is used: a circle for each limit and the amount of a balance. Point at one (or tap it) to see which limit it is, what is left and when it starts anew. It is read from the provider when the page opens, and **Refresh** reads it again: the balance at DeepSeek; the 5-hour, weekly and monthly limits at OpenCode Go, Command Code and Z.ai; the tokens of the day at 100millionseek; the credit and the key's own limit at OpenRouter, which tells the account's credit only to a management key. For Claude Code it is the 5-hour and weekly limits of the plan as the CLI reported them with its last answer, so they show after the first call since AutoAR started. OpenCode Zen, Vercel and Gemini do not tell an API key what is left: the page shows what AutoAR used there today.

**Fallback.** By default a failed AI call (rejected key, quota, outage) is reported and nothing else is tried. To keep the AI features running when the active provider fails, list other providers in **Settings → AI Providers → Fallback** (`AI_FALLBACK`, comma-separated IDs). They are tried in that order, providers without a key are skipped, and the error of a call that fails everywhere names every provider's failure. OpenCode Zen's free models mostly answer inside the OpenCode app only (HTTP 429 from other clients).

---

## Installation

### Option 1 — Docker (recommended)

The image has everything AutoAR needs: Nuclei, FFUF, TruffleHog, sqlmap, nmap, templates and wordlists. Requires [Docker](https://docs.docker.com/get-docker/) and [Docker Compose V2](https://docs.docker.com/compose/).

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

5. **Scan** from the dashboard, or on the command line:
   ```bash
   docker compose exec autoar-api autoar domain run -d example.com
   ```

To use a PostgreSQL server of your own instead, set `DB_HOST` in `.env` to its address and leave out `--profile localdb`:

```env
DB_HOST=postgresql://username:password@host:5432/bughunt
```

<details>
<summary><b>Open Dokploy and manual-build instructions</b></summary>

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
4. Set `DASHBOARD_USER` / `DASHBOARD_PASSWORD` / `AUTOAR_JWT_SECRET` and `AUTOAR_PUBLIC_URL` (the
   address of step 3, used in links and callback addresses) in the app env — the server
   refuses to start with a public bind and no auth.

Production checklist (things to get right on a public VPS):

- **Don't publish the API port.** If the service publishes `8000` on the host, the dashboard is
  reachable over plain HTTP on the raw VPS IP, bypassing Traefik's TLS. Let Traefik reach the
  service over the internal network instead.
- **Persist results.** Mount a volume at `/app/new-results` (or a host bind) if you want scan
  output files and rescan template files on the disk to survive redeploys. The results of the scans
  are in the database and survive either way.
- **Back up the database.** Postgres holds all scans, subdomains, settings and monitor history. Set up
  the [backups to R2](#database-backups-on-cloudflare-r2-recommended), or enable Dokploy's own volume
  backups for the Postgres volume, which are opt-in.
- **Set `POSTGRES_PASSWORD`** (don't rely on defaults) and keep the Postgres port unpublished.
- **Add resource limits** (`deploy.resources.limits`) — nuclei/ffuf bursts can otherwise starve
  other stacks on the box.
### Option 2 — Manual Build

```bash
git clone https://github.com/h0tak88r/AutoAR.git
cd AutoAR

# Install Go dependencies
go mod tidy

# Templates and wordlists
git clone --depth 1 https://github.com/h0tak88r/nuclei_templates.git nuclei_templates
git clone --depth 1 https://github.com/h0tak88r/Wordlists.git Wordlists
git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git nuclei-templates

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

`./autoar api` starts the API and the dashboard. `./autoar check-tools` says which tools are missing. Backups
and restores need `pg_dump` and `pg_restore`, not older than the PostgreSQL server.

</details>

---

## Configuration

<details>
<summary><b>Open environment, provider, storage, and dashboard configuration</b></summary>

> **Dashboard-first (recommended).** Most settings below can be set on the dashboard's **Settings**
> page instead of `.env`: platform accounts, recon keys, webhooks, Cloudflare R2, AI keys and models, and
> scan timeouts. They are **stored in the database and survive redeploys**. On boot AutoAR copies a value
> that is only in the environment into the database once; after that the database wins, and you can drop
> the variable. `.env` needs only the database (`DB_HOST`) and, for the first start, the login of the
> first admin (`DASHBOARD_USER`/`DASHBOARD_PASSWORD`). `API_HOST` (0.0.0.0), `API_PORT` (8000) and
> `DB_TYPE` (postgresql) have defaults. Without `AUTOAR_JWT_SECRET` (at least 32 characters) AutoAR makes
> a secret and keeps it in the database. See [Dashboard Settings](#dashboard-settings) below.

Copy `env.example` to `.env` and fill in your values (or configure via the dashboard):

```bash
cp env.example .env
```

Without Docker, write comments in `.env` on lines of their own: AutoAR takes everything behind the `=` as the value.

### Core Config

```env
# Server mode (the API server also serves the web dashboard)
AUTOAR_MODE=api

# Results storage directory
AUTOAR_RESULTS_DIR=./new-results

# PostgreSQL database
DB_TYPE=postgresql
DB_HOST=postgresql://autoar:autoar@postgres:5432/bughunt?sslmode=disable

# Where AutoAR is reached from the internet: for links, Blind XSS payloads and hunt callbacks
# AUTOAR_PUBLIC_URL=https://autoar.example.com
```

### Discord Notifications (Optional)

AutoAR posts its news to Discord as cards: a title that leads to the page in AutoAR, the facts side by side, and a
colour for the severity. **Settings → Notifications** has ten rows, and each opens into its kinds, such as new scope and
updated scope. Rows and kinds can each have a channel of their own:

| Row | Its kinds, with the names of their settings | Without a place of its own |
| --- | --- | --- |
| **Findings** `FINDINGS` | New findings `FINDINGS_NEW`, Reminders `FINDINGS_REMINDERS`, Findings you send `FINDINGS_SENT` | Default |
| **Scans and hits** `SCANS` | Start and end of scans `SCAN_RUNS`, Critical and high hits `SCAN_HITS_HIGH`, Other hits `SCAN_HITS`, Blind XSS `BLIND_XSS`, Takeover candidates `TAKEOVERS`, API audits and exposures `API_AUDITS` | Default |
| **CVE Radar** `CVES` | CVEs with a PoC `CVES_POC`, New nuclei templates `CVES_TEMPLATES`, Waits for approval `CVES_APPROVAL`, CVE runs `CVES_RUNS` | Monitors |
| **Monitors** `MONITORING` | Subdomains `MONITOR_SUBDOMAINS`, JavaScript `MONITOR_JS`, URLs and pages `MONITOR_URLS`, Ports `MONITOR_PORTS`, Watched hunters `MONITOR_HUNTERS` | Default |
| **Programs and scope** `NEW_SCOPES` | New programs `PROGRAMS_NEW`, New in scope `SCOPE_NEW`, Updated scope `SCOPE_UPDATED`, Paused and returned programs `PROGRAMS_STATE`, Announcements `ANNOUNCEMENTS`, Disclosed reports `DISCLOSURES`, Scans of new scope `SCOPE_SCANS` | Default |
| **Reports** `REPORTS` | News from the platforms `REPORTS_NEWS`, Digests `REPORTS_DIGESTS` | Monitors |
| **AutoAi and AutoAR Agent** `HUNTS` | Started, ended or paused `HUNTS_RUNS`, Waits for you `HUNTS_WAITING`, Findings of AutoAi runs `HUNTS_FINDINGS`, Leaked secrets `HUNTS_SECRETS`, Callbacks that were hit `HUNTS_CALLBACKS`, Posts of the AutoAR Agent `HUNTS_AGENT` | Monitors |
| **Test credentials** `CREDENTIALS` | Claimed or revoked `CREDENTIALS_CLAIMS`, Sessions that ended `CREDENTIALS_SESSIONS` | Default |
| **Money** `MONEY` | Budget `MONEY_BUDGET`, Statements due `MONEY_STATEMENTS`, Syncing problems `MONEY_SYNC` | Monitors |
| **System** `SYSTEM` | Health of the server `SYSTEM_HEALTH`, Proxies `SYSTEM_PROXIES`, Scans after a restart `SYSTEM_RESTARTS` | Monitors |

A kind without a channel, webhook or switch of its own does what its row does, and a row in turn what the last column
says. Every message goes to one place only.

**With a bot (recommended).** Create an application in the
[Discord developer portal](https://discord.com/developers/applications), copy its token (**Bot → Reset Token**), and
paste it in **Settings → Notifications → Discord bot**. **Add to a server** opens the invite with the four permissions it needs
(View Channel, Send Messages, Embed Links, Attach Files); then choose the channels from the list. The bot
only sends: it reads no messages and needs no privileged intent. The token is never shown again.

**With webhooks.** Each row and each kind takes a webhook URL instead (**Edit**), a public `https` one. A channel of the bot goes first.

**One scan, one webhook.** **Run nuclei template** takes a webhook for that scan alone: its start, hits, findings and end
go there instead of the channels above, muted or not. Rescans, resumed and scheduled runs keep it. The address is not
shown again, and if it stops working the messages go to the usual channel.

When Discord refuses a channel for good (deleted, or the bot may not write there), the message goes to the next place
instead of getting lost: from the kind to its row, and so on to the default. **Test** sends a card to one place and says
what is wrong with it. The switches mute one kind, a row with the kinds that have no switch of their own, or all.

The same settings as environment variables; what is saved in Settings wins:

```env
DISCORD_BOT_TOKEN=
# Channel IDs: DISCORD_CHANNEL_DEFAULT, and DISCORD_CHANNEL_<NAME> with a name of the table
DISCORD_CHANNEL_DEFAULT=
DISCORD_CHANNEL_FINDINGS=
DISCORD_CHANNEL_SCOPE_UPDATED=
# Webhooks: the default one, and WEBHOOK_<NAME>; WEBHOOK_<NAME>_MUTED=1 mutes
MONITOR_WEBHOOK_URL=https://discord.com/api/webhooks/...
WEBHOOK_SCANS=
```

### Database Backups on Cloudflare R2 (Recommended)

The results of the scans, whole files included, are in the PostgreSQL database: open or download them
from the scan's page. What you need outside the server is a backup of that database. With these values set,
AutoAR uploads one every 24 hours and keeps the newest 14:

```env
USE_R2_STORAGE=true
R2_ACCOUNT_ID=your_cloudflare_account_id
R2_ACCESS_KEY_ID=your_r2_access_key_id
R2_SECRET_KEY=your_r2_secret_key
# A private bucket, used for nothing else
R2_BACKUP_BUCKET_NAME=autoar-backups
# Optional: hours between two backups, and how many to keep
# AUTOAR_BACKUP_INTERVAL_HOURS=24
# AUTOAR_BACKUP_KEEP=14
```

1. Cloudflare dashboard → R2 → Create Bucket, and leave its public access off: a backup holds every
   secret that AutoAR stores
2. Account Settings → API Tokens → Create R2 Token (read+write)

> Or enter all of it in **Settings → System**; a change applies at once. How to restore:
> [Backups & growth](#backups--growth-production).

> **Coming from 7.3 or older with a bucket for results (`R2_BUCKET_NAME`)?** At its first start AutoAR
> brings those files into the database; keep the variable until then. It deletes nothing in the bucket
> and uploads nothing to it any more. The backups need another bucket than this one.

### API Keys for Maximum Subdomain Coverage

All keys are optional but recommended. AutoAR uses whichever are provided.

> Prefer the dashboard: **Settings → Keys** manages these keys (several per provider, **Add** keeps the
> ones that are there) and **Settings → Platforms** the bug-bounty platform accounts (several per platform).
> A stored value wins over the variable of the same name.

```env
# Subdomain enumeration sources
GITHUB_TOKEN=...
SECURITYTRAILS_API_KEY=...
# Several Shodan keys: SHODAN_API_KEYS=key1,key2
SHODAN_API_KEY=...
VIRUSTOTAL_API_KEY=...
CERTSPOTTER_API_KEY=...
# ProjectDiscovery keys (Chaos and PDCP are one list): requests rotate, a key that answers 401, 403 or 429 is skipped
CHAOS_API_KEY=key1,key2,...
FOFA_EMAIL=...
FOFA_KEY=...
URLSCAN_API_KEY=...
BEVIGIL_API_KEY=...
WHOISXMLAPI_API_KEY=...
ZOOMEYEAPI_API_KEY=...
QUAKE_API_KEY=...
FULLHUNT_API_KEY=...
THREATBOOK_API_KEY=...
# Free accounts work only on free.intelx.io, the default; a paid one names its own host
INTELX_API_KEY=...
# INTELX_HOST=

# Bug bounty platforms
# HackerOne: user name and API token
H1_USERNAME=...
H1_TOKEN=...
# Bugcrowd: the _crowdcontrol_session_key cookie
BUGCROWD_TOKEN=...
# Intigriti: researcher API token (INTIGRITI_API_KEY is accepted too)
INTIGRITI_TOKEN=...
# YesWeHack: JWT
YWH_TOKEN=...
# HackAdvisor: programs of further platforms
HACKADVISOR_TOKEN=...
# bugbounty.sa has no API: its programs are read from a Notion database of yours
NOTION_TOKEN=...
BBSA_NOTION_DATABASE_ID=...

# Docker Hub account for the Docker exposure scan: a higher pull limit
DOCKERHUB_USERNAME=...
DOCKERHUB_TOKEN=...
```

The keys of the AI providers are in [AI-assisted security workflows](#ai-assisted-security-workflows).

### Scan Tuning

Rates and thread counts are options of each scan. Timeouts:

```env
# One phase, in seconds; 0 = no timeout. When unset: misconfig 1800, nuclei 1200
AUTOAR_TIMEOUT_MISCONFIG=1800
AUTOAR_TIMEOUT_NUCLEI=0
# A whole scan and a whole root pipeline, 24h when unset
AUTOAR_SCAN_TIMEOUT=24h
AUTOAR_PIPELINE_TIMEOUT=24h
```

> All of them are also in **Settings → Scans & Timeouts**, and what is saved there wins.

**Restarts and deploys don't lose scans.** When AutoAR restarts, scans with a checkpoint
(domain and subdomain workflows, global nuclei sweeps) continue where they
stopped. Every other scan that was running or waiting for a slot starts again from the
beginning, with the same scan id, settings and owner; queued ones go back in the queue.
AutoAR saves how each scan was launched so it can do this. A paused scan stays paused. A nuclei
sweep that was cut off three times in a row without finishing one more batch is left paused too,
because it may be what stops AutoAR; its log says so, and **Resume** goes on after the last
finished batch. A deploy doesn't count. A scan stays failed only when someone was stopping it, or
when its settings weren't saved. The System channel on Discord lists what was resumed, restarted,
left paused, or left failed.

**Pause.** A nuclei sweep over all hosts has a **Pause** button on the Scans page. It finishes the
batch it is running (up to 25,000 hosts), then gives its slot back to the queue. If AutoAR restarts
before that, the sweep is paused then. **Resume** goes on from there, also days or a deploy later.
Other scans have no point to go on from, so they only have **Stop**. Agents do the same with
`scan_control`.

**Run first.** A scan that waits has a **Run first** button, and the launch form has the same as a
checkbox. The scan then goes before all others that wait and does not need a free slot (up to two such
scans run on top of the limit below). If it is a nuclei sweep over all hosts, a running sweep makes
room for it after its current batch, usually within some minutes, and goes on right after it. It stays
first over a restart. Agents use `scan_control action=run_first` or `run_scan run_first=true`.

**Parallel scans.** Settings ▸ Scans & Timeouts ▸ **Parallel scans** sets how many scans run at
once (1–50, default 8); the rest wait in the queue and start in order as slots free up. A
change applies at once without a restart: raising it starts queued scans, lowering it
lets the running ones finish. It is stored as `AUTOAR_MAX_CONCURRENT_SCANS` (also settable
with the MCP `settings` tool).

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
### Scan Nodes

Hosting providers suspend servers that send scan traffic. **Settings ▸ Scans & Timeouts ▸ Scan Nodes**
(or MCP `scan_nodes`) lets other servers run the scans, so that this one does not.

- A node needs SSH with a key, Docker and about 5 GB of free disk. AutoAR downloads its own image there,
  in the version that runs here, and removes the one it downloaded before.
- While at least one node is on, **every scan of the Scans page runs on the nodes** and none on this server.
  If no node can take a scan, the scan fails and says why; it does not fall back to this server. With all
  nodes off, scans run here again.
- Logs, live hits and result files come back while a scan runs, and nothing stays on the node. Cancel stops
  it there. A nuclei sweep sends one batch after the other, so Pause and Resume work as always.
- A node runs one nuclei sweep over all hosts at a time, or up to four if you say so on its row. Each needs about
  1 GB of memory and half a processor core. The other sweeps wait for their turn, and the Scans
  page shows how many hosts each has done.
- Each scan gets a database login of its own through the SSH connection. It reads and writes targets,
  subdomains and ports, and is dropped after the scan. It cannot read settings, users, findings, platform
  accounts or money. The API keys a scan uses (Shodan, GitHub …) go with it, so use servers you trust.
- A new node without a key uses the key of the node added last, so several servers with the same public key are
  added by name and address alone.
- The SSH keys are stored encrypted, which needs `AUTOAR_HUNT_SECRET`. A node whose host key changes is
  refused until you remove it and add it again.
- **Docker Exposure** reads images here, because that takes up to a gigabyte of memory each; only Docker Hub,
  GHCR, Quay, GitHub and the providers of found keys see this server. What goes to a target's hosts leaves
  from a node, through its SSH connection (`AllowTcpForwarding`). Without a node that works they are not asked.
- Still sent from this server: hunts, the monitors, the fingerprinting of live hosts and re-checks of findings.

`AUTOAR_NODE_IMAGE` names another image, for example your own build.

### Dashboard Settings

The **Settings** page is the primary way to configure a running instance. Members have every tab except **Keys**, **Users** and **MCP Server**. Its tabs:

| Tab | What you manage |
| --- | --- |
| **Platforms** | Bug-bounty accounts, several per platform (HackerOne, Bugcrowd, Intigriti, YesWeHack, BI.ZONE, bugbounty.sa, Cantina, JetBrains), each with **Test**, **Edit** and a switch. |
| **Keys** | The keys of ProjectDiscovery, Shodan, HackAdvisor and Docker Hub, the subfinder sources, and Binance and Bybit for Money. |
| **AI Providers** | The active provider and the fallback order, keys, model and quota of each provider, the API keys and plans of Claude among them, and the plans that hunts use. |
| **Notifications** | The Discord bot, and a channel or webhook for each kind of message, with mute and test. Each row opens into its kinds; one without a channel follows its row. |
| **Scans & Timeouts** | Parallel scans, the time limit of a whole scan, timeouts per phase, and nuclei threads (10–250, default 150). Your hunter ID and the proxies. |
| **Report Templates** | Markdown templates for your reports. |
| **Users** | Dashboard accounts, passwords and the activity log. |
| **System** | How the server is doing, and the [backups](#database-backups-on-cloudflare-r2-recommended): Cloudflare R2 account, bucket, schedule, list and restore. |
| **MCP Server** | The admin's MCP token and the member tokens. |
| **Integrations** | The Gmail accounts and researcher addresses hunts sign up with, and whether hunts may read all mail there. |

**Edit** opens the fields of a row; switches and lists are saved at once. Secrets are masked and show only
whether they are set; a blank field keeps the stored value. An admin's copy button gets a stored secret
back, and each copy is in the activity log.

</details>

---

## Results Directory Structure

The tools write to `./new-results/`:

```
new-results/
├── <domain>/
│   ├── subs/
│   │   ├── all-subs.txt            All discovered subdomains
│   │   └── live-subs.txt           Alive hosts
│   ├── ports/
│   │   └── ports.txt               Open ports per host
│   ├── urls/
│   │   └── all-urls.txt            Collected URLs
│   ├── vulnerabilities/
│   │   ├── nuclei-*.json           Nuclei findings
│   │   ├── js/                     js-endpoints.txt, js-secrets.txt, js-clientside.txt
│   │   └── dns-takeover/           Takeover candidates
│   ├── misconfig/
│   │   └── misconfig-scan-results.txt
│   ├── backup/
│   │   └── fuzzuli-results.txt     Discovered backup files
│   └── wp-confusion/               WordPress confusion results
├── s3/<domain>/                    S3 bucket scan results
├── github/repos/<repo>/            GitHub scan of a repository
├── github/orgs/<org>/              GitHub scan of an organization
└── <scan id>/                      JSON results of one scan
```

Each file is stored in the database right after it is written, compressed, and the same content only
once. The scan's page and the download read it from there when the folder is gone.

---

## AI assistant integration

MCP-compatible AI assistants can control the authorized reconnaissance pipeline through natural language:

> *"Scan all subdomains of example.com and check for DNS takeovers"*
> *"Run a full domain scan on example.com and share me the results"*
> *"Check if api.example.com has any JavaScript secrets"*

For this, connect the assistant to the dashboard's MCP server, `POST /mcp`, with a token from **Settings → MCP
Server** (see [Authenticated dashboard server](#authenticated-dashboard-server)). `autoar mcp` only reads the
results that are there and starts no scan.

---

## Docker and Compose deep dive

<details>
<summary><b>Open architecture, profiles, volumes, and container configuration</b></summary>

### Architecture and internal structure

[How AutoAR works](#how-autoar-works) shows the parts and how they work together. In the code they are here:

| Folder | What is in it |
| --- | --- |
| `cmd/autoar/` | The entry point of the one binary |
| `internal/cmd/` | The commands of the CLI |
| `internal/api/` | The API, the dashboard (`ui/`), the MCP server, scan handling and the background jobs |
| `internal/scanner/` | The scanners and the two full workflows, `domain` and `subdomain` |
| `internal/db/` | Everything that is read from and written to PostgreSQL |
| `internal/aiagent/`, `internal/brain/` | The AutoAR Agent of the dashboard and the AI providers |
| `internal/huntengine/` | The connection to the hunt engine |
| `internal/dbbackup/`, `internal/r2storage/` | The database backups |
| `internal/utils/` | Shared helpers |
| `artex/` | The hunt engine, a Go module of its own with its own pages |

---

The repository includes a multi-stage **Dockerfile** and a **docker-compose.yml** that manages the API server (which also serves the Dashboard UI) and, as optional containers, PostgreSQL and the hunt engine with its helpers.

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
| `jepa` | `jepa` | [Optional part](docs/HUNT_ENGINE.md#the-world-model) of the hunt engine |

**Example:**
```bash
# Run the API + dashboard together with a local PostgreSQL container
docker compose --profile localdb up -d
```

### Path Mapping & Volumes

`docker-compose.yml` mounts into the `autoar-api` container:
- the `results-data` Docker volume at `/app/new-results` (scan outputs)
- `./regexes` at `/app/regexes`, read-only
- the Docker socket, meant for DNSReaper. AutoAR skips DNSReaper inside the container, so you can remove
  this mount

The Nuclei templates and wordlists are part of the image.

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

The Docker Compose file has one (`--profile localdb`), see [Installation](#installation). `DATABASE_URL` works in place of
`DB_HOST`, and `DB_HOST` can be a host name with `DB_PORT`, `DB_USER`, `DB_PASSWORD` and `DB_NAME` beside it.

### Using Supabase (Free Cloud Postgres)

1. Create a project at [supabase.com](https://supabase.com)
2. Get connection URI from Settings → Database
3. Use the pooled connection string:
  ```env
   DB_HOST=postgresql://postgres.xxx:password@aws-eu.pooler.supabase.com:6543/postgres?sslmode=require
  ```

### Backups & growth (production)

- **Backups:** with the [R2 values](#database-backups-on-cloudflare-r2-recommended) set, AutoAR uploads a dump
  to your private bucket every 24 hours and keeps the newest 14. **Back up now** in **Settings → System** or
  `autoar db backup --upload-r2` makes one at once. With `AUTOAR_HUNT_PG_DSN` set, the hunt engine's database
  is backed up in the same job as its own file.
- **Restore:** a new, empty AutoAR with the same R2 values offers the newest backup in the dashboard, and takes
  it by itself at the start with `AUTOAR_AUTO_RESTORE=true`. On the command line `autoar db restore --yes` does
  it; restart AutoAR afterwards. Stop the hunt engine before you restore its database with
  `autoar db restore --key autoar-hunt-db/<name>/<time>.dump --yes --force`.
- **Growth:** `subdomains`, `scan_artifacts`, `scan_files` (with the files of findings) and `monitor_changes` grow without bound by design.
  On long-running instances, delete old scans periodically and run `VACUUM`/`pg_repack` on Postgres —
  800k+ subdomain rows are normal for active targets.

</details>

---

## Troubleshooting

<details>
<summary><b>Open common setup and runtime fixes</b></summary>

### No terminal logs?

Without `LOG_JSON` the API server logs as JSON, and only to a file (`LOG_FILE`, default `api.log`).
`LOG_JSON=false`, as in `env.example`, also prints the log to the terminal:

```bash
# With Docker; LOG_LEVEL=debug in .env shows more
docker compose logs -f autoar-api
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

### Backups to R2 Not Working?

1. Check that `USE_R2_STORAGE=true` and `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_KEY`,
   `R2_BACKUP_BUCKET_NAME` are set
2. Check that the access key may read and write objects in that bucket
3. `R2_BACKUP_BUCKET_NAME` must not be the bucket in `R2_BUCKET_NAME`: AutoAR refuses that one

### Database Connection Refused

Ensure:

- The DB_HOST URL is correct and the server is running
- Network allows connections (firewall rules, VPN)
- For Supabase: use the **pooler** (port 6543) not the direct port (5432)

### Program/Scope Fetches Fail with 401

AutoAR logs `[PROGRAMS] Intigriti fetch failed: ... (401)` (or similar for other
platforms) when a stored platform token expired or was rotated. Fix it in **Settings →
Platforms** — edit the account, paste the fresh token, and use **Test** to verify. Stale-token failures
don't clear existing cached programs (last-known-good scope is preserved).

### Scan Results Missing After a Redeploy

The results and files of the scans are in the database: check that PostgreSQL has a persistent volume.
The copies on the disk, under `/app/new-results` in the container, survive only with a volume of their own.

</details>

---

## GitHub releases

The application version is defined in [internal/version/version.go](internal/version/version.go) without a `v` prefix. To publish a release:

1. Update `const Version` and commit the change.
2. Run `./scripts/tag-release.sh vX.Y.Z` from the repository root.

The script pushes the current branch and an annotated tag. The [release workflow](.github/workflows/release.yml) builds Linux binaries, attaches archives, generates release notes, and publishes `ghcr.io/<owner>/autoar` and `ghcr.io/<owner>/autoar-hunt` for the tag.

To rebuild both images for an existing tag after a failed Docker job, run the **Release** workflow manually with that tag. This does not move the tag or recreate the GitHub release.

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
modified copy of ARTEX, also AGPL-3.0. The [mobile auditors](#mobile-application-auditors) are Sandeep Wawdane's work
under CC BY-NC-ND 4.0. [NOTICE.md](NOTICE.md) lists the copyright holders. Releases up to v6.2.1 were
published under the MIT license and stay available under it.

---
[GitHub repository](https://github.com/h0tak88r/AutoAR)

