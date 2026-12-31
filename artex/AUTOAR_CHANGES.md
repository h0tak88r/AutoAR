# Changes in this copy of ARTEX

This is a modified copy of [ARTEX](https://github.com/BaaRai/ARTEX), at its commit `1e13d21a` of 31 December 2026, changed on
2026-12-31 to run as the hunt engine of AutoAR. It stays under the GNU AGPL v3 (see `LICENSE`). The file `UPSTREAM` holds the id
of the last commit of the original that was looked at.

**The agents are the original's.** Their number, names, roles, goals, prompts, tools, skills, triggers and order of work are not
changed. `server/original_test.go` compares them with texts and tables recorded from the original (`server/testdata/original-*.txt`)
and fails on every difference outside its short list. `scripts/merge-artex.sh` of AutoAR brings in newer commits of ARTEX, then
`scripts/record-original.sh` records them again, from the commit in `UPSTREAM`: the last one that was brought in.
The texts of the agents are in the database. A start brings those of an earlier version up to date (`db/earlier-texts.txt`, which
`record-original.sh` extends) and takes back what AutoAR v7.0.0 had changed (`db/autoar_v700.go`); what an admin changed stays,
also where ARTEX replaces a prompt once after an update (`seedOrchestrationTools`).

What an agent can read of ours: a few lines about the network it is in (`agent/netguard.go`), the notes `[Scope guard]` and
`[Delete check]` below the output of a command that was refused, what `network_access` answers behind the scope guard, a note
below the description of `ask_operator` in a task in Turbo mode (`server/autoar_person.go`), what `Skill` answers about a skill
that is not offered (`server/autoar_offer.go`), a skill of yours that fits a check (`agent/autoar_start_skill.go`), four sentences about the reservation of a host in what its tools answer
(`intercept/autoar_lease_queue.go`, `intercept/autoar_soft_call.go`), the notes at the end of "What the agents know" below and one message to a check that was put back for it (`server/autoar_lease.go`), the first
check that AutoAR gives a task, the data of its task, the tool `signup_mail` in a task that may sign up, the tool
`browser_session`, `operator_browser` and `captcha_solve` of its workers, and the tools `autoar_records` and `autoar_scan` in one that AutoAR started on a program and not
as a blind hunt.

Most of the rest applies only when `AUTOAR_HUNT_SECRET` is set; the scope guard has its own switch, `ARTEX_SCOPE_GUARD`.

## Around the agents

- **Sign-in** (`server/autoar_identity.go`): only requests signed by AutoAR are accepted. The password login answers 404.
- **Roles** (`server/perm`, `server/autoar_members.go`): a third permission, `Admin`, covers configuration, stored secrets, and code or
  network access outside a task. Members have it too, except for the MCP servers and what only AutoAR asks for (`closedToMembers`). A
  fourth role, `reader`, has no `Admin` route, and every answer to it is masked: AutoAR asks in it for texts that others read, such as
  those of findings. Passwords of test accounts are masked there, and a note or link that may hold one.
- **Menu** (`web/src/app/(main)/layout.tsx`, `web/src/app/(main)/_components/sidebar`): AutoAR's own menu and pages lead to
  the pages of the original (`internal/api/ui/pages/hunt-engine.js`); what is left at the top of a page is the company, the search and the language.
  The bar about target approvals and Turbo (`target-gate-posture-banner.tsx`) can be closed; it comes back when there are more such hunts.
  A hunt without a time limit has no "+15m" button (`timeout_seconds` in `TaskDTO`).
- **Cost** (`db/autoar_cost.go`, `server/autoar_cost.go`, `web/src/components/autoar-cost.tsx`): what the model calls of a hunt cost, in the list of hunts and
  on the tab Overview (`cost` in `TaskDTO`). It is worked out from the tokens of each call and DeepSeek's list price at its hour,
  or what Vercel and Command Code's MOAT charge. Calls on the Claude plan and of models without a known price are only counted.
- **Typed keys** (`server/typedkey`, `server/autoar_typed_keys.go`): what looks like a key an admin typed into a tool, a skill or a
  prompt is shown to a reader as `[hidden]`; which ones there are is kept in the encrypted setting `autoar_typed_keys`.
- **Bodies for readers** (`autoar_bodies.go` in `server` and `traffic`): bodies are stored as they were sent. A reader gets them
  decoded and masked, with a head that fits; one that does not decode whole is refused, and an export says so in its place. So is a
  gzip file with a password in it, also one of the workspace. Everybody else gets them byte for byte. The page of one proof reads its bodies
  without the evidence lock (`readBinding`).
- **Readers' searches** (`autoar_search.go` in `server`, `db` and `traffic`): what a reader finds, how much it is and its order go by
  the texts as they are shown, never by what is hidden in them. Of the traffic with something hidden in it, they search the newest 64 MB.
- **Models** (`server/autoar_model.go`, `llmrec/live.go`): requests to AutoAR carry the task, the agent and the role of the person they
  are for; its address is the one private model address that is allowed. AutoAR binds a model to the planner and the goals; every other
  agent, the summaries and the approvals use the default one, or what an admin chose for that task or chat. The Dreamer
  uses the profile named "AutoAR brainstorm" (`db/dreamer_background.go`). The page Agents has the provider and the model of each agent
  (`web/src/components/autoar-agent-model.tsx`) in the place of the original's choice of a profile; AutoAR keeps them. A task that starts gets the status `running`
  (`server/goals.go`): ARTEX leaves it at `created`, and AutoAR counts the hunts that run by it. The planner follows up after every
  step: ARTEX's switch `plan_quiet_mode`, on in the original, is off for a new task (`server/autoar_create.go`). The takeover by a second
  model (`server/stall_escalation.go`) and the workers that compete on a stuck goal (`server/tournament.go`) are off as in the original: AutoAR
  passes no `ARTEX_ESCALATION_…` or `ARTEX_HYPOTHESIS_…` and never sends their fields. Arguments a model wrote as text get the type of the tool's schema
  (`llmrec/arguments.go`).
- **Creating a task** (`server/autoar_create.go`): `POST /api/tasks` also takes `constraints`, `scope`, `credentials`, `identity` and
  `signup_grant` and stores them before the first agent starts. `first_check` is a check that runs before anything else is planned: AutoAR
  sends one to a hunt that needs test accounts (`internal/api/hunt_accounts_first.go`). With `scope`, a host that only the goal names is not opened, and the
  first asset is read from the goal alone. An entry of `scope` can have a `use` (`db/autoar_scope_reach.go`): `reach` opens it and leaves it out of the coverage
  (`source` auto, approved, and `opened_at_start` of migration `0066_scope_opened_at_start.sql`, by which the scope guard knows it from a row that Turbo approved),
  and `count` counts it and opens nothing. AutoAR's quick hunts cover one address of a program with it. The form has one more field, the program, with the date its scope was read, and a task
  template keeps it. With a program the form has no CTF mode, which AutoAR refuses there: it turns off the pacing for live targets.
- **Import of test accounts** (`web/src/app/(main)/function/tasks/_components/account-file.tsx`): beside **Add**, a button for a `.txt` or `.csv`
  file. AutoAR reads and saves it (`internal/api/hunt_accounts_file.go`, `hunt_accounts_import.go`); the page shows what was read and ticks what
  was saved.
- **Start later** (`web/src/app/(main)/function/tasks/_components/start-later.tsx`): a hunt on a program can get a date, a time and a repeat.
  The form then goes to AutoAR, which keeps it and starts the hunt (`internal/api/scan_schedule_hunts.go`); the engine knows nothing of it.
  `?schedule=<id>` opens the form with a stored schedule.
- **Test accounts of a task** (`web/src/app/(main)/function/tasks/detail/_components/saved-accounts.tsx`): while a hunt has not ended, an
  admin adds an account that AutoAR has for its program. The page names it to AutoAR, which sends it to `POST /api/tasks/{id}/credentials`.
  Where a blocker can be settled with an account (`account`, by `Blocker.WantsAccount`), the same is offered beside it, and the answer goes with it.
- **Copying to AutoAR** (`server/autoar_updates.go`, `db/autoar_updates.go`): `GET /api/autoar/updates` gives the coverage, the credentials agents
  wrote on assets, the accounts they saved with `save_task_credential`, and the news, to AutoAR itself and to nobody else.
  The news (`server/autoar_news.go`, `db/autoar_news.go`) is what AutoAR tells people: the tasks that are not over and, with
  `ended_after`, those that ended since then, the open questions, the blockers and the approvals that wait. The blockers, and which
  host and which question of a task at work is told, come from `Store.Blockers`, so each need is told once.
  A saved account is also kept in `task_credential_history`, where it stays when its hunt is deleted. `GET /api/exploration/agents` lists the agents at work, `GET /api/llm/answered` the model that
  answered a session last.
- **Blockers** (`server/autoar_blockers.go`, `db/autoar_blockers.go`, `db/autoar_needs.go`): `GET /api/tasks/{id}/blockers` lists what waits
  for a person: a question of a worker, a host that waits for a click, a check that ended with an error, and a fact with the outcome
  `blocked` that names something a person can give. A fact about what the target does not offer, that only waits for the reservation of
  its host, that the hunt gets by itself, or that a later result replaces, is left out, by careful rules on its text; what is unclear is listed. Checks with the same need are one entry (`same`), and
  one answer closes them. `Store.Blockers` is the one source for all of this. The tab Broadcast shows them on top and takes the answer with `POST /api/tasks/{id}/blockers/{node}`; a host is
  decided as every approval is. The answer goes to the worker as a message, or to the planner as a hint of a person. A hunt that is paused, queued or over is not started by it: the worker gets the answer when its intent runs next.
  A blocker that asks for one closed host names it (`host`), several stand in `hosts`. The answer opens one with `open`, and the others wait on, or all
  that the person picks with `open_hosts`: a target request that a person makes and
  allows at once (`Interceptor.OpenRequest`, `by_person` in its audit), so it also works with the target gate off, with the checks and the
  history of every approval. `attachments` are files that the chat's upload took. `signups` marks a blocker about used-up sign-ups.
  A step whose blocker a person answered is not in the original's list of tried approaches (`db/dead_ends.go`), which tells the agents not
  to repeat them.
  An answer keeps who gave it, and a second one to the same blocker is refused with the time and the name of the first. An admin can take one back (`db/autoar_reopen.go`, `server/autoar_reopen.go`, `reopen` in the
  same request): the hint of the old answer is used up and says so, and the planner reads that it no longer holds. A worker that records as blocked what a person answered
  before gets that answer once, and a need that was closed as not needed is not listed again.
- **Requests nobody can use** (`intercept/autoar_dead_name.go`, `intercept/autoar_ended.go`, `server/autoar_unreachable.go`, `server/autoar_ended_requests.go`): a host of the
  program's own domains that has no DNS entry or a private address only is refused to the agent at once, and one of another domain when a person allows it, because a look-up
  before that could carry data out. The waiting request of a tool call is closed when its intent ends; one for a host stays, since other intents may need it.
- **Virtual hosts** (`intercept/autoar_virtual_host.go`): a request to an address in scope may carry a `Host` header or server name that is internal or that nobody owns.
- **Checks for people** (`server/autoar_challenge.go`): a worker that records a fact as blocked by one is sent to the lent browser of the task first, once. Nothing solves such a check.
- **Coverage cells that cannot be tested** (`agent/coverage_proof.go`, `agent/autoar_unreachable.go`): a surface may be an address range, and a host without a reachable address closes its
  cells as `not_applicable` when the engine's own look-up says the same.
- **Reservation of a host** (`intercept/autoar_lease_queue.go`, `server/autoar_lease.go`, `db/autoar_lease.go`): as in the original, one
  check at a time changes a host. There the first one keeps it until its run ends, because every tool call renews its lease. Here the
  others stand in line, and a holder that has sent no change for two minutes (`LeaseHandOver`), and has none running, passes it to the
  best of those that want it now: the highest priority first, then the one that came first. One wants it for ten seconds after it asked
  (`askedLately`), a check that was put back for it as long as it waits. A command in the background counts as running. One that sends a part of itself to the
  background with `&`, `tmux` or the like, Monitor and the interactive shell keep the host until the check ends, because nobody sees their
  end. A call that may change something and does not say so, like a script or a click in the browser, counts as a change of every host
  that its check has (`intercept/autoar_hidden_change.go`); only its reservation is touched, it is refused for nothing else. The former
  holder is told with its next request to the host or its next such call, and a check whose host another one had since it last read it has
  to send a read-only request before its next change. That holds over all its runs: one that goes on from its transcript hears who had its
  host meanwhile, and after the engine was started again, which forgets that, it has to read every host again first. AuthMatrix and the
  probes say it in `stopped`. A run that lost its claim frees its hosts like any other, unless the check runs again in this engine.
  `claimNext` starts one check that will change a host besides the one that has it (`RoomFor`), and passes over more of them. A check that
  says it only reads (`onlyReads`) starts freely, whatever `wait_for_lease` says; for any other one that flag or its text counts, by the
  original's test. The original's ranking of the checks (`server/puct.go`) leaves out those that have to wait, too. A
  check whose run ends without a host it was refused, and that recorded nothing after that or a blocked or incomplete fact about the host, or with a blocked fact about the reservation of a host that it did not have after it
  wrote the fact, goes back to the queue, at most three times (`lease_tries` in its payload). It goes on from its transcript when the host
  is free, and until then no new check of no higher priority starts that would stand in line for that host; the blocked fact is dismissed, with the reason in
  `dismissed_because`. When a hunt starts or resumes, the finished checks that had only waited for a reservation go back the same way, unless a
  later check names that fact (`#<id>`) and so goes on with it.
  A POST that signs in, renews a session or searches needs no reservation (`intercept/autoar_soft_call.go`), when its method and its path stand in the
  call; the baseline is still asked for. Two sign-ins on one host with the same account, or with one that the call does not name, do not run at once.
  Hosts that are only a value in a change are not reserved (`intercept/autoar_named_hosts.go`). The original refuses a new check for a reserved host
  that does not say `wait_for_lease`; here it is taken (`agent/task_brief.go`).
- **Weak checks** (`server/autoar_lease.go`): at most two of up to four workers, or three of more, work on checks of priority 5 or less, unless no better
  one was made for ten minutes. This is on only behind AutoAR (`Engine.unattended`).
- **Questions in Turbo mode** (`server/autoar_person.go`, `db/autoar_person.go`): ARTEX delivers none there. What only a person can settle
  (a CAPTCHA that is shown, a code on a phone, a second factor, a sign-in, a mailed code or link that `signup_mail` cannot use) is delivered as without Turbo, and only that
  intent pauses. After 30 minutes, which count only while the task runs, the sweep of expired claims opens it again, and its worker is told
  once that nobody answered. A person who reruns the intent can be asked again (`db/exploration.go`). The places in ARTEX's files:
  `server/ask_operator.go`, `server/assembly.go`, `server/engine.go` and `server/manager.go`, a line each. ARTEX's own text of the tool stays.
- **Hosts on request** (`server/autoar_hosts.go`, `db/autoar_hosts.go`, `intercept/autoar_host_ask.go`): behind the scope guard ARTEX's
  `network_access` opens the approval request that the target gate already has, for one host on every port, and answers at once
  (`agent/network_access.go`, `agent/netguard.go`). A person's click opens the host for that task; Turbo opens none. The
  request is the same with the target gate off, and switching the gate off leaves it open. A host that a rule or
  the program excludes, a private address and the hosts that are always closed get no request. `WebFetch` of a hunt opens none either
  (`TARGET_CLOSED`): it goes where the guard lets a command go, and any other host is refused without a wait
  (`intercept/target_request.go`, `intercept/target_gate.go`, `guard/guard.go`).
- **Approve new hosts automatically** (`auto_open_hosts`, `server/autoar_open_hosts.go`, `Interceptor.OpenAutomatically`): off for every task. When a
  person switches it on for one, a host asked for with `network_access`, or one the scope guard asks for because the program lists a pattern, opens at
  once with the checks and the pin of a click. The records show it as decided by `automatic`, and the activity of the task notes who switched it. What is
  excluded, blocked, private, always closed or AutoAR itself stays closed, and so does what a person refused; what a person closed again waits for a
  click. Whoever may approve a host may switch it on, and only while the scope guard runs.
- **Two modes** (`tasks.bug_hunt`, `agent/autoar_bug_hunt.go`, `server/autoar_bug_hunt.go`, `db/autoar_switches.go`): off, which AutoAR's pages call Pentest, is the
  original's way: every weakness is tested and recorded. In the mode Bug hunt the planner and the workers read, before the constraints, to leave out what can only end
  in a low and to follow one only as a step to something worse; `report_finding` registers no low, unless its CVSS vector rates it higher; and no sweep of the
  routes next to a finding starts from a low. The places in ARTEX's files: a line each in `agent/planner.go` and `agent/worker.go`, two in `agent/tools.go`. When the
  mode cannot be read, everything is recorded. A person can change it while the task runs (`PATCH /api/tasks/{id}`), and its activity notes who did. AutoAR starts new runs as a Bug hunt.
- **No accounts** (`tasks.no_accounts`, `agent/autoar_no_accounts.go`, `server/autoar_no_accounts.go`, `db/autoar_switches.go`): off for every AutoAi run until a person turns it on. The planner and
  the workers then read that the program allows no accounts and test only what works without signing in; `signup_mail`, saved sign-ins, `browser_session` and a question to a person about an account answer one sentence, and a blocker that wants an account is not listed, while a question to a person stays possible. A person can change it while the task runs (`PATCH /api/tasks/{id}`), and its activity notes who did.
- **What cannot work here** (`server/autoar_offer.go`): an agent is not offered `path_access` and the tools that record a tunnel
  (`register_pivot`, `list_pivots`, `remove_pivot`) without the sandbox, whose proxy alone sends connections into one, and seven skills
  that lack a program, an MCP server or a private network. An MCP server that waits for its skill (`server/mcp_lazy.go`) counts as there.
  This is decided for each run; the tables and the skills stay the original's. `ghidra_*` without Ghidra the original leaves out itself. `GET /api/skills` says the reason in
  `not_offered`, and the page Skill shows it. The places in ARTEX's files: `server/assembly.go` and `server/server_mgmt.go`.
- **A check starts with the skill that fits it** (`server/autoar_fitting_skill.go`, `agent/autoar_start_skill.go`): a skill whose header has the
  field `fits`, a list of words, is put into the instructions of a check that clearly fits it, before the intent, which wins where the two
  differ. The choice compares words and asks no model. The activity of the task and the usage of the skill note it. No skill of the original
  has the field, so the agents of a new installation read what they read before. One line each in `agent/assembly.go`, `agent/worker.go` and
  `server/assembly.go`.
- **Assets shared with AutoAR** (`server/autoar_assets.go`, `db/autoar_assets.go`): what AutoAR knows about hosts is put into the assets of a
  task with the source `autoar`, with `known_hosts` when it is created or later with `POST /api/autoar/assets`. `GET /api/autoar/assets` gives
  what tasks recorded. The fields are in AutoAR's `docs/HUNT_ENGINE.md`. An asset that only AutoAR knows starts no work: coverage, the
  frontier, the planner's attack state (`db/attack_state.go`), its "is there anything new" and the check before a task finishes (`FoundInScope`) leave it out until an agent records
  it or an intent is about it, and its traffic is not deleted with a task (`onlyAutoARKnows`). `list_assets` also finds what AutoAR or the task's agents put there under a wildcard such as `*.eu.example.com`.
- **Graph in Safari** (`web/src/app/globals.css`): the canvas is one graphics layer and its dashed lines stand still. The moving cards
  of the agents above it made WebKit's page process crash.
- **Scope approval** (`web/src/lib/scope-approval.ts`): no question for a host under a domain that is granted already.
- **Errors of an MCP server** (`mcphttp/client.go`) name its host, not its whole address: that can hold a key.
- **Callbacks** (`server/autoar_callbacks.go`): the tool `dnslog` uses addresses of AutoAR. The settings have no section for a DNSLog server,
  and none for one SSRF address of all hunts: an address a program asks for belongs into the rules of its hunt.
- **Sign-ups** (`server/autoar_signup.go`, `db/autoar_signup.go`): the workers of a task with a `signup_grant` have one more tool,
  `signup_mail`. It asks AutoAR for an address to sign up with on the target, and for the mails to it. When the admin has opened all mail
  to hunts in AutoAR's settings, it also asks for the mails to any address and searches with words. AutoAR decides on all of it, also how
  many addresses a task gets: 5 at first, and more when an admin allows it there. The answer says how many are left. The tool
  is in no table and bound to no agent. The form has a box for it, which only an admin sees, once a Gmail is connected.
- **Records of the program** (`server/autoar_records.go`): the planner and the workers of a task that AutoAR started on a program have
  one more tool, `autoar_records`, which reads AutoAR's findings and tests of that program, its notes and policy, fitting CVEs, client-side
  leads, changes the monitors saw, report titles, and which test accounts the task was not given. AutoAR decides whether the task may, which
  program it is and what is shown (`POST /internal/hunt/records`). With it comes `autoar_scan` (`server/autoar_scan.go`), which has AutoAR
  ask the public sources for names and URLs of a domain, as they are closed for the task unless an admin opened them for every hunt. The tools are in no table and bound to no agent. The planner and the
  chat of a task look the same to `hostTools`, so `server/assembly.go` tells it the agent's key: one line.
- **What the agents know**: with a model window of 256K tokens or more a worker starts with up to 40 facts in place of 12, those on its own host, route
  and account first, and all findings of the task in one line each (`agent/autoar_projection.go`); with a smaller one it is the original's selection.
  The action `known` of `autoar_records` gives the facts and findings that all checks of the task recorded about a host, next to AutoAR's from before
  (`server/autoar_known.go`, `agent/autoar_known.go`, `db/autoar_known.go`). `traffic_get` says how many bytes of a long side are left and with which id the next
  part comes (`traffic/autoar_get.go`). The result of a shell or Python command names the exchanges recorded for it (`traffic/autoar_own.go`); the detectors of
  loops compare the result without these lines (`agent/capture.go`).
- **Summaries** (`agent/autoar_summary.go`): the original takes whatever the model answers as the summary of a long conversation. Here one that was cut
  off, refused or is empty is asked for again with more room, up to four times. When none is whole, the run goes on with the conversation it had.
- **The whole queue in the overview** (`agent/autoar_planner.go`): `graph_overview` and the planner's first message name every waiting check with id,
  priority and a short text, in a fixed order, under 28,000 bytes, and say what they left out. The original showed 30 checks and an answer that was cut.
- **Which signals become leads** (`server/autoar_signals.go`): a read that changed after a refused request is no lead when the request could not change
  anything, when the session was over or the server in trouble, or when only ids, times and the order of lists differ. One slow answer alone is none
  either. There is one lead per host and route, and none after a finished check has answered it.
- **The planner rests while enough waits** (`server/autoar_plan_pause.go`): no new round while 16 or more checks with priority 6 or more wait and nothing new
  was recorded, for at most 30 minutes. Whatever a person does starts a round.
- **Follow-ups of a finding first** (`agent/autoar_planner.go`): a check that the planner derives from a finding of this task gets at least priority 8, up to
  three waiting ones per finding. A finding that was put aside lifts none.
- **Warnings and gates** (`agent/reassessment.go`, `agent/autoar_gate_routes.go`): "too shallow" is not said while four or more checks are open or running. A
  constant gate stands in the way of checks on its own route only; the original looked for its path anywhere in the text.
- **Hosts and limits** (`server/autoar_limits.go`): AutoAR hands over the hosts every task may reach and the limits of a task and of an
  intent (`PUT /api/autoar/limits`, only signed by AutoAR's service). They count before `ARTEX_SCOPE_ALLOW_HOSTS`, `ARTEX_TASK_BUDGET_*`
  and `ARTEX_INTENT_BUDGET_*`, which count again when one is handed over empty. Running tasks get the hosts at once. Their
  limits are kept in memory: the ones saved now count for them after a restart of the engine, and for an ended task when it goes on, both
  with what was already used. `BudgetsFrom` in `agent/budget.go` reads them as `BudgetsFromEnv` does, and `Has` there compares them.
- **Connectors** (`server/autoar_connector.go`, `intercept/autoar_connector.go`): `POST /api/mcp/test` tries an MCP server, names its tools
  and never repeats its token. A tested command runs as a user of its own that reaches only the hosts every task may reach. A call to one AutoAR marks sensitive needs an admin's approval, whichever agent makes it and also in Turbo mode. The
  rules also meet an MCP tool an agent calls by its own name instead of through `ExecuteExtraTool`.
- **MCP servers** (`server/autoar_mcp.go`, migration `0062_mcp_description.sql`): the timeout of a server also holds for commands and SSE, one that does
  not start is given up after a minute, and its description stands in the prompt of the agents that have it. A server that is only connected when its skill
  is loaded gets the same minute (`server/mcp_lazy.go`). A command behind the scope
  guard trusts the certificate of the recording proxy.
- **End of a run** (`server/autoar_end.go`, `db/autoar_end.go`): 1000 checks, then a pause. While no model answers, hunts wait instead of failing.
  ARTEX stops checking after a few rounds that could only wait; what the hunt asks a person stays open all the same (`db.WaitForPerson`).
- **Restarts** (`server/autoar_resume.go`): running tasks resume one after the other; one that comes back three times without progress is
  paused, and one that the server stopped in before all its settings were stored is removed (`server/autoar_create.go`). `start.sh` ends what a crashed engine left running. After a restart, when a model answers again and when a hunt ends, the report
  writer starts once more, with ARTEX's own message, for findings of the last three days without a report (`server/autoar_reports.go`).
- **Retention** (`server/autoar_retention.go`, `traffic/autoar_cap.go`): a cap on recorded traffic, and old working data of ended tasks.
- **Linked browser** (`server/autoar_session.go`, `db/autoar_session.go`): ARTEX's extension and its route are gone. AutoAR's own
  extension links a browser to one hunt. AutoAR asks `POST /api/autoar/browser-scope` which hosts are in the scope of a hunt, as the
  scope guard decides it, sends the traffic of a tab to `POST /api/traffic/ingest`, and leaves the planner one hint for each new site
  with `POST /api/autoar/browser-hint`. The workers of every hunt have one more tool, `browser_session`: what the browser sends now to
  a host in scope, or that none is linked, so that a check which runs already can use a browser linked later. It is in no table and bound to no agent. What it shows is hidden from a reader like the password of a test account,
  and so are the cookies and the `Authorization` header of a recorded tab.
  The page of a hunt links a browser under Credentials (`web/src/app/(main)/function/tasks/detail/_components/linked-browsers.tsx`).
- **Lent browser** (`server/autoar_operator_browser.go`): the operator can let the workers of a hunt work in their own Chrome, with a switch in
  the same extension. The tool `operator_browser` hands one step at a time to AutoAR, which gives it to the extension and gives back the page, on
  hosts in scope only. A work has tabs of its own there and can go on in one that the operator has open in scope (`tabs`, `switch`). The target gate reads the address that `goto` opens as it does for `WebFetch` (`intercept/target_extract.go`). A CAPTCHA is left to
  the person. These requests do not come through the recording proxy, so the delete guard, the pace and the identity header do not see them.
- **CAPTCHA solver** (`server/autoar_captcha.go`): the workers of every hunt have one more tool, `captcha_solve`, for a CAPTCHA
  that is really shown or a form that really refuses the answer on a page in scope. It asks AutoAR to solve it (`POST /internal/hunt/captcha-solve`,
  `internal/api/hunt_captcha.go`), where the service and its key stay in the settings (2captcha, anti-captcha or capsolver): the token comes back
  and the key never does. Anti-bot sensors that keep their own challenge in the browser (PerimeterX Press & Hold, DataDome, Cloudflare) are
  not solved this way; the tool says so and the worker asks the operator. It is in no table and bound to no agent.
- **Saved sign-ins** (`server/autoar_signin.go`, `server/autoar_signin_page.go`): the workers of a hunt have the tool `saved_sign_in`, which starts
  their browser with the saved sign-in of a test account, checks on a page of the target who is signed in, and saves what the browser
  holds. **Hand back** on the page Browser asks a person whether to save theirs
  (`web/src/app/(main)/function/browser/_components/save-sign-in.tsx`). AutoAR keeps them. `browser_session` gives those that were checked within the
  last hour to commands. The list of the test accounts names an account without a password that has one (`agent/autoar_creds.go`).
- **Calls that failed for their form** (`agent/autoar_finding_fields.go`, `agent/autoar_input_faults.go`, `llmrec/arguments.go`): `report_finding` without a
  severity, or without a word about what was found, stores nothing and says so; a model that wrote its call as text left an empty finding.
  `record_coverage` cuts a surface or an actor that is too long, RawHTTP takes a `timeout_ms` beside `requests`, a list that came as text with wrong brackets
  at its end is closed. Tests of the original pin some of its refusals, so this is on only behind AutoAR (`agent.FitCalls`). A fifth Python session closes one
  whose check has ended (`agent/py_exec.go`).
- **Later proofs** (`db/autoar_proofs.go`, `server/autoar_updates.go`): `GET /api/autoar/updates` also gives the verified facts that name a finding of the task
  and add to it, or answer a question about it, with the requests they name. The status of the finding is not written again.
- **Questions of the report check** (`server/autoar_reports.go`, `POST /api/autoar/finding-question`): AutoAR's check of a report asks a running task for a proof
  it misses, as a hint of AutoAR. The answer is a fact that names the finding, which comes back as a later proof: only the report writer can link requests.
- **A write below the level that confirms** (`server/autoar_write_shown.go`): the note of such a finding says so when a linked request changed something, the
  target took it, and the quote stands in it word for word. The finding stays unverified.
- **Clean results** (`db/autoar_updates.go`): coverage of a check whose own fact says "blocked" or "incomplete" says so to AutoAR.
- **Compressed evidence** (`server/autoar_bodies.go`): the parts of a bound request or answer that a page, the reporter and AutoAR's
  reports read are unpacked. They read "binary body" for every answer sent with gzip. The download keeps the bytes as sent.
- **Uploads in parts** (`server/chunkupload.go`) keep the rules of an upload in one piece: a member writes only where he may, and a file
  that is there already stays the hunt's own.
- **Wording**: pages, notes and errors a person reads say "AutoAi run" (or "run") where the original says "task"; code, comments, the API and what the agents read say "hunt".
- **Small repairs**: deleting a finding of a hunt that is archived answers 409 and what to do, not 500. The bins that
  deleted at once ask first (`autoar-confirm-delete.tsx`): interception rules, agent triggers, notification channels, model
  profiles, custom tools, MCP servers, and the goals, constraints, scope, rules and test accounts of a hunt. Asset interception
  rules ask with the same dialog, not with the browser's. A hunt that was archived while it was paused is called "Paused" in the
  list of archives, not "Running" (`db/task_archives.go`). While a hunt runs its last round at its time limit or its budget, its
  page no longer shows what became of the round before. The graph calls a hunt stuck only when it waits for a person, at the
  same moment as the band on top of the page shows what for (`hooks/use-working-agents.ts`). "Add test assets" says what is
  left to do for a host outside the scope: the guard opens it at once, the agents keep to the operation constraints.
  A link to an approval names the chat's tab (`approval-records.tsx`), so "Cancel locate" stays there.
- The original's preset for the MCP server of a paid AI service (`aimlapi`) is not included: models come from AutoAR.
- The check for new ARTEX releases is off. The original's installers, benchmarks, repository settings and its instructions in other
  languages are not included, and its compose files are not used: the world model is in AutoAR's `docker-compose.yml`, Ghidra is not.

- **Live browser sessions** (`traffic/session_vault.go`, `agent/auth_matrix_sessions.go`, `server/traffic_sessions.go`): the original's extension puts
  the sign-ins of a browser in one store for all tasks, and `AuthMatrix` can test with them by name. Here a browser belongs to one hunt and to
  AutoAR's own extension, so nothing fills that store: its routes are not registered and the tool `browser_sessions` is not offered
  (`agent/wiretools.go`). `AuthMatrix` keeps the original's text and answers that there is no such session.
- **Memory of a sandbox worker**: the original lets a person choose a larger one for a task. AutoAR runs no sandbox, so the form has no such
  field, and the routes `POST /api/tasks-heavy` and `GET /api/sandbox/worker-memory-profiles` are not registered.
- **Languages**: the original's German pages are not included. AutoAR's own texts are in eight languages.
- **Start after a restart** (`restoreTaskRuntimes` in `server/server.go`): the original's order of starts holds without AutoAR; with it the hunts that
  ran go to `resumeTasksLater`.

## Below the agents

- **Scope guard** (`scopeguard/`, `server/scopeguard.go`, `agent/wireguard.go`): every process of a task runs behind firewall rules that lead
  to the engine, which lets through the approved scope only. The same policy holds for WebFetch, RawHTTP, RaceHTTP, HTTP tools and
  the engine's own probes. Only what a person approved opens a host: approvals of Turbo and allow rules do not. A refused host that an
  allow rule covers becomes an approval request (`server/scope_asks.go`). Behind the guard the text of a command, and what a run types or
  executes in its browser, is not searched for hosts (`intercept/watched.go`), and nobody is asked for the one fixed address of
  `cve_lookup` (`intercept/autoar_fixed_url.go`). Nothing runs while traffic capture is off
  (`server/scopecapture.go`). The addresses that no scope opens, and what a scan reads as a closed port, are those of the original's
  sandbox (`sandbox/autoar_guard.go`). An approval with the tick for the hunt's egress opens the host by its name, without the addresses
  its DNS gave (`server/target_egress_grant.go`). The port of the original's callback listener, off unless `ARTEX_OOB_HTTP_ADDR` is set,
  is closed to commands.
- **Built-in asset rules** (`db/autoar_builtin_rules.go`, `sandbox/autoar_spared.go`): one leaves alone the hosts that the task's own allow
  rules for a domain name, and nothing else lifts it. Every place that decides reads the rules with `HuntRules`, and `readTaskScope` with
  `SpareScope`. Hosts that a person opened may be recorded, too; they lift no rule. One that a person made match something else yields for nothing. In the original's sandbox none yields when the names
  are too long for the proxy's environment.
- **One user per task and chat** (`server/runowner_unix.go`, `server/runhome.go`), with its own home and temporary folder. What a stopped
  step left there is listed as that user (`agent/auto_checkpoint.go`).
- **Browser** (`server/run_browser.go`): the original's MCP server `browser` is switched on and shown to worker, pentest and retester. Each
  run gets one of its own behind the guard, in the run's own folder, with Playwright's tools and answers except
  `browser_run_code_unsafe`. A page may load scripts, styles, fonts and images from public hosts out of scope, and read its feature
  flags from a few known services (`scopeguard/parts.go`, `traffic/page_part.go`).
  The page Browser lists these browsers and works on the one you pick; behind the guard the original's shared browser and its proxy for
  browsers (`server/browser_proxy.go`), which asks for no password, do not start.
  The engine relays the pipe between Playwright and Chromium and adds the live view to it (`server/run_browser_tap_unix.go`,
  `server/run_browser_view.go`), so no port is open. One person holds a browser at a time. Meanwhile Playwright hears which pages
  open, not what they send or write on the console: it would keep that for the agent.
- **Python sessions** (`py_exec`, `server/customtool.go`): the interpreter runs as the user of its hunt behind the guard, where the
  original starts it as the one user of all commands. The guard and the delete guard decide on its requests as on those of a shell
  (`intercept/watched.go`), and what they refused stands below its output. A session keeps its memory between calls, so it asks the
  kernel to end it before the engine when memory runs out (`agent/py_exec.py`).
- **Delete guard** (`traffic/delete*.go`, `server/delete_guard.go`): the recording proxy refuses a request that deletes or changes what a
  recorded answer shows to be somebody else's, and one that deletes a test account or workspace of the task. Until 7.25.0 it also refused what no answer
  told the owner of. Long ids in the operator's note on an account count as its workspace. An agent cannot change
  that note, and what it writes itself is marked for the next hunt (`db/task_credentials.go`). What the account of a linked browser owns
  may be changed, and deleted only when the task made it: whose the account is shows the answer to the profile request (`/me`) of its
  sign-in (`traffic/delete_linked.go`, `server/autoar_linked.go`). The engine's own requests, such as an HTTP
  tool's or the probe of a new asset, do not come through the guard and are asked for the same (`intercept/identity.go`). What the engine looks at by itself never deletes (`intercept/autoar_unasked.go`). Eleven built-in
  deny rules have other patterns, and two are new (`db/autoar_rules.go`). A built-in rule that asks waits 5 minutes for the answer, not 30,
  as the approval of a host does. What a task made is remembered (`traffic/delete_memory.go`), and the addresses that `signup_mail` gave it are its own
  sign-ins: an account it invited with one of them may be switched off, the one that signed a company up may not.
- **Closed hosts** (`traffic/autoar_wall.go`): after 100 equal refusals in a row from one host in one task, and two minutes without any other answer, the
  recording proxy answers the agents itself with 429 and a note, and lets one request a minute through. Any other answer ends it. A person's browser, other
  hosts and other tasks are not concerned.
- **MCP servers and browsers** (`server/autoar_mcp.go`): no MCP server gives an agent `browser_run_code_unsafe`.
- **Recorded tabs** (`traffic/autoar_recorded.go`): what a person records in a browser linked to a hunt is found by the agents of this hunt
  (`traffic_search`, `traffic_get`, `traffic_blob`, `traffic_surface`) and by the task filter of the page Traffic. The original keeps no task for
  exchanges that come from outside its proxy. The mark stands in a table of its own and `task_id` stays empty, so such an exchange is
  no request of the hunt: the delete guard and the proof of a finding do not count it.
- **Identity** (`server/request_identity.go`, `intercept/identity.go`, `egress/window.go`): the header, User-Agent and rate a program demands,
  on every request of a task.
- **Pace** (`egress/pace.go`): a burst passes without jitter, for race tests. A request that is given up while it waits hands its turn on.
- **Rewrite rules and hooks** (`traffic/rewrite_flow.go`): a request they changed has to be in scope once more before it leaves.
- **DNS** (`scopeguard/firewall_linux.go`): lookups of agents are tracked apart from the engine's own, so many of them in a hunt do not
  make the engine's fail.
- **Ghidra and the world model** (`server/scopeguard.go`): their addresses are closed to every scope.
- **bbot** (`Dockerfile`): the programs of its modules are linked into the home of the user who starts it, screenshots use the Chromium of
  Playwright, and the modules `legba` and `medusa`, which guess passwords, are left out.
- **Recording proxy**: an answer without a body reaches the client before its connection ends (`traffic/last_answer.go`), and the proxy keeps
  `Connection: close` to itself (`traffic/pace.go`).

- **One port of a host** (`sandbox/policy.go`, `scopeguard/`): a scope row of the original can open one port only. The scope guard holds to it for
  every connection, also for an address that a request names beside another host. A question that names no port, such as a DNS lookup or which
  sites a linked browser may send, is answered with yes when some port is open.
- **Replay of a proof** (`server/finding_poc.go`, `server/autoar_replay.go`): a person can send the recorded requests of a finding again, without a
  model. Behind the scope guard the scope of the hunt counts, also when the hunt is over, and each request is asked for like one of RawHTTP:
  scope, delete guard, identity and pace. A reader gets the script and the answer masked.
- **Secrets of a test account** (`db/task_credentials.go`, `db/task_secrets.go`): an account can hold a hash, a key or the path of a ticket beside its
  password. The rules about who may replace what, the mark on an agent's note and the history for AutoAR stay as described here; the history that
  AutoAR copies has passwords only, and a reader sees none of them (`AccountSecrets`).
- **Signed-in devices**: the original lists the devices of an account and signs them out. People sign in at AutoAR, so its routes and files are not included.
- **Files of the new tools**: those that read source code, binaries, API descriptions and exports of a directory or a cloud open them as the user of
  their hunt (`RunAsRunIdentity`), where the original has one user for all.
- **No bulk delete of findings**: the original's button and route for it are not included. One finding can be deleted as before.
- **AuthMatrix and the probe tools** (`agent/wireguard.go`): `AuthMatrix`, `verify_sqli`, `verify_timing`, `batch_probe`,
  `probe_body_contract`, `param_mine`, `verify_graphql` and `verify_jwt_oidc` dial past the recording proxy, like RawHTTP. Before each request the delete guard, the scope, the identity and the pace are asked for it,
  and why they refused one stands below the result. The target gate reads only the address such a tool probes, not the payloads and
  headers it sends there (`intercept/autoar_probed.go`). The original's check whether a ban of this client is over
  (`server/target_ban.go`) carries what the program demands, too.
- **A session that is renewed** (`agent/session_refresh.go`): when a session ends during a check, the original's RawHTTP signs in again with the recorded login
  and repeats the request. Behind the scope guard each of these requests is asked for, the repeated one too (`guardRefuses` in `agent/wireguard.go`).

- **Hosts inside a payload** (`intercept/autoar_wire_targets.go`): the target gate reads a call of RawHTTP or RaceHTTP as what it is, not as a
  shell command. It asks for the host of `url`, for the hosts in headers and in fields such as `tls_server_name`, for the head of `raw_wire`,
  and for a whole request inside a body (smuggling). It does not ask for a name that a body or a header like `Origin` or `Referer` only
  carries as a value. Input it cannot read is read as before. The check of the real connection at sending did not change.
  Since December 2026 the original asks only for where such a request connects to (`intercept/target_sent.go`), and so does this copy without the scope guard.
  Behind it the guard refuses a host in a `Host` header that nobody approved, so a person is still asked for that one (`behindGuard`).
- **Allow on a name without an address** (`intercept/autoar_dead_name.go`): the request closes and says so when the name does not exist, or
  has no dot and its lookup fails. When a real name could not be looked up right now, it stays open: Allow tries again, Deny closes it.

- **Findings of GitHub's code scan**: small changes in the original's code that keep what it does. The login guard keeps passwords as an
  HMAC with a key of the process (`traffic/login_guard.go`). A saved MCP server is read back before it is asked for its tools
  (`discoverStoredMCP`). Names of skills and paths of archives are checked with `filepath.IsLocal`. Numbers are checked before they get
  a smaller type (`traffic/wire.go`, `traffic/hookvm`), and sizes for memory are not added up (`wire/waf_evasion.go`). Requests to
  targets, to addresses an admin set, and TLS without a check towards targets stay as they are.
- **Clean-room retest** (`server/clean_room.go`): the original's switch `ARTEX_CLEAN_ROOM_RETEST`, off unless it is set, does nothing behind
  the scope guard. A retest is recorded there under the hunt that found the bug, and the check looks for the retest's own id. The
  original's replay of a proof without a model (`server/clean_room_replay.go`) is a part of it, so it does not run either.
- **Decoys** (`server/autoar_decoys.go`, `traffic/autoar_decoys.go`, `db/autoar_decoys.go`): the original warns the agent that reports a
  finding on suspected decoys and lets it close no goal, but still marks it verified. Here the doubt stands in the note of the finding,
  which AutoAR shows, and the finding stays unverified when something speaks for bait: a request on a suspected host that got answers of
  another structure, or a suspected path that nothing speaks for. For a path speak a server that also answers pages or says "not found",
  one that refuses what is next to the path, the date of a file on disk, and two requests with two answers. When the request of a proof
  got answers of another structure on a host that ARTEX does not suspect, that is a note only: real programs do so, too. The open
  findings of a hunt are looked at again beside the planning rounds and at the end, also after a restart: a decoy is often recognised
  after the finding. The doubt about a path ends when a page links to it, or when its server names itself and also answers pages or says
  "not found". The doubt about a whole host never ends by itself.
  - The scan reads the newest thousand requests of a host. When it was cut and suspects a path, the whole traffic of the task decides
    (`traffic/decoy_evidence.go`); the original only does so when it saw no page of the application at all.
  - Two requests with the same headers count as the same one in any order (`traffic/llm_honeypot.go`): the proxy records headers in
    random order, so the original seldom sees a host answer the same request differently. An answer such as `"success": false`, and one
    change of a request with a session, are no sign of a honeypot: sessions end. Neither is an object that can be read a moment later, or
    that a POST below its path removed, or a job whose `status` or `state` went on.
  - An answer that names no server shows a real one for the top folder of its path only, not for the whole host: a filter that hands out
    bait says "bad request" without a name, too. A guessed `.json` file can be bait (`traffic/decoy_guessed.go`), and a script that says
    `/api/orders/${id}` links to `/api/orders/{id}` (`traffic/deception.go`).
  - Not seen, as in the original: bait on one path with the `Server` header of the application, which looks like a file of its web
    server, and a model whose answers always have the same names. Held although it is real: web cache deception, where one address
    answers a guest first and the victim then, on a host whose pages also vouch for their security.
  - The planner also hears of the decoys of the last 16 hosts, read one by one beside it (`server/autoar_decoys.go`). Its other
    signals, the proxies and the causal leads are those of all scope entries, as in the original.
  - The note of a retest does not replace such a doubt (`db/finding_retests.go`).
- **One finding per bug** (`agent/autoar_same_finding.go`, `db/autoar_finding_assets.go`, two hooks in `agent/tools.go`): `prove_goal` sends
  the planner back to `report_finding` when a finding has no asset or no traffic. The original compares the assets and one path, so the
  second report with the missing asset became a second finding. A report with the class and the name of an open finding of the same hunt
  now joins it and brings its assets. The name must say where the bug is, and neither the assets nor the hosts may contradict.
- **One flaw on many routes is one finding** (`agent/autoar_same_finding.go`, `db/autoar_finding_assets.go`, `agent/variant_sweep.go`): a sweep
  told agents to report each route next to a flaw "as a finding of its own", so one weak decryption helper filled the list. A report of the
  same class, on the same host, whose name has the same words before the route (four or more, one may differ) now joins the oldest open
  finding: the route goes to its summary ("Also on: ..."), the proof to its evidence. A higher severity stays a finding of its own, and so do bugs
  that each route has for itself, such as IDOR, XSS and injections. `force_register=true` still records a second one.
- **How much source was read** (`agent/source_exposure.go`): the source is measured as the user of the run, like every other file of it.

- **Sign-in at the recording proxy** (`egress/pace.go`, `traffic/capture.go`, `traffic/scope_guard.go`): the original lets nobody in without a
  signature. The mark that names the hunt or chat of a WebFetch carries the signature of the engine behind it.
- **Text that nobody can read** (`intercept/target_gate.go`): the original refuses a command whose hosts it cannot make out. Behind the scope guard such a
  command runs, because the guard decides on every connection it opens.
- **Other ways to delete a tree** (`db/autoar_rules.go`): the original refuses every `rmtree`, `find -delete` and the like. Here an agent may use them in the
  folders of its hunt and in `/tmp`, as `rm -rf`.
- **Shutdown and reboot** (`db/autoar_rules.go`): the original's rule reads only commands since December 2026, as ours did before. Ours stays, since it also stops
  a request to an address such as `/actuator/shutdown`.
- **Passwords of declared accounts** (`db/task_credentials.go`): as in the original, an agent cannot replace a password that a person gave. An account that
  it registered for a person stays declared, and its password can be saved again. The original makes it the agent's.
- **Replaced files** (`server/autoar_upload_owner_unix.go`): an upload over a file of a hunt keeps the owner of that file.
- **Search in goals** (`server/task_list.go`): a reader finds by the texts as they are shown, and gets goals in full, since half a secret is not recognised.

## Database

Our migrations are 0037 to 0043, 0050, 0058 to 0062 and 0065 to 0068; those of the original from 0037 on follow as 0044 to 0049, 0051 to 0057, 0063, 0064
and 0069 (`db/migrations/README.md`). The history of the coverage results keeps whether each was proven (`db/coverage_ledger.go`), for AutoAR.
