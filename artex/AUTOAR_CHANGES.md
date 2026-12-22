# Changes in this copy of ARTEX

This is a modified copy of [ARTEX](https://github.com/BaaRai/ARTEX) v0.7.2, changed on 2026-12-22 to run as the
hunt engine of AutoAR. It stays under the GNU AGPL v3 (see `LICENSE`).

The server changes apply only when `AUTOAR_HUNT_SECRET` is set, except the scope guard. Without both the server works like
upstream v0.7.2.

- **Sign-in:** only requests signed by AutoAR are accepted (`server/autoar_identity.go`). The password login, setup,
  change-password and logout routes answer 404. The secret needs at least 32 characters.
- **Roles:** a third route permission, `Admin`, covers the engine's configuration, stored secrets, and code or network
  access outside a task. Members keep every hunting feature. They do not see how custom tools and traffic hooks are
  written, and browse only the files of tasks and chats. The passwords of test accounts, in the usual encodings too,
  are hidden from them in activity, model records, traffic, commands, approvals, chats and finding evidence, also after
  the account was changed or deleted (migration `0039`). So is an API token in the note of an account. Members sync assets, but only an admin sees and sets the
  address and the key of the data source. Agents can change the configuration only in a chat turn an admin sent.
- **Tasks:** each task stores who started it and in which role, and why the engine paused it (migration `0037`).
- **Models:** requests to `AUTOAR_URL` carry the task, the agent and the role of the person the work is for: in a
  chat turn its author, otherwise whoever started the task. That
  origin is the one private model address, and the one loopback MCP address, that is allowed. Context summaries use
  the worker's model, and the background reviewer has an agent row, `dreamer`, so a model can be chosen for it.
- **Tool arguments:** a number, list or switch that a model wrote as text, and `null` for a parameter it leaves out, get the
  type the tool's schema asks for instead of a refusal and a second model call (`llmrec/arguments.go`).
- **Limits for members:** only an admin approves a call to a connector AutoAR marks sensitive; a replayed request of a
  member reaches public addresses only. Test account passwords are masked in every answer to a member: `Server.handle`
  does it for each reading route except the streams and downloads in `masksItself`, which do it themselves. A text with
  the mask in it cannot be saved (`server/autoar_members.go`).
- **Creating a task:** `POST /api/tasks` also takes `constraints` and `scope`, and stores them with the test accounts before the
  first agent starts; a refused entry leaves no task behind (`server/autoar_create.go`).
- **Restarts:** running tasks resume about 20 seconds after a start, one after the other. A task resumed 3 times within
  6 hours without progress is paused with a reason.
- **Leftover commands:** without the container sandbox, a finished task's background commands are stopped, dead orphans
  are collected, and `start.sh` stops what a crashed engine left running before it starts again.
- **Evidence:** workers can link captured traffic to a finding themselves, not only the report writer.
- **Reports:** the report writer has its own prompt (`agent/bounty_reporter.go`) and first gives a verdict: submit, lead,
  duplicate or reject. The server (`server/autoar_report.go`) refuses a report without the title form, the steps, a real
  request and response, or with theoretical wording, more than 600 words or a never-submit bug; after 3 refusals it is
  saved as a lead. It hides sessions and passwords, and computes the CVSS score and the severity from the vector. A
  duplicate must name a finding that stays open. Findings without a current report get another run after 10 minutes.
  Its first message holds all it needs: the evidence, the bound exchanges, the captured ones the evidence quotes and the
  same requests of other accounts, who the sessions belong to and the other findings
  (`server/autoar_report_material.go`). A lead keeps the title and the rating of the claim still to be proven. So it carries 7 tools and no
  hunting rules, and a report takes about 2 model calls. Before "submit" the server sends the proof request once more,
  inside the scope and only when it reads; another answer than the proof keeps the report from being saved as proven,
  and the note says when the request was not sent again, or that the hunt has put its change back since. A run saves only
  the finding it was started for. What a later direction finds out about a finding (`db/autoar_later_checks.go`,
  migration `0042`) starts the report writer again: a lead becomes proven or is closed, and a proven finding keeps its
  report unless the new proof shows more harm. A report and
  its verdict are stored in one step, and a retest that reproduces a rejected or fixed finding opens it again.
- **Retests:** upstream runs a retest as a chat of its own, without scope, accounts or records. Here it works under the hunt
  that found the bug (`db.RetestSourceTask`): the hosts approved in it, its rules, exclusions and pace, its test accounts and
  sign-ins (`server/autoar_retest.go`), and its recorded traffic, which also decides what it may delete. When that hunt is
  gone, it asks for each host. The finding page names what a running retest waits for; when it ends or the engine restarts,
  its open requests are closed (`CloseRetestRequests`).
- **Provider failures:** notes and reasons show the sentence of the provider, not its JSON (`agent/plain_error.go`). The
  whole answer stays in the ledger of model calls.
- **Proof and duplicates:** a proof is refused when another request of the same session explains it
  (`server/autoar_proof_order.go`). Of two findings about one bug the one that proves more is reported and the other
  one closed (`server/autoar_duplicates.go`); a closed one is judged again when the other one is rejected or stays a lead.
  The next test of a lead goes to the planner as a hint.
- **Models shown:** the ledger of model calls keeps the model each reply names and the session (migration `0038`).
  `GET /api/exploration/agents` lists the agents at work, `GET /api/llm/answered` the model that answered a session last.
- **Planning rounds:** upstream plans again only when every worker is idle or the heartbeat fires (10 minutes). Here a
  round also starts when less than one direction per two workers is left in reserve and something new came in: a direction
  ended, a hint, a finding (`server/autoar_supply.go`). The planner is told how many directions fit, one per free worker
  and one in reserve for each, and which waiting ones are older than the newest result; `kill_work` withdraws those. A
  round that ends without a direction while a worker is free is asked once, in the same conversation, with what
  `add_intent` really did and what is still open (`agent/planner_idle.go`). What changed since a skipped or failed round
  is told to the next one.
- **End of a hunt:** the planner ends it with `report_nothing_left`. Empty rounds alone end it after 3 when nothing is
  open, and after 6 when hints, follow-ups, directions cut short or untouched hosts were never planned.
- **Planning calls:** the goals, planner and dreamer calls say how many of them Claude has answered for the task. AutoAR
  limits that number, and the task gets a note when the worker model takes over.
- **Prompts:** a fixed block of hunting rules follows the prompts of the goals, planner, worker, main and chat agents
  (`agent/hunting_rules.go`); goals, planner, worker and retester also get a block of their own there. Upstream's text allowed a
  worker to prove an access bug on up to three objects of strangers: it now names one object of the second test account
  (`agent/worker.go`, `agent/promptcatalog.go`).
- **Brainstorming:** when AutoAR runs the engine, the "dreamer" pass proposes attack ideas instead of notes on the log
  (`brainstormSystem` in `agent/dreamer.go`), reads the state of the hunt (`BrainstormNodes`), makes no model call while
  no worker has recorded anything new, and hands its ideas to the planner as hints. Upstream writes intents, which go
  straight to a worker.
- **Tools:** once per database, tools a web bounty has no use for are unbound from the worker and the planner, and their
  interactive shell is switched off (`server/autoar_hunt_tools.go`). The planner carries no Edit, MultiEdit, Glob or Grep.
- **Skills:** `skills/bounty-checks` is AutoAR's own and is shown to workers. `skills/api-recon` says when it is not needed
  and that a hunt with test accounts signs in.
- **Handed to AutoAR:** workers are asked to record what they tested (`record_coverage`) and get `record_leaked_secret`,
  whose values are stored encrypted (table `leaked_secrets`), once per value and host with what they open, and hidden from members. `GET /api/autoar/updates` gives
  AutoAR both, and the questions agents asked a person.
- **Coverage against the recorded requests:** a row of `record_coverage` gets the methods the hunt really sent to the route, the
  known ones it never sent and the number of accounts (migration `0041`, `traffic/autoar_routes.go`). Known methods come from
  scripts, OpenAPI files, forms, `Allow` headers and facts. "Clean" becomes `needs_follow_up` when an access check lacks a known
  write or a second account, or nothing was sent (`agent/coverage_sent.go`); the planner reads what is missing. A call names one route.
- **Workers on one host:** the mutation lease is per host and test account, read from the text of the intent
  (`server/hunt_accounts.go`), so workers with different accounts do not wait for each other. An account the worker saves or
  signs in to later joins them; a worker of a hunt without accounts holds the whole host. A command that carries the password or a
  token of an account waits for that account only, also when its direction names others. Signing in, GraphQL queries and searches
  no longer need the host's mutation lease, a holder that has changed nothing for 30 seconds makes room (a call that still runs
  keeps the turn), a blocked call waits for its turn, and an address that a command only
  prints or sends needs no baseline (`intercept/hunt_leases.go`).
- **Scope guard:** with `ARTEX_SANDBOX=off` upstream checks only the text of a tool call. Here every process of a hunt runs
  in a group of its own, and firewall rules in the container (`scopeguard/`, needs `NET_ADMIN`) send its TCP connections and
  DNS queries to the engine and reject the rest. The engine lets through the approved scope only (`server/scopeguard.go`),
  checks and paces every recorded request (`PinTask` in `traffic/capture.go`), and applies the same policy to WebFetch, HTTP
  tools and asset probes. A chat reaches only hosts approved in it, a retest also what its hunt reaches. No hunt starts without
  the guard unless `ARTEX_SCOPE_GUARD=off`. This one applies without `AUTOAR_HUNT_SECRET` too. Bytes that are neither
  proper HTTP nor TLS are searched for host names (`scopeguard/screen.go`). While the noise
  profile is off, `egress.SetFallback` keeps the limit. A burst passes without jitter, for race tests (`egress/pace.go`). In
  AutoAR mode nothing starts or goes on while traffic capture is off (`server/scopecapture.go`).
- **One user per hunt:** with the scope guard on, every hunt and chat runs under a uid of its own (from 268435456, by its id)
  instead of the shared 10001, with its own home and `TMPDIR` (`server/runowner_unix.go`, `server/runhome.go`). Its folders
  belong to a group with the same number. The image's `/tmp`, `/var/tmp` and `/run/lock` are closed to agents at the start.
- **Browser:** each run of a hunt gets a Playwright MCP and Chromium of its own instead of the shared browser
  (`server/run_browser.go`). They start with the first call, in a second slot of the run's scope guard and a group of their
  own, by which all their processes are found and ended. Tools that run code beside the page or touch files are withheld. A
  page may load scripts, styles, fonts and images from public hosts out of scope (`scopeguard/parts.go`,
  `traffic/page_part.go`), nothing else. The tools stay locked until an agent loads `skills/browser`; AutoAR switches the
  server on and shows the skill to workers, the pentest agent and the retester once (`server/autoar_hunt_tools.go`).
- **Recording proxy:** an answer without a body reaches the client before its connection ends (`traffic/last_answer.go`).
- **End of a hunt:** upstream leaves a task running when the planner has no more ideas, gives up for good after three failed
  planning rounds, loses the checks that ran while no model answered, and waits for a person when a worker loops. In AutoAR
  mode a hunt ends or pauses with a reason, and waits for the model (`server/autoar_end.go`, `db/autoar_end.go`). Also
  without AutoAR, a worker that makes the same call 50 times in a row is stopped (`agent/failloop.go`).
- **Same answers:** upstream records a "gate" after 5 inputs that got the same answer from one address and stops the worker
  after 8. That cut ordinary checks off before they wrote their result; now it is 25 and 40 (`agent/gate_constant.go`).
- **Retention:** in AutoAR mode the hourly sweep also caps recorded traffic at 10 GB of bodies and trims logs and hunts that
  ended 30 days ago (`server/autoar_retention.go`, `traffic/autoar_cap.go`).
- **Text checks behind the guard:** a Bash or shell call is no longer read for target hosts, since the guard decides on the
  connection (`intercept/watched.go`). A refused host that an allow rule covers becomes an approval request, which a
  hunt does not wait for and a retest does (`server/scope_asks.go`). A call that waits for a person gives back its mutation leases first.
- **Deletions:** the recording proxy decides on each request that deletes or ends something (`traffic/deletes.go`); a hunt
  deletes what it made itself and what a declared test account owns, as far as its recorded answers show it
  (`traffic/delete_owner.go`), and does not change what an answer shows to be a stranger's. The cases it was tried with are in
  `traffic/deletes_corpus_test.go`. An account the operator declared stays declared when an agent saves it again
  (`db/task_credentials.go`). The built-in rules on DELETE and delete-style paths stay in the database and apply when the
  guard or the recording is off, and to tools other than commands.
- **What a program demands of every request:** `POST /api/tasks` takes `identity` (headers, the end of the User-Agent,
  requests per second; migration `0044`). The recording proxy's gate, WebFetch, HTTP tools and asset probes put it on each
  request and keep the rate for the whole hunt (`intercept/identity.go`, `server/request_identity.go`, `egress/window.go`).
- **Questions to the operator:** in AutoAR mode `ask_operator` refuses to ask for a command to be run by hand. A worker that
  recorded a sign-in only a person gets past is sent to `ask_operator` once per host, at the end of its run
  (`agent/fact_person.go`, `steerHooks.Stop`). A hunt whose planner waits with no check left is listed with the questions
  (`db/autoar_updates.go`).
- **Hosts that do not answer:** the note of the scope guard after a command names them, since the 502 is the engine's own.
- **Saved output:** `Read` and `Grep` open the run's own spill directory, which the answer to a large output points to.
- **Built-in rules:** seed v8 replaces the patterns of ten deny rules that matched words, and adds two (`db/autoar_rules.go`).
- **Updates:** the check for new ARTEX releases is always off.
- **Wording:** every page, note and error a person reads says "hunt" where upstream says "task". Code, addresses, API fields,
  tool names and prompts keep "task".
- **Callbacks:** while no DNSLog server is set, `dnslog` create and poll use addresses of AutoAR (`server/autoar_callbacks.go`;
  the endpoint is AutoAR's `internal/api/hunt_callbacks.go`). The scope guard marks what the engine's own browsers load from
  them (`Hooks.Part` in `scopeguard/parts.go`), and an address in a call's input is no host the call talks to
  (`intercept/watched.go`). A hit the bound request caused counts as evidence of a finding, for XSS only the run of the script
  (`server/finding_verification.go`, `server/autoar_report.go`). The retester has the tool too and uses its hunt's addresses.
  No public callback server is open to agents by default.
- **Connectors:** `POST /api/mcp/test` (admin) tries an MCP server with the address rules of the hunts and never repeats the
  token (`server/autoar_connector.go`). `GET /api/exploration/agents` carries `model_retry_at` while no model answers.
