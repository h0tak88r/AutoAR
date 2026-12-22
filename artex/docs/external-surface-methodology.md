# Black-box external attack-surface methodology (field lessons)

Deterministic, evidence-gated lessons distilled from a multi-week black-box
external assessment of a governed carrier-tech estate (multiple zones, cloud
fleet, API gateways, monitoring stacks). Like [rsi-lessons.md](rsi-lessons.md),
every rule below carries the mechanic that produced it: each was born from a
false positive we nearly reported, a negative we nearly mislabelled, or a find
that no scanner produced. Client details are removed; the mechanics are not.

Format: **cue → action → why**, grouped by phase.

## 1. Scope and boundaries

- **Cue: any target IP before any packet.** Action: resolve ownership from the
  whois `inetnum`/netname of that exact IP, not from notes or DNS. Why: notes
  carry wider CIDRs than reality (sweeping them puts traffic on third-party
  space) and stale DNS records point into blocks the target stopped owning
  years ago. The stale record is itself the finding — takeover-class hygiene —
  and the ask is record retirement, never service testing.
- **Cue: an aggressive-scope authorization ("full swing").** Action: treat it
  as covering the assessed organization's own externals only. Customer/tenant
  networks are a separate principal with a separate written permission. Owner
  intelligence pointing at a client-side host sets priority; it never grants
  access.
- **Cue: a target that belongs to a shared mail/hosting farm, CDN or ISP.**
  Action: stop at the boundary and file the governance observation instead.
  Why: attacking a provider box to reach one tenant harms strangers.

## 2. Enumeration beats scanning

- **Cue: an ASN with few indexed hosts.** Action: enumerate the estate from
  the RIPE/APNIC `inetnum` of a known asset IP; do not trust a CIDR written in
  a ticket. A whole owned /24 can hide in the tail of a misnoted /22.
- **Cue: CT-log work.** Action: query certificate history for the bare brand
  word across TLDs, not just the known domains; cert-name sets are asset
  lists and unseal whole un-inventoried zones (carrier-tenant platforms, dev
  interfaces, payment edges). When the big CT aggregator answers HTML to
  script clients (frequent), fall back to CertSpotter's issuances API instead
  of debugging it.
- **Cue: hosts covered by a wildcard certificate.** Action: know that CT logs
  are blind to them — individual subdomains never appear as issuances. Only a
  DNS wordlist sweep over every zone variant finds them. "Not in CT" is not
  "not there".
- **Cue: every response you fetch.** Action: grep headers (CSP
  `frame-ancestors`/`connect-src`, `Location`, error bodies) and JS bundles
  for FQDNs and absolute URLs, then resolve and probe. Bundles bake in PaaS
  backends that no inventory tracks; a corporate HR app on hobby PaaS +
  commodity CDN is a real pattern, and the finding is data governance, not
  exploitability.
- **Cue: a passive index (InternetDB-class) shows ports an earlier active scan
  recorded closed.** Action: re-verify actively before restating a census —
  index history re-opens "complete" censuses. A box documented as
  "ssh+dns only" was carrying nine live services, an internet-facing database
  port and a default-OS webroot included.

## 3. Scanner-failure discipline

- **An empty sweep is a scanner failure until its output file proves
  otherwise.** SYN scans without privileges print "requires root" and quit —
  piped through grep this is indistinguishable from "nothing found". Take IPs
  from inventories by regex, never by `cut -f<field>` on a guessed column.
  Verify the completion trailer before publishing any fleet negative.
- **`--open` hides filtered states by design.** A census that matters runs
  once without it to distinguish closed from filtered.
- **Never trust a self-parsed zero**: cross-check parse counts against the
  scanner's own stdout; a wrong port regex once read "0 open" on a run with 61
  hits.

## 4. Layer attribution and error classes

- **Diff the 404s, not the 200s.** Multiple 404 *classes* on one host expose
  the proxy stack (front proxy with a 9-byte plain body vs application page
  vs container default page). Attribute every error page to the layer that
  produced it before believing anything about the service behind it.
- **Error pages echo what they should not.** A container default page whose
  detail field reflects the *rewritten* request path discloses internal
  deployment contexts (an API context name no inventory carried) from a
  single unauthenticated GET. Ask: what does this page reflect that the
  request did not contain?
- **A misconfigured handler is a file-existence oracle.** When a path serves
  raw source for existing files but a catch-all shell for everything else,
  the status/content-type matrix is a directory listing. Run small existence
  batteries on the handler's terms.
- **Bonus findings come from misconfig noise**: 301 `Location` headers
  leaking internal k8s hostnames, error pages echoing internal URLs,
  pre-prod hosts answering without public DNS. File them as real tickets.

## 5. Monitoring and dashboards are credential vaults

- **Cue: any Grafana/Kibana-like host.** Action: `GET /login` and read the
  boot-config JSON unauthenticated. Older Grafana serializes the entire
  datasource config — plaintext per-datasource passwords, internal connection
  strings, named-person usernames — into the login page.
- **Datasource proxy routes forward unauthenticated callers to the backing
  store.** An internet dashboard became an internet read path into a
  production analytics cluster holding daily billing indices. Proof
  discipline for PII stores: cluster health + index *names only* — never read
  a document, never write — and record the restraint in the report.
- **A login-page hint or hardcoded pair in a shipped JS bundle is a finding
  whether or not it works** — pairs like that are routinely reused across
  environments. Disclose; do not exercise (exercising it is accessing systems
  with no defined action).

## 6. Protocol fingerprints that replace version banners

- **MySQL/MariaDB: a greeting starting `0xFF` is not a greeting.** An ERR
  packet before any username exists (host-gate 1130) means the grant table is
  the wall, credential spray from that vantage is structurally impossible,
  and the server version never reaches you. The error text carrying your own
  reverse-resolved hostname proves the server resolves every connector:
  hostname-pattern grants are then only as strong as PTR control. Report
  policy-wrong port + free oracle, not an auth path.
- **Scrubbed banners confess through crypto.** Version-hidden SSH/FTP daemons
  still date themselves through their algorithm suites; an estate-unique
  hidden node with pre-2015 suites is a ticket by itself.
- **A TCP port that accepts then speaks nothing** is a port-forward to a dead
  upstream or an allow-listed service — unattributable externally, still an
  owner row: an anonymous two-month-old public listener is exactly what goes
  unpatched.
- **Source disclosure upgrades design flaws for free.** A raw-served PHP shim
  revealed both an internal decryption service contract and an
  identity-by-header pattern (`X-MSISDN` accepted as subscriber identity).
  The leak and the design are two findings; file both.

## 7. Framing/desync batteries

- **Self-prove the baseline first.** Fire the identical clean request 3x; if
  it varies, the verdict is *pool config drift*, publish that as its own
  finding, and mark smuggling inconclusive — never "negative".
- **Any desync signal is provisional until a determinism retest**: >=10 probe
  repeats plus >=5 clean controls on the same connection pattern. A canary
  anomaly whose clean control also flips is LB-pool drift, not request
  parsing. (This rule retracted one headline claim; the drift finding it
  produced stayed.)
- **A front layer rejecting ambiguity with 400/422 is a SAFE-shape negative
  for that shape** — record what was NOT fuzzed. A gateway deny ("no route")
  is not a verdict: nothing was proxied.

## 8. Credential discipline

- Targeted users x owner-sanctioned patterns only; stop at first auth with
  one read-only proof; log "authorized by owner" beside the evidence.
- **Lockout probe before any login battery**: a daemon can blackhole handshakes
  after N connections while never locking accounts — a fast matrix dying at
  the Nth attempt proved a defense, not a test failure. Measure the ban window
  and correct the claim.
- Uniform auth errors yield to a crash differential (the one account that
  returns 500 exists), validated with random controls on the same domain.

## 9. Verdict vocabulary and honesty mechanics

- Four verdicts only: **PROVEN / PRESUMED / UNREACHABLE / NOT FOUND**. Never
  "not vulnerable" from absence of signal; a clean exploit test on an
  unguarded thing is "not vulnerable *but open*" and stays high because it is
  exploitable without an exploit.
- **Headlines get corrected DOWN when determinism retests fail**, and the
  correction propagates to every artifact that carried the claim — register,
  one-pagers, summary. An in-place file fix repairs only the local copy;
  name the copies in circulation.
- **Restraint is logged and categorized at write time**: *impossible* (the
  control held — itself a finding) versus *held back* (proportionality,
  scope). A restraint record that blurs the two reads as overclaim or
  timidity.
- **Evidence manifests rebuild by overwrite, never append** — an append-
  inflated manifest claims more files than exist and under-attests the ones
  that do. Verify by file-index integrity, not line count.
- A detector hit is a hypothesis, never a finding: triage scanner CVE lists
  (version-attribution noise), audit fetched PoCs, and run negative controls
  against every oracle before believing positives.

## 10. Estates change mid-window

- **Re-run config probes before publishing** — estates fix things during the
  audit window, and a coordinated cross-platform change landing in <24h is
  itself evidence (the org *can* push centrally; that sharpens every
  remaining upgrade ticket).
- **New state during the window is a timeline fact**: a dark IP that starts
  serving mid-window, an edge migrating to a new cloud while absent from the
  owner's inventory (CMDB divergence is its own finding), a hash-changed
  page proving the thing is maintained.
- Closure asks name the minimum internal artifact that would certify what
  external testing cannot: one version command, one route table, one log
  window — not "please audit".
