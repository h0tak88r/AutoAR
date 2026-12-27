# Clean-room re-verification of findings

Off by default. With `ARTEX_CLEAN_ROOM_RETEST=on` (also `1`, `true` or `yes`) in the
environment of the server, a high or critical finding is reproduced by a separate
session before it is marked verified. The session is given the recorded exchange and
nothing of what was claimed about it, so it cannot simply agree with the report.

## When it runs

`update_finding_report` is the only place that marks a finding verified, once the
quotes of the report were found in the bound proof traffic. With the switch on, a high
or critical finding that passes this check is stored as `unverified` with a note, and
the server starts a retest. The report is saved, the call returns at once, and the task
goes on. Medium and lower findings, and findings that are verified already, are not
affected.

The retest is an ordinary row of the retest history, run by the retest agent. It needs
that agent enabled, its two tools bound, and a model for it. When one of them is
missing, the finding stays unverified and its note says which.

## Replay before the session

For a simple finding the server first sends the recorded requests again by itself: the
baselines, the proofs (three of each at most) and the first baseline once more. When
that shows the finding, the retest ends as `reproduced` without a session and without a
model, and the note says `deterministic HTTP replay, no model`. All of these must hold:

- a baseline and a proof exchange are bound, and all of them are plain GET or HEAD
  requests without a body, a rewrite, a stream or a single-use value;
- the class can be judged from the answers alone. Script in a page, access control, forged
  tokens, command execution, races, timing, callbacks and flows of several steps are left
  to the session;
- no value of a request, and no name of one, can change the target, also when it is
  decoded more than once: with a word such as `delete`, a second statement or command, or
  any call of a function the finding is left to the session;
- each answer has the status class of the recorded one, the baseline answers the same
  before and after the proof, every quote stands in the fresh proof and in no fresh
  baseline, and the fresh answers show the effect of the class;
- nothing but the vulnerability is a likely reason of what the proof shows. A redirect has
  to lead to the site of a test, such as `evil.example`, that a value of the request names
  and to which no baseline leads, and the request says nothing else: no other value, nothing
  in the path that can be an account or a signature, and no cookie, referrer or other header
  that a plain link does not send. For the other classes a
  bound baseline has to be the same request up to one value (a header that only one of the
  two has does not count), and the proof shows one of these:
  - SQL injection: a status of 500 or above with the error of a database about a quote that
    is not closed, where the value of the baseline is no text or comparison of a query;
  - template injection: the HTML page of the baseline with the result of a template
    expression in the place of its value;
  - file disclosure: `/etc/passwd`, `win.ini` or `boot.ini` as the whole answer, for a value
    that names this file and leaves its folder with `..`;
  - SSRF and XXE: the list of a cloud metadata service or one of these files as the whole
    answer, for an address inside.

Everything else goes to the session, also when `report_finding` accepts it without a remark:
a true and a false condition, a number that a query calculates, the version text of a
database, a marker, source code, keys, a page around a file, other database errors.

Two cases look the same without a vulnerability: a page that is made to evaluate the
expressions of its visitors, such as the preview of a template editor, and one that is made
to show the files of an image or a backup and resolves `..` below the root of that image.

Before every request, and again when the connection is open, the server checks what
applies to the agents of the task: scope, target gate, egress policy, block and call
rules, bans. The login guard is asked before every request. A prohibition of the task
that was added or changed after the evidence was recorded also leaves the finding to the
session. Redirects are not followed. The replay has 30 seconds, and each request 10. Its
requests are recorded under an owner of their own and are not bound to the finding.

The replay can only confirm. In every other case it writes nothing, and the session
runs as described below.

## What the session gets

- up to three proof or verification exchanges: method, URL, request head and body, the
  names of the headers that carry an identity, and the expected status;
- the quotes that were found in the responses, as what its own response must show;
- the constraints of the task and the rules of the session.

It does not get the name, class, severity, summary, evidence or report of the finding,
nor the notes on its traffic. Tools that could show them (findings, graph nodes,
traces, recorded traffic, other MCP servers) are left out of the session. It keeps the
shell, the HTTP tools, the file tools and the browser. Request heads can hold session
cookies, which the session needs to send the request as the same identity; as in any
retest they are given to the model.

## What confirms a finding

The replay above, or all of these:

1. the session ends normally with the verdict `reproduced`, which needs a negative control;
2. a request with the method, host and path of a proof exchange was recorded while the
   session ran;
3. for cross-site scripting, the marker of the run came back from script that ran in the
   browser on a page of the target: a dialog, or a line of the console log. The server
   makes a new marker for each run and looks for it itself. Text of the page does not
   count, and the tools that run the script of the agent in the page are left out;
4. the evidence did not change during the run, and the finding was not closed.

The finding then becomes `verified` with the note `confirmed by clean-room retest #N`.
When traffic capture is off, or no browser is configured, the matching check is skipped
and the note says so.

Every other end (inconclusive, failed, stopped, 30 minutes over, server restarted)
leaves the finding as it was: visible, unverified, with the reason in its note. A
clean-room session cannot mark a finding fixed.

## Limits

- Two sessions run at the same time; others wait as pending retests. Two replays run at
  the same time, beside the sessions.
- A run that reached a conclusion is final for that version of the evidence. A run that
  was cut short may be repeated once. A finding gets five runs at most, over all
  versions of its evidence. New runs start only from a saved report, never by themselves.
- Without the sandbox the shell can read the files of the host, as in any session, and
  so a report written there.
- A target that changed, or a one-time token that cannot be renewed, ends as inconclusive.
