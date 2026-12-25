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

All of these:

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

- Two sessions run at the same time; others wait as pending retests.
- A run that reached a conclusion is final for that version of the evidence. A run that
  was cut short may be repeated once. A finding gets five runs at most, over all
  versions of its evidence. New runs start only from a saved report, never by themselves.
- Without the sandbox the shell can read the files of the host, as in any session, and
  so a report written there.
- A target that changed, or a one-time token that cannot be renewed, ends as inconclusive.
