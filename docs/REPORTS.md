# Reports that are ready to submit

AutoAR writes the report of a finding, checks it and says what is still missing. You read it, copy it and submit it
yourself: AutoAR never sends, comments on or closes a report.

## On the page

Open a finding. Over its report stands one line:

| Line | Meaning |
|---|---|
| **Ready to submit** | every point below is met; the **Report** column says so too, unless a hunt says that the proof may be a decoy |
| **3 things to fix** | click it: what you have to do, what the text needs, and similar reports |
| **Same bug as …** | the same root cause is reported already |
| **Do not submit** | the check says this is no bug for this program |
| **Not checked yet** | a draft put together from the captured requests, without an AI |

- **Copy for HackerOne** (or the finding's platform) copies the whole text as it is.
- **Fix and check again** writes it anew from the evidence, checks it, corrects it and checks it again, up to three rounds.
- **Edit** changes the text yourself. Your text is checked, never replaced; **Rewrite it** asks first.

A report is written when a hunt proves a finding, when somebody sets a finding to **Confirmed**, or when you press **Write report**.
A finding that is still pending gets the draft only. Reports are written one after the other, a few minutes each.

## What stands in it

Title, severity line with CVSS 4.0 and 3.1, Description, Impact, Preconditions & testing accounts, Evidence, Proof of concept,
Recommendation, and under Captured evidence every request and response that proves the bug, in full. AutoAR takes these from what
a hunt recorded, or from the request and response of a finding, and never from an AI. The AI writes only the sentences around them.

- **Long answers** are cut after about 10 KB, those that prove the bug after 20 KB, with a note of their full size.
- **Test accounts** come from the Test accounts page: login, password, login address, role and ids, and which session was used
  in which request. An expired session is named with its end.
- **Nothing is redacted.** Passwords, tokens and cookies stand in the report as they were used. They are stored encrypted beside
  it (that needs `AUTOAR_HUNT_SECRET`), and only an admin sees them on the page and in the copied text. A member, a member's MCP token and
  Discord get `{{secret-1}}` in their place, in the finding's evidence too.
- **Objects left in the test accounts** are listed with their ids and how to remove them. They are no reason to hold a report back.
- **Nothing internal**: no evidence, traffic or step numbers, no worker's paths, no links into AutoAR.

## The hit of a scan

A hit of a scan gets a short report: a title, **Summary**, **Steps to reproduce**, **PoC** and **Impact**, and nothing else. The PoC
is the request that the scan sent and the answer, as they were; the AI writes the sentences.

- You see these parts from the first moment, made of what the scan stored. What a template says about itself is left out.
- For the 30 worst new hits of a scan, of medium severity and up and found with a template, an AI writes the text unasked, one
  after the other. For every other hit press **Write report**.
- When the answer does not show the bug, the line over the report says so: **Do not submit**, with the reason.
- Scans keep the request and the first 8 KB of the answer since 7.16.0. For an older hit **Write report** sends the request once
  more, if it is a plain GET and no program leaves the host out.
- The check asks for the request with its answer and for no severity, CVSS, test account or recommendation.

## Files

A finding keeps files beside its report: screenshots, a recording, a script, a HAR file. At most 50, each of at most 100 MB.

- They are stored in the database, as the result files of scans are, and only who may read the finding gets them. There is no public link.
- Everybody on the team can add and delete them. Both are in the activity log.
- Pictures are shown on the page. Everything else is only downloaded, HTML and SVG too: what a target sent never runs in AutoAR.
- They are not part of the report's text. Upload them to the platform yourself.
- A finding that is deleted takes its files along. Deleting scans leaves them.

## When it is ready

1. The title names the bug, the place and the impact.
2. The bug itself is there as a full request and response, and with it a control: the same request where it must be refused.
3. The accounts used are there with their exact credentials, or the report says that none is needed.
4. The severity is set, with both CVSS vectors, and a quote of the program's guide is really in its policy. A reason for the severity
   may be left out.
5. Your own reports, the program's disclosed ones on HackerOne and the other findings in AutoAR were looked through for the same root cause.
6. Nothing internal is in the text.
7. The triage has nothing left that is critical or major. It follows the skills in `internal/writeup/skills` with the operator's
   rules (`operator.md`) on top.

Through MCP a finding cannot be set to validated or reportable before that. A person can set **Confirmed** at any time.

## MCP

`write_finding_report id=12` writes the report or returns the one there is, with the check. When the captured requests do not show the title, severity or score that was recorded, it corrects them on the finding too, and says what they were and why.

- `action=check` checks a text you changed with `update_finding`.
- `action=write` writes it anew. A text that a person or an agent saved is only checked.
- `action=rewrite` replaces such a text too.
- `requests=[{"id": "…", "kind": "control", "shows": "…"}]` adds further captured requests by their traffic id.
- `ids=[…]` queues up to 200 findings.

`finding_files finding_id=12` works with the files: `action=list`, `get` (the text of a text file, of another one what it is),
`add` and `delete`. A small file goes in as `text` or `base64`. For a larger one leave both out: the answer is an address that takes
this one file, once, within 15 minutes, for example `curl -F file=@poc.mp4 https://autoar.example.com/api/finding-upload/…`.
