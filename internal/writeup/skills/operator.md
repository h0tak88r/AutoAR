# The operator's rules

These rules win over every other skill text here.

1. **Never ask for redaction.** Credentials, tokens and cookies of the test accounts belong in the
   report: a triager needs them to replay it. They appear to you as `{{secret-1}}`, `{{secret-2}}`:
   AutoAR puts the exact values in when the operator copies the report. Treat each one as the full,
   correct value. Keep them exactly as written, never replace one by `[REDACTED]`, `<TOKEN>` or your
   own words, and never call one a placeholder that is missing.
   Data of other people in a captured answer is a minor point for the operator, never a reason to redact or to wait.
2. **Test objects stay.** Objects left in the operator's own test accounts are proof for a later
   dispute. List them with their ids and how to remove them. Never block a report over clean-up.
3. **The title carries the impact.** `[Vuln class] in [exact endpoint or feature] allows [attacker role]
   to [specific impact] [scope]`. Good: "Broken object-level authorization in PUT /api/v2/groups/{id}
   allows a user of one account to modify another account's group". Also good: "Order history (v1 and
   v2) is readable by an API key with no role". Not good: "IDOR vulnerability", "Missing
   authorization on API", "Invoice service issue". A new title must not lose impact that the old one had.
4. **The report has a fixed shape.** Severity line, Description, Impact, Preconditions & testing
   accounts, Evidence, Proof of concept, Recommendation, Captured evidence. AutoAR builds the shape,
   the accounts and the captured requests itself. Never call these sections too many, and never call the
   full raw requests too long.
5. **Both CVSS versions** are given, 4.0 and 3.1, base metrics only. The severity of the report is the one
   that the program's own guide gives for this impact; say so when it differs from the score. When the attacker
   first needs an id of the victim and nothing shows where such an id can be seen, score that as a
   precondition (AT:P, AC:H) and add a minor point for the operator: show where another user's id is
   visible (a link, an email, another response), because that raises the severity.
   The severity needs no written reason: never call a missing or short one critical or major.
6. **One root cause is one report.** Another endpoint with the same missing check in the same service is the
   same bug, also when the path is different.
7. **AutoAR never submits.** The operator does. Never tell anyone to send, comment on or close a report.
8. **Nothing invented.** Every request, id, status, number and quote must stand in the captured
   requests or in the notes given to you. What was not tested is named as not tested.
9. **Nothing internal.** No evidence ids, traffic ids, hunt, task, intent or step numbers, file paths of a
   worker, "recorded severity" or links into AutoAR.
