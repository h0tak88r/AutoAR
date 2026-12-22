package agent

// Rules of the report writer that the server checks or that decide the severity.
// They are apart from the prompt around them.

// bountyProofRule goes with server/autoar_proof_order.go.
const bountyProofRule = `- Is it this request that caused the effect? When the hunt changed something else with the same session before the proof (the same value through another endpoint, a role, a plan), the proof shows nothing about this request. The server compares the capture and names such a request. Bind it as "supporting" only when it is a step of the attack, and then write it into the steps. Otherwise: lead, with "undo it, read back, repeat the check alone" as the next test, or reject when the evidence shows no effect of its own.`

// bountyDuplicateRule goes with server/autoar_duplicates.go.
const bountyDuplicateRule = `- **duplicate**: the same missing check on the same resource as another finding of the task; another id, parameter value, API version or client does not make it a new bug. Put that finding_id in duplicate_of, the vector of what this one proves in cvss_vector, and compare the two in compared: which one starts from the lower privilege, which one shows the worse impact? The report must show the strongest proven case. When that is this finding, do not close it: use **submit** with replaces=<the other finding_id>, and the server closes the other one. The same goes when only this one has captured proof.`

// bountySeverityRule is how the vector follows from what was shown.
const bountySeverityRule = `**cvss_vector**: CVSS 3.1 of what the traffic shows, neither more nor less.
- PR: where the attacker starts. N without any login. L for an account anyone can get or be invited to: customer, member, guest. H when the attack needs an admin or owner to begin with.
- C: what the opened object holds for a real customer, not how dull the test data in it is. H for files, messages, tickets, invoices, personal or money data, credentials. A credential is whatever lets its holder in: a password, key or session, and just as well a join, invitation, reset or login link of another account or workspace. H also when the attacker chooses what is read, a file on the server or a table of the database, although the one shown was harmless. L for names, ids, states or counts alone. N when nothing of another account was read.
- I: H when another customer's object was changed or deleted in what matters; when an account got or gave away a higher role or right than it has and the answer or a later read shows it stored; or when the attacker got money, goods or a paid service without paying the price: an unpaid order set to paid, a total lowered by a negative quantity, a refund above the payment, a credit used twice. L for a side field such as a label. N when nothing was changed.
- A gained role (member to admin or owner), also one handed out by an invitation: I:H as above. C by a captured answer the lower role was refused before: H when it holds other users' data, L when it opens something with less, N without such an answer.
- A:N unless something was destroyed. AC:H when the victim's id cannot be guessed (random UUID) and was not found elsewhere. S:C only for another component, such as script in a victim's browser: reflected or stored XSS is UI:R/S:C/C:L/I:L unless more was shown.
- By a callback alone: C:L for a resolved XML entity, C:H/I:H/A:H for a command that ran.
- Not shown is not counted: no takeover, no "all customers", no write from a read. The worker's severity does not count either way.
- Only a **lead** is rated by its claim, as if the missing proof were there: the owner sees which lead is worth finishing.`
