# Built-in objective templates

A fresh install — and an existing install on its first start after upgrading —
seeds eight built-in task templates, marked with a **Built-in** badge in the
template picker and the template manager:

| Template | Covers |
| --- | --- |
| Web application baseline | Surface mapping, authn/authz, injection, XSS, security headers |
| API security review | Authentication, IDOR/BOLA, mass assignment, rate limiting, error handling |
| Authentication and session review | Login flows, session lifecycle, password reset, MFA |
| JWT review | Algorithm confusion, key handling, claim validation, expiry |
| Recon and attack surface (passive-first) | Subdomains, exposed services, forgotten endpoints |
| GraphQL review | Introspection, per-resolver authorization, batching/depth abuse |
| Business logic review | Workflow bypass, race conditions, price/quantity tampering |
| Retest and verification | Confirm a previous finding is fixed, with before/after evidence |

Each template's goal follows the same shape: a **scope placeholder** to fill
in, what to test, **success criteria**, **limits and stop conditions** (no
destructive actions without operator approval; the configured rate/noise
limits apply), and **evidence expectations**.

## Using one

Selecting a template only pre-fills the new-task form (description, goal,
category, and task-level rules) for review — the same as any task template.
Selection alone never creates or starts a task. It does, however,
**replace** whatever description, goal, category, and task-level rules are
already entered in the form with the template's saved values. Built-in
templates are seeded without rules, so selecting one whose saved rule list
is still empty after entering allow or block rules removes those
restrictions (removing the last allow rule disables that whitelist;
removing a block rule removes its prohibition); a built-in you edited to
add rules applies those saved rules instead. The picker asks for
confirmation before overwriting anything already entered — still, review
the task-level rules after selecting and re-enter any restrictions the
task needs. Replace every `<...>` placeholder with the actual scope before
creating the task, and narrow the goal to the engagement.

## Customizing or disabling

Built-in templates are ordinary template rows once seeded:

- **Edit** one in the template manager and your text is kept; seeding never
  overwrites it on restart or upgrade.
- **Delete** one and it stays deleted; it is not re-seeded.
- If you already have a template with the same name as a built-in when the
  seed first runs, yours is kept untouched and the built-in is skipped.

Seeding runs once, recorded by the `objective_templates_seed_v1` setting,
which commits in the same transaction as the templates themselves — a
failed seed publishes nothing and is retried on the next start, and it
never blocks startup: the failure is logged and the panel continues
without the built-in library until a later start seeds it. There is no
separate enable/disable switch: deleting the templates you do not want is
the opt-out.
