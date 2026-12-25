# Login guard

Many targets lock an account after a few wrong passwords. When the operator gives
a task an account, that account belongs to the client, and a locked one stops the
test and disturbs its owner. The login guard keeps agents from getting there. It
needs no setting and no migration, and works while traffic is recorded.

## What counts as a login

A request that carries the name of a predefined account of the task together with
a password: HTTP Basic, or a form, multipart or JSON body, or a query, where one
field holds the account name and another one is a password field (`password`,
`pwd`, `pin` and the like) or holds the stored password. The password itself does
not matter, a guess counts like the stored one.

Predefined accounts are those the operator declared for the task. Accounts the
agents registered themselves, and any other name, are never held.

## When it stops

| Answer | Effect |
| --- | --- |
| 401, 403 | One refused login. With HTTP Basic only 401 counts: a 403 there means that the password was accepted. |
| 2xx | The count starts again, and this host accepts this password: it is never held from then on. |
| 3xx, other 4xx, 5xx, broken connection | Nothing. |

After two refused logins in a row the next ones are not sent. The count covers the
hosts of one registrable domain, since they often check the same directory. The
block ends when the operator stores another password for the account, or after 30
minutes, when one login goes out. A password that an agent saves does not end it.

Logins sent in parallel wait until the earlier ones are answered, 30 seconds at
most, when they could be one too many. `RaceHTTP`, the sequences and the variants
of `RawHTTP`, and `AuthMatrix` are refused as a whole when they hold more logins
than are left; send one login first, and once it is accepted there is no limit for
that password.

## What the agent sees

The proxy answers a held login with a 429 that starts with `[ARTEX-PROXY: login not
sent`, and the Bash result carries the same note. It names the account, never a
password. The answer does not come from the target and is not recorded.

## Limits

- A login form that answers a wrong password with 200 or a redirect is not
  recognised as a refusal.
- NTLM, Kerberos and Digest logins, and names written differently from the stored
  one (`CORP\alice` for `alice`), are not recognised.
- Traffic that does not go through the recording proxy is not seen. The state is
  kept in memory and starts empty after a restart.
