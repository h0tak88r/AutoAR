---
name: bounty-checks
description: How to test one bug class in a bug bounty hunt - what to send, what proves it, what is a false alarm. Load it once, before a check of a class you are not sure how to prove.
---

# Checks by bug class

Read only the section of your class. The hunting rules win over everything here: two own accounts (A and B), 5 to 10 requests, only objects A or B owns, stop at the first proof.

## Access between accounts (IDOR, BOLA)
- Collect ids of B's objects with B's session. With A's session request the same object: read, then PUT/PATCH/DELETE on a throwaway object B made for this.
- Try the siblings of a route that refuses: /{id}/export, /download, /invoice, /history, /messages, /attachments, /share; the list call with ?user_id= or ?owner=; the id in the body or in a bulk call; /v1 or the mobile path; another content type.
- Random ids (UUID): the bug stands, but say where an attacker gets the id (a list, a shared link, an email, another response).
- Proof: A's session, B's id, B's private data in the answer or B's object changed (read it back as B). Plus the same request without a session.
- False alarm: public data, A's own data, an empty 200, an error text inside a 200.

## Roles, teams, invitations
- With the lower role call what the interface hides from it. Invite or change a role to one above your own. Accept an invitation twice, from another account, after it was withdrawn. Use the old session after removal from the team.
- Proof: the account did something its role must not do, and the change is visible from another account.
- False alarm: an admin page that loads but whose data calls all refuse.

## Writable fields (mass assignment)
- Read the object, send it back with one more field changed: role, is_admin, plan, verified, owner_id, credit, price, status. Read it again.
- Proof: the value changed and gives something (a page, a price, a right). Echoing the field without storing it is nothing. Put the old value back.

## Money, limits, order of steps
- Note balance and stock first. Quantity -1, 0, 0.5, 999999; price, currency or total sent by the client; a coupon twice, in other case, or two at once; refund twice, refund more than was paid, cancel after delivery; skip the payment step; change the cart after the price was fixed; a trial again.
- Proof: numbers before and after, and the server's own record (order, invoice, wallet) that kept the wrong value.
- False alarm: a wrong total on the page that the server corrects at checkout.
- Race (coupon, withdraw, vote, invite): at most 10 parallel requests, once. Proof is the count above the limit.

## Sign-in, reset, sessions, OAuth, SSO
- Reset: is the token bound to the account, usable twice, alive after a password change, visible in an answer or Referer? Does Host or X-Forwarded-Host change the link in the mail to your own second account?
- Change of email or password without the old password. Second factor: call the next step directly, reuse a code, use the code of the other account.
- OAuth: redirect_uri with another path, subdomain or suffix; missing or unbound state when linking an account; a code used twice; an email from the provider that is not verified. JWT: alg none, HS256 signed with the public key, another aud, an expired token.
- SAML: remove the signature, change NameID, a second assertion.
- Proof: signed in as your own second account without its secret. Text that merely differs is nothing.

## Injection
- SQL: a quote and a doubled quote; then a true and a false condition with the same length; then arithmetic (id=5-1). Two answers that follow the condition, three times each. Proof: the database version or one own row. An error page alone is nothing. No sleep above 5 seconds.
- Template: {{7*7}}, ${7*7}, <%=7*7%> giving 49 from the server. In the browser only it is XSS.
- Command and path: a marker in the output (id), or a file everyone may read. Stop there.
- XXE and XML uploads (SVG, DOCX, SAML): an entity that returns a harmless file.
- Nothing comes back (command, XXE): let it fetch an address from `dnslog` create, one per place.

## Text shown to users (XSS)
- Send a unique marker, find it in the raw answer, note the place (text, attribute, script, URL). Then the smallest text that leaves that place. Reflected markup is only proven when it runs in a real browser on the target's origin: load the skill `browser`, it says how.
- Stored: written by A, seen by B or a higher role. Where only staff looks (support form, moderation, logs): the script tag from `dnslog` create, its hit names the page. DOM: location, postMessage or storage into innerHTML, eval or a script URL.
- False alarm: encoded output, JSON content type, blocked by the page's CSP, only in your own console.

## Server fetches a URL (SSRF)
- Webhooks, import by URL, previews, avatars by URL, PDF and image rendering. First an address from `dnslog` create: an HTTP request from the server, not only DNS.
- Then one internal address that shows reach (127.0.0.1 or the cloud metadata address), other spellings of it, or a redirect to it. Proof: the body of the internal answer. Do not go through ports or hosts.

## Cache
- Your own page, always with a unique query parameter as cache buster. Deception: /account/x.css as A, then the same URL without a session returns A's page. Poisoning: a header outside the key changes the answer, then a clean request gets it.
- False alarm: Cache-Control no-store, or your value is part of the key.

## GraphQL
- Introspection is not a finding, it is a map. Try node(id:) and every field that takes an id with A on B's object, mutations the interface does not offer, one alias batch of at most 10 where a limit counts requests.

## Secrets and exposed files
- Read scripts, source maps, /.well-known and old versions for keys, hosts and routes. Public by design: publishable payment keys, analytics ids, Firebase web keys, map keys. A key is a finding only after one harmless call shows what it opens.
