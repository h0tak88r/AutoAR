# Directory exports (Active Directory)

Collectors such as SharpHound or certipy write what an account can read in an
Active Directory into files. These files are large, and what matters in them is
rarely one entry but a chain of several. A worker hands them to
`ingest_ad_surface`, which reads them in code, without a model, and computes who
reaches the objects that control the domain. `ad_attack_paths` answers questions
about the result. Both work on files only: they send nothing, neither to a domain
controller nor to anything else, and they collect nothing themselves.

```json
{"paths": ["bh/users.json", "bh/groups.json", "bh/computers.json", "bh/domains.json"]}
{"paths": ["../shared/certipy.json", "smb-signing.xml"], "target_host": "192.0.2.10"}
{"unsigned_hosts": "unsigned.txt"}
{"paths": ["new/users.json", "new/groups.json"], "replace": true}
{}
```

- `paths` are files in the directory of the worker or in `../shared`, at most 100.
- `content` is the text of one small export (up to 1 MiB) instead of a file.
- `unsigned_hosts` is a file with hosts that do not require SMB signing, one on
  each line. Such a list does not say what it is, so it has its own field. When a
  line is no host, such as a user name with a password, or too long for one, nothing of
  the file is kept.
- `target_host` is a host in the declared scope that the coverage cells are for,
  such as the address of a domain controller. It is checked before a file is
  opened, and one outside of the scope is refused.
- `replace` forgets what was ingested before.
- Without a file the stored directory is computed again. That is useful after an
  account was saved with `save_task_credential`.

## Which exports it reads

| Export | How to make it | What it adds |
|---|---|---|
| BloodHound collector, JSON of version 4 or later | run the collector with all methods and unpack its ZIP | objects, members, permissions, delegation, policies, trusts, certificate services, sessions and local groups |
| certipy 4 or 5, JSON | `certipy find -json`, with `-oids` for issuance policies | certificate authorities and templates |
| ldapdomaindump, JSON | the files `domain_*.json`, also those of `--grouped-json` | accounts, groups, computers, password policy, trusts |
| nmap, XML | `-oX` with the script `smb2-security-mode` | SMB signing |
| NetExec, text or CSV | its console output or log, or `export hosts detailed` of its database | SMB signing; from version 1.5 on also LDAP signing and channel binding |

The format of a file is recognized by its content. A UTF-8 byte order mark is no
problem. These are refused, with a message that says why:

- a ZIP archive, that of the collector included: unpack it first;
- UTF-16, which a redirect in Windows PowerShell can write: save it as UTF-8;
- files of BloodHound 3 or older, of AzureHound, and OpenGraph files;
- files that have only sessions, local groups or deleted objects;
- the text, CSV, HTML or grep output of certipy and ldapdomaindump;
- an export of the credentials that NetExec stored.

A default run of SharpHound leaves out the user rights on hosts and the registry
of certificate authorities and domain controllers. Without them more ways stay
conditional. ldapdomaindump has nearly no permissions, so on its own it shows
memberships and settings, but few ways.

## Calls add up

Each call adds to what was ingested before, in any order. An object is recognized
by its SID, its name, its distinguished name or its host name, so a scan of nmap
completes a computer that BloodHound knows. For the signing of a host the scan
counts, not the directory. A later export never removes an object or a permission:
when the directory was cleaned up, export it again and use `replace`.

What the analysis needs is stored in `../shared/ad_surface.json`, so every worker
of the task can ask about it. Any of them could also change the file, so it is
checked like an export when it is read. If it is damaged, ingest the exports again
with `replace`.

A file with an error is listed in `file_errors`. What was read of it before the
error is kept, and `partial` marks it in `sources`. If nothing could be read of any
file, nothing is stored and the old state stays.

## What is written

- One fact with the hash of the result, the number of objects of each kind, the
  weak settings with their counts, and up to 10 ways. Those of the saved accounts
  come first. The same result again writes no second fact.
- In a coverage task, cells for each domain: `ad:<category>` with the risk area
  `privilege_escalation` for each category of step except `membership` on the ways
  that the result shows, and `ad:settings` with `misconfig` for weak settings.
- A domain that is not in the declared scope gets no cell, a trusted one included.
  `frontier_skipped` says so. When only addresses are in the scope, give
  `target_host`: then all cells are for that host. The tool never extends the
  scope.

Descriptions, comments, command lines and every value of an attribute that can
hold a password are dropped while the file is read. Only the fact that such an
attribute has a value is kept, and shown as a weak setting. No password, hash or
key gets into the snapshot, the fact or the result.

## How to read the result

```json
{"start": "HELPDESK@CORP.EXAMPLE", "member": "ALICE@CORP.EXAMPLE",
 "target": "DOMAIN ADMINS@CORP.EXAMPLE", "weight": 12, "status": "complete",
 "accounts": 14, "steps": [
  {"from": "HELPDESK@CORP.EXAMPLE", "edge": "ForceChangePassword", "to": "SVC_SQL@CORP.EXAMPLE"},
  {"from": "SVC_SQL@CORP.EXAMPLE", "edge": "MemberOf", "to": "DOMAIN ADMINS@CORP.EXAMPLE"}]}
```

- `start` holds the right that the way begins with. `member` is the account of the
  question that is in it. `accounts` counts the users and computers that have the
  start through membership and are not known to be disabled.
- `target` is in tier zero: the administrators of the domain and the forest, the
  operator groups, domain controllers, the domains themselves, certificate
  authorities, `AdminSDHolder`, and what a collector marked as high value.
- `status` is `complete` when the exports show everything the way needs. It is
  `conditional` when something is open; `needs` says what, for example that a
  password has to be guessable or that a session may be over.
- `via` in a step names what it goes through, such as a template and its
  certificate authority. `others` counts ways that differ only in that.
- `edges` explains each kind of step: `allows` says what it permits, `fix` how to
  close it.

`paths` start from the groups that hold every ordinary account, among them
`Domain Users`, `Domain Computers`, `Authenticated Users` and `Everyone`, and from
"ANY HOST ON THE NETWORK" for what needs a place in the network or no account.
Each way of a start begins with another step, so closing one does not close the
next. `from_saved_accounts` has the ways of accounts that were saved for the task.
No way begins with a saved account that the exports show as disabled, because it
cannot sign in: `saved_accounts_disabled` names those.
A saved account counts only when its entry names the domain, as `CORP\alice`,
`alice@corp.example` or in its domain field: a login of a web application can have
the same name. The domain is its DNS name or the first label of it. A NetBIOS name that
differs, or the name of a host, is not recognized: save the account as
`alice@corp.example`.

- `exposed` lists other principals that have a way of their own.
- `exposures` are weak settings, with a count, some names and the fix.
- `not_assessed` says what the exports as a whole do not show. Read it before you
  conclude that something is fine.
- `left_out` counts what was read and not used, such as rights that tier zero
  groups have by design. It counts every reading, also of the same file again.
- `cut` appears when a limit was reached. Then ways can be missing.

A result has at most 24,000 bytes. When `result_shortened` is set, lists or
the text of an error are shorter and the totals still count everything; ask
`ad_attack_paths` for the rest.

## Queries of `ad_attack_paths`

```json
{"from": ["CORP\\alice"]}
{"from": ["alice@corp.example"], "to": "SVC_SQL@CORP.EXAMPLE"}
{"categories": ["acl", "gpo"], "complete_only": true, "limit": 20}
{"view": "exposed"}
{"node": "HELPDESK@CORP.EXAMPLE", "direction": "in"}
{"view": "summary"}
```

- `view` is `paths` (default), `exposed`, `node` or `summary`. With `node` set it
  is `node`.
- `from` takes names, SIDs and host names, at most 50. The default is the saved
  accounts that the directory has and does not show as disabled, or else the groups
  of every ordinary account. An account that is named here counts in any case.
  With `exposed` they are the principals to leave out, by default always those
  groups.
- `to` is one object. The default is everything in tier zero.
- `categories` keeps only edges of these categories; on a way memberships always count,
  with `node` they are the category `membership`.
  `complete_only` leaves out every edge with an open point. With `node` it changes
  nothing: there `needs` shows the open points.
- `limit` is the number of ways (10, at most 50), or of edges for each direction
  with `node` (50, at most 200).

| Category | Edges | Meaning |
|---|---|---|
| `membership` | `MemberOf`, `ControlsDomain` | member of a group; control of the domain by design |
| `acl` | `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `Owns`, `AllExtendedRights`, `ForceChangePassword`, `AddMember`, `AddSelf`, `WriteSPN`, `AddKeyCredentialLink`, `AddAllowedToAct`, `WriteAccountRestrictions`, `WriteAltSecurityIdentities`, `ReadLAPSPassword`, `ReadGMSAPassword`, `DCSync`, `SyncLAPSPassword`, `Contains`, `AddComputer` | permissions on objects, the containers that pass them on, and new computer accounts |
| `gpo` | `WriteGPLink`, `GPLink`, `GPOAppliesTo` | who decides which policy applies, and to what |
| `delegation` | `UnconstrainedDelegation`, `AllowedToDelegate`, `AllowedToAct` | accounts that may act for other users |
| `kerberos` | `Kerberoastable`, `ASREPRoastable` | accounts whose password can be guessed offline |
| `pki` | `ADCSESC1` to `ADCSESC11`, `ADCSESC13`, `ADCSESC15`, `ADCSESC16`, `HostsCAService`, `GoldenCert` | certificate services; `adcs` means the same |
| `signing` | `RelayToSMB`, `RelayToLDAP` | hosts that do not require signing; `relay` means the same |
| `local` | `AdminTo`, `CanRDP`, `CanPSRemote`, `ExecuteDCOM`, `DumpSMSAPassword` | rights on a host |
| `session` | `HasSession` | who was logged on to a host |
| `trust` | `HasSIDHistory`, `SameForestTrust`, `SpoofSIDHistory`, `AbuseTGTDelegation` | from one account or domain to another |

Most names are those of BloodHound. It has other names for the relay edges and
`ADCSESC8` (`CoerceAndRelayNTLMTo...`) and for unconstrained delegation
(`CoerceToTGT`), and splits ESC6, ESC9 and ESC10 into a and b.

Some kinds are always conditional, because no export shows what else they need:

- a weak password: `Kerberoastable`, `ASREPRoastable`, `WriteSPN`;
- a logon of somebody else: `UnconstrainedDelegation`, `AbuseTGTDelegation`,
  `RelayToSMB`, `RelayToLDAP`, and a session that is still there: `HasSession`;
- rights on the host behind the logon: `CanRDP`, `CanPSRemote`, `ExecuteDCOM`;
- a domain controller of version 2016 or later that has a certificate:
  `AddKeyCredentialLink`; a certificate for a logon: `WriteAltSecurityIdentities`;
- a policy that the principal may edit: `WriteGPLink`;
- another account than those of the built-in groups, whose SIDs are always filtered
  between forests: `SpoofSIDHistory`.

## Certificate services

| Class | What the result says |
|---|---|
| ESC1, ESC4, ESC5, ESC7, ESC13 | complete when the exports show every setting. ESC5 through a root CA, an AIA CA or the NTAuth store is always conditional. ESC13 leads to the linked group, not to the domain |
| ESC2, ESC3 | complete only when an export shows that the authority does not restrict enrollment agents, which only BloodHound does |
| ESC6 | complete when the certificate does not have the SID of the requester, because of the template or the authority, or when a domain controller maps certificates by name. Otherwise conditional: an updated authority adds the SID, and an updated domain controller asks for it. When neither the template nor the authority leaves the SID out, all domain controllers are known to be strict and none maps by name, there is no way |
| ESC9, ESC16 | always conditional: with the updates of September 2025 a domain controller accepts no certificate that is not bound to a SID, whatever its registry says. When all domain controllers are known to be strict, there is no way |
| ESC10 | complete when a domain controller is known to map certificates by name, and conditional without the registry data. When no domain controller does it, there is no way |
| ESC8, ESC11, ESC15 | always conditional: a position in the network, or a missing update of the authority |
| ESC12, ESC14, ESC17 | not modelled, and named in `not_assessed` when the exports have certificate services. A right to write the mappings of an account is shown as `WriteAltSecurityIdentities` |

ESC10 covers the mapping of client certificates over TLS. ESC9, ESC10 and ESC16
also need a right to change another account, which only BloodHound exports.

Who may enroll at an authority and who manages it is what the authority itself says.
Its object in the directory counts only while no export has that.

## How ways are ranked

Each edge has a weight, and the lightest ways come first. A direct permission is
about 10, what needs a guess or a place in the network 32 to 42, a membership 0.
Each open point that is not usual for the kind of edge adds 6. A tie goes to the
way with fewer steps. The weight says how direct a way is. It is no severity and no
probability.

## How the planner sees it

The ways of the newest summary become leads in `unlocked_chains`, with an `id` that
begins with `ad_path@`, at most three at a time. Only an export backs them, so they get
the places that other leads leave free. A lead is not offered while an open intent carries it.
It goes away for good when an intent for it ends with a finding or a verified fact,
or ends negative with nothing left to test. Then the next way takes its place.
Ingesting the same directory again does not bring it back; for a way that was found
closed, an export that settles its open points does. A way that is no longer in the
newest summary has no lead.

## Limits

- 256 MiB for a file, 1 GiB for all files of a call and 128 MiB of names in the
  stored directory. A file that goes over one of them is in `file_errors`.
- 200,000 objects, 2,000,000 relations, 3,000,000 edges, and a budget for rights
  that are needed together. `cut` names what was reached.
- An export is as old as the day it was made. Sessions in particular are gone soon.
- Collectors do not export deny entries. A right that is shown can be taken away by
  one.
- Sessions, local groups and user rights of hosts are there only if they were
  collected, and the account that collected sees only what it may read.
- SMB signing of a host, and LDAP signing and channel binding of a domain controller,
  are known only from a scan or from BloodHound. An unknown setting is never shown as
  a weak one: `not_assessed` says for how many computers and domain controllers it is
  unknown.
- Policies that are linked to a site, and security and WMI filters, are not
  evaluated. A disabled policy counts, because who may edit it can turn it on.
- An SID in the history of an account is a conditional way over a trust between two
  forests, also over one that is known to filter SIDs. Over one that is known not to
  filter them it is a complete way. With a RID below 1000 it is no way over either.
- `Everyone` and `Authenticated Users` hold the accounts of their own forest and of
  the domains that it trusts. When the exports do not show whether there is such a
  trust, what needs one is conditional; when they list the trusts and it is not among
  them, there is no way. A domain that can belong to a trusted forest, because the
  exports do not show the domains of that forest, stays conditional too.
- An object without a SID is matched with those of other exports by its name. When two
  have the same name, neither is taken for the other.
- certipy names groups without their SID. The built-in groups are recognized in
  English, and in German, French or Spanish when the file has both Domain Admins and
  Enterprise Admins in that language. In other languages read a BloodHound export or
  one of ldapdomaindump too: without the SIDs the rights that administrators have by
  design look like ways.
- A way is computed, not tried. Prove it as far as the rules of the task allow
  before you report it. A conditional way is a lead, not a finding.
