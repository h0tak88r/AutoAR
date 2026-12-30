---
name: ad-network-audit
description: "Invoke this skill when the task is an authorized audit of Active Directory or of internal network segmentation: inventory of SMB, LDAP, Kerberos and WinRM services, SMB and LDAP signing, anonymous sessions, share permissions, Kerberos delegation and weak service accounts, domain trusts, and the boundaries between network segments."
---

# Active Directory and internal network audit

This skill checks how a domain and the network around it are configured: what is exposed, which protections are enforced, and which rights are wider than needed. It reads settings and directory attributes. Taking over accounts or moving between hosts is not part of it.

## Boundaries

- Only address ranges, domains and trusts the engagement names. A trusted domain is a separate scope until the operator confirms it.
- No password guessing, not even one password over many accounts: a lockout stops real people from working. Use the accounts supplied for the audit, and stop after one refused login to ask.
- No interception or relaying of authentication, no name resolution poisoning, no forced authentication, no collection of password hashes or tickets to recover passwords. The settings that would allow these are what you report.
- Do not change objects, group membership, ACLs or passwords, and do not run commands on hosts.
- Personal data in the directory or on shares stays there: count and name the location, do not copy it.
- Scan slowly. Old printers, controllers and industrial devices can fail under a normal scan; ask for exclusions first.

## Tools

| Tool | Use | Where it exists |
|---|---|---|
| nmap | ports, and the `smb2-security-mode` and `ldap-rootdse` scripts | full nmap in the panel image. In the task worker, `nmap` is a TCP connect scan of single hosts through the task proxy: no scripts, no ranges, no UDP |
| impacket, ldap3 | SMB and LDAP reads from Python | panel image only, with `/usr/bin/python3` (the `python3` on the PATH does not have them). The library is there; most example scripts are not |
| dig | domain controllers through SRV records | both images |
| `ingest_ad_surface`, `ad_attack_paths` | read exports offline: BloodHound collector, certipy and ldapdomaindump JSON, and the signing results of nmap and NetExec. Only exports that the operator supplied or that the declared account was allowed to collect. Nothing is sent | task worker |
| netexec, smbclient, ldapsearch | the same checks with less typing | not shipped; verify with `command -v` |

In the task worker, SMB and LDAP clients have no direct route to the target. A timeout there says nothing about the target: record the check as not done and say what it needs.

SMB signing can be read from the negotiation, without a login:

```sh
nmap -Pn -p445 --script smb2-security-mode --max-rate 20 -oX smb-signing.xml 192.0.2.10
```

"Message signing enabled but not required" is the observation; "enabled and required" is the expected state.

## Phase checklists

### Phase 1: inventory of services and authentication surfaces

- [ ] domain controllers and their roles: `dig SRV _ldap._tcp.dc._msdcs.<domain>`.
- [ ] per host: SMB (445, 139), LDAP and LDAPS (389, 636, 3268, 3269), Kerberos (88), WinRM (5985, 5986), RDP (3389), RPC (135), MSSQL (1433).
- [ ] operating system versions out of support, and SMBv1 still offered.
- [ ] load scan results with `ingest_scan_output`, so that hosts and ports are recorded once.

### Phase 2: protocol hardening

- [ ] SMB signing required on every host, not on domain controllers alone. `ingest_ad_surface` reads the reports of nmap (`-oX`) and NetExec.
- [ ] LDAP signing and channel binding required on domain controllers. Prefer the policy value supplied by the operator to a test login.
- [ ] NTLMv1 and LM refused, NTLM restricted where possible (policy export).
- [ ] LLMNR, NetBIOS name service and WPAD turned off by policy.
- [ ] WinRM over HTTPS or Kerberos only, and reachable from administration hosts only.

### Phase 3: anonymous and low-privilege access

- [ ] SMB null session: one attempt per host; note whether shares or accounts can be listed.
- [ ] LDAP anonymous bind: the root DSE is public by design. Reading the domain naming context without an account is the observation.
- [ ] shares: share permission and file permission together. Look for write access given to `Everyone`, `Authenticated Users` or `Domain Users`.
- [ ] secrets left on readable shares, `SYSVOL` policy files included: report path and kind, do not decode or use them.

### Phase 4: directory configuration (read with the supplied account)

- [ ] with exports of the directory: `ingest_ad_surface` first, then `ad_attack_paths` for single accounts and objects, before you read attributes by hand. Read `not_assessed`: the exports do not show everything below.
- [ ] each step of a way checked read-only in the directory before it is reported. A way with the status `conditional` is no finding. The `fix` that the tool names goes into the report.
- [ ] unconstrained delegation: `userAccountControl` has `0x80000` on an account that is not a domain controller.
- [ ] constrained and resource-based delegation: `msDS-AllowedToDelegateTo`, `msDS-AllowedToActOnBehalfOfOtherIdentity`, and who can write the second one.
- [ ] service accounts: a user object with `servicePrincipalName`, an old `pwdLastSet`, or RC4 still allowed in `msDS-SupportedEncryptionTypes` (`0x4`; when unset, the default of the domain controllers applies). Managed service accounts are the expected state.
- [ ] accounts without Kerberos pre-authentication (`0x400000`), with a password that never expires (`0x10000`), or without a required password (`0x20`).
- [ ] privileged groups: size, nested groups, service accounts and stale accounts inside; use of `Protected Users`.
- [ ] `ms-DS-MachineAccountQuota` above 0, password and lockout policy, LAPS deployed.
- [ ] write rights of ordinary groups on privileged objects, on policy objects and on the domain root.
- [ ] certificate services: templates that let ordinary users enrol and choose the subject name.

### Phase 5: segmentation and trusts

- [ ] an expected matrix of source segment, destination and port, from the operator, before any test.
- [ ] each forbidden pair tested with a TCP connect from the segment you were given. "Filtered" and "no route from here" are two results; keep them apart.
- [ ] a segment in the approved scope without a direct route: `register_pivot` records a tunnel that is already open. Without one, list the segment as not tested.
- [ ] administration protocols (SMB, WinRM, RDP, SSH) between workstations, and from user segments to servers.
- [ ] trusts: `trustedDomain` objects, direction, transitivity, and SID filtering (`trustAttributes` has `0x4` on an external trust).

## Reporting bar

- Quote the attribute or the negotiation result, the host or distinguished name, the account used and the time. SMB and LDAP are not in the recorded HTTP traffic: keep the tool output in the work dir and quote it in `record_fact`.
- A weak setting alone is an observation. A finding needs a measured consequence with the supplied account: a listing that should be refused, a share an ordinary user can write to, a forbidden port that answers.
- To show write access, read the permission. Create a test file only when the operator agreed, with a clear name, and remove it.
- Describe what a setting would allow in words, and mark it as not demonstrated.
- Group hosts with the same setting in one entry with a count, and give the policy that fixes them.

## Completion self-check

- [ ] no login was tried with an account that was not supplied, and no account was locked.
- [ ] every host tested was in scope, and hosts not reached are listed as not tested.
- [ ] no password, hash or ticket in the notes, the facts or the report.
- [ ] nothing changed in the directory or on the shares.

## References

- Microsoft security baselines and "Best practices for securing Active Directory".
- CIS Benchmarks for Windows Server; ANSSI Active Directory security control points.
