// Unapproved task scope rows: the worker's egress stays closed until an operator
// promotes each one through POST /api/tasks/{id}/scope.
import type { TaskEgressGrant, TaskScopeRow } from "@/lib/types";

export type ScopeApproval = {
  key: string;
  kind: TaskScopeRow["kind"];
  value: string;
  label: string;
  inherited: boolean;
};

// hostMask returns the bare address of a single-host CIDR: IPv4 /32 or IPv6 /128.
// A bare suffix check would also strip an IPv6 /32 network down to one address.
// The prefix length is numeric so equivalent spellings such as /032 and /0128
// (accepted by net.ParseCIDR) take the same path.
function hostMask(net: string): string | null {
  const match = /^(.+)\/(\d+)$/.exec(net.trim());
  if (!match) return null;
  const bits = Number(match[2]);
  const addr = match[1];
  // A valid address never contains whitespace. Reject it here instead of
  // letting canonicalHost trim an internal boundary such as "203.0.113.7 /32"
  // into an address the server would otherwise reject.
  if (/\s/.test(addr)) return null;
  if (bits === 32 && addr.includes(".") && !addr.includes(":")) return addr;
  if (bits === 128 && addr.includes(":")) return addr;
  return null;
}

// canonicalIPv4 returns the dotted form of a valid IPv4 address. Go's
// net.ParseIP rejects leading zeros, so they are rejected here too rather than
// writing a value the server would refuse.
function canonicalIPv4(addr: string): string | null {
  const parts = addr.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((part) => (/^(0|[1-9]\d{0,2})$/.test(part) ? Number(part) : Number.NaN));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets.join(".");
}

// parseIPv6 expands an IPv6 address (including a dotted IPv4 tail) into eight
// 16-bit groups, or returns null when the text is not a valid address.
function parseIPv6(addr: string): number[] | null {
  if (!addr.includes(":")) return null;
  const halves = addr.trim().toLowerCase().split("::");
  if (halves.length > 2) return null;
  const parseGroups = (text: string, allowIPv4: boolean): number[] | null => {
    if (text === "") return [];
    const out: number[] = [];
    const parts = text.split(":");
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (part.includes(".")) {
        // An embedded IPv4 address is only valid as the final 32 bits.
        if (!allowIPv4 || i !== parts.length - 1) return null;
        const v4 = canonicalIPv4(part);
        if (!v4) return null;
        const [a, b, c, d] = v4.split(".").map(Number);
        out.push((a << 8) | b, (c << 8) | d);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
        out.push(Number.parseInt(part, 16));
      }
    }
    return out;
  };
  if (halves.length === 1) {
    const groups = parseGroups(halves[0], true);
    return groups && groups.length === 8 ? groups : null;
  }
  const head = parseGroups(halves[0], false);
  const tail = parseGroups(halves[1], true);
  if (!head || !tail) return null;
  const missing = 8 - head.length - tail.length;
  if (missing < 1) return null;
  return [...head, ...Array<number>(missing).fill(0), ...tail];
}

// formatIPv6 writes the lowercase form PostgreSQL returns for a cidr: the
// longest run of zeros is compressed (RFC 5952) and an IPv4-mapped address is
// printed with a dotted tail (::ffff:a.b.c.d).
function formatIPv6(groups: number[]): string {
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const hi = groups[6];
    const lo = groups[7];
    return `::ffff:${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
  }
  const hex = groups.map((group) => group.toString(16));
  let bestStart = -1;
  let bestLength = 0;
  for (let i = 0; i < hex.length; ) {
    if (hex[i] !== "0") {
      i++;
      continue;
    }
    let end = i;
    while (end < hex.length && hex[end] === "0") end++;
    if (end - i > bestLength) {
      bestStart = i;
      bestLength = end - i;
    }
    i = end;
  }
  if (bestLength < 2) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLength).join(":");
  if (left && right) return `${left}::${right}`;
  return left ? `${left}::` : `::${right}`;
}

// canonicalHost returns the canonical text of an IPv4 or IPv6 address, or null
// when it is not valid. PostgreSQL stores a cidr in this form, so comparing
// canonical text makes equivalent spellings (2001:0db8::1 and 2001:db8::1) the
// same host instead of two grants.
function canonicalHost(addr: string): string | null {
  const v = addr.trim();
  if (!v.includes(":")) return canonicalIPv4(v);
  const groups = parseIPv6(v);
  return groups ? formatIPv6(groups) : null;
}

// isIPv4Mapped reports whether an IPv6 address is in ::ffff:0:0/96. Go's
// net.IP.To4() is true for these, so db/task_scope.go's ipToHostCIDR appends
// /32 to the IPv6 spelling and PostgreSQL rejects the result as a host-bits
// CIDR. Keep the /128 spelling for these hosts.
function isIPv4Mapped(addr: string): boolean {
  const groups = parseIPv6(addr);
  if (!groups) return false;
  return groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff;
}

// hostTarget canonicalizes a single-host scope value. IPv4 /32 and ordinary
// IPv6 /128 approve as a bare ip, which promotes the agent's ip row. An
// IPv4-mapped IPv6 /128 keeps its cidr spelling because the server would build
// an invalid /32 from the bare address.
function hostTarget(net: string): { kind: TaskScopeRow["kind"]; value: string } | null {
  const bare = hostMask(net);
  if (!bare) return null;
  // Do not strip the mask from text that is not a valid address of the matching
  // family. Otherwise a malformed value such as 203.0.113.7:8080/128 becomes a
  // bare host that the server accepts after discarding the port, creating a
  // grant the direct API would have rejected.
  const host = canonicalHost(bare);
  if (!host) return null;
  if (isIPv4Mapped(host)) return { kind: "cidr", value: `${host}/128` };
  return { kind: "ip", value: host };
}

// Only kinds the worker's egress allowlist reads (company, domain, ip/cidr) return a
// target; approving an icp or keyword row would hide the banner without opening egress.
export function scopeApprovalTarget(row: TaskScopeRow): { kind: TaskScopeRow["kind"]; value: string } | null {
  switch (row.kind) {
    case "company":
      return (row.company_id ?? 0) > 0 ? { kind: row.kind, value: String(row.company_id) } : null;
    case "root_domain":
    case "subdomain":
      return row.domain ? { kind: row.kind, value: row.domain } : null;
    case "ip":
      // An ip row stores a host network (a.b.c.d/32, v6/128). Approve it in the
      // canonical form so an ip/cidr twin is not granted twice.
      return row.net ? (hostTarget(row.net) ?? { kind: row.kind, value: row.net }) : null;
    case "cidr":
      // A host cidr and the matching ip row are the same grant; a wider network
      // keeps its cidr spelling.
      return row.net ? (hostTarget(row.net) ?? { kind: row.kind, value: row.net }) : null;
    default:
      // icp and keyword rows never open egress, so approving them would only hide the banner.
      return null;
  }
}

// scopeAddTarget applies the same host canonicalization to a scope value typed in
// Overview, so a manual add and a banner approval update one row instead of two.
// A bare IPv4-mapped IPv6 address is left as typed: storing it as a mapped /128
// grant would not match the gate's unmapped IPv4 target (a pre-existing gap in
// intercept/scopeGrantCover), so it keeps failing the way it did before.
export function scopeAddTarget(
  kind: TaskScopeRow["kind"],
  value: string,
  rows: TaskScopeRow[] = [],
  taskId?: string,
): { kind: TaskScopeRow["kind"]; value: string } {
  if (kind !== "ip" && kind !== "cidr") return { kind, value };
  const v = value.trim();
  const target = valueHostTarget(v);
  if (!target) return { kind, value: v };
  if (target.kind === "ip") {
    // The server conflict key includes kind, so writing the canonical ip next to
    // an approved cidr /32 would create a second grant. Reuse that approved row.
    const existing = equivalentApprovedHostRow(rows, taskId, `ip:${target.value}`);
    const form = existing ? scopeRowTarget(existing) : null;
    if (form) return form;
  }
  return target;
}

// valueHostTarget is the canonical target of a scope value typed by hand. A bare
// address is treated as its host prefix; a wider network returns null.
function valueHostTarget(value: string): { kind: TaskScopeRow["kind"]; value: string } | null {
  if (value.includes("/")) return hostTarget(value);
  if (value.includes(":")) return isIPv4Mapped(value) ? null : hostTarget(`${value}/128`);
  return value.includes(".") ? hostTarget(`${value}/32`) : null;
}

// scopeRowTarget returns the POST form that updates an existing row in place.
// The server derives the stored kind from the mask, so the form must keep the
// row's kind: an ip row takes a bare address, a cidr row the net with its mask.
function scopeRowTarget(row: TaskScopeRow): { kind: TaskScopeRow["kind"]; value: string } | null {
  const net = (row.net ?? "").trim();
  if (!net) return null;
  if (row.kind === "cidr") return { kind: "cidr", value: net };
  if (row.kind === "ip") return { kind: "ip", value: hostMask(net) ?? net };
  return null;
}

// equivalentApprovedHostRow finds an approved, unexpanded own-task grant for the
// same host, so a manual add updates that row instead of creating an ip/cidr twin.
// A pending or expanded row is not a grant: reusing one from stale Overview state
// (for example after the banner approved the host as a bare ip) would promote it
// next to the new grant and create a second one.
function equivalentApprovedHostRow(rows: TaskScopeRow[], taskId: string | undefined, key: string): TaskScopeRow | null {
  for (const row of rows) {
    if (taskId !== undefined && String(row.task_id) !== taskId) continue;
    if (row.kind !== "ip" && row.kind !== "cidr") continue;
    if (row.approved_by_operator !== true || row.expanded === true) continue;
    const host = hostTarget((row.net ?? "").trim());
    if (host !== null && `${host.kind}:${host.value}` === key) return row;
  }
  return null;
}

type ScopeNetwork = { family: 4 | 6; bytes: number[]; bits: number; mapped: boolean };

function maskedBytes(bytes: number[], bits: number): number[] {
  const masked = [...bytes];
  const wholeBytes = Math.floor(bits / 8);
  const remaining = bits % 8;
  if (remaining !== 0) masked[wholeBytes] &= (0xff << (8 - remaining)) & 0xff;
  masked.fill(0, Math.ceil(bits / 8));
  return masked;
}

// Parse the address forms PostgreSQL can return for task_scope.net. Coverage is
// checked on bytes so IPv4 and IPv6 stay separate, as they do in netip.Prefix.
function parseScopeNetwork(value: string): ScopeNetwork | null {
  const v = value.trim();
  const slash = v.lastIndexOf("/");
  if (slash !== v.indexOf("/")) return null;
  const address = slash < 0 ? v : v.slice(0, slash);
  const prefix = slash < 0 ? null : v.slice(slash + 1);
  if (!address || /\s/.test(address) || (prefix !== null && !/^\d+$/.test(prefix))) return null;

  const ipv4 = canonicalIPv4(address);
  if (ipv4) {
    const bits = prefix === null ? 32 : Number(prefix);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null;
    const bytes = ipv4.split(".").map(Number);
    return { family: 4, bytes: maskedBytes(bytes, bits), bits, mapped: false };
  }

  const groups = parseIPv6(address);
  if (!groups) return null;
  const bits = prefix === null ? 128 : Number(prefix);
  if (!Number.isInteger(bits) || bits < 0 || bits > 128) return null;
  const bytes = groups.flatMap((group) => [group >> 8, group & 0xff]);
  const masked = maskedBytes(bytes, bits);
  const mapped = masked.slice(0, 10).every((byte) => byte === 0) && masked[10] === 0xff && masked[11] === 0xff;
  return { family: 6, bytes: masked, bits, mapped };
}

function networkContains(grant: ScopeNetwork, pending: ScopeNetwork): boolean {
  // The sandbox converts mapped prefixes of /96 or narrower to IPv4, but the
  // target gate does not unmap the grant. Such a grant is not safe to hide.
  if (grant.mapped) return false;
  if (pending.mapped && (grant.family !== 4 || pending.bits < 96)) return false;
  const target: ScopeNetwork = pending.mapped
    ? { family: 4, bytes: pending.bytes.slice(12), bits: pending.bits - 96, mapped: false }
    : pending;
  if (grant.family !== target.family || grant.bits > target.bits) return false;
  const wholeBytes = Math.floor(grant.bits / 8);
  for (let i = 0; i < wholeBytes; i++) {
    if (grant.bytes[i] !== target.bytes[i]) return false;
  }
  const remaining = grant.bits % 8;
  if (remaining === 0) return true;
  const mask = (0xff << (8 - remaining)) & 0xff;
  return (grant.bytes[wholeBytes] & mask) === (target.bytes[wholeBytes] & mask);
}

function networkOverlaps(a: ScopeNetwork, b: ScopeNetwork): boolean {
  return a.family === b.family && (networkContains(a, b) || networkContains(b, a));
}

// Keep this list in sync with sandbox/policy.go defaultDeniedPrefixes. Without
// ARTEX_KUBE_CLUSTER_CIDRS, the Kubernetes backend drops a scope network that
// overlaps any of these prefixes, so such a grant cannot safely cover another row.
const defaultDeniedPrefixes = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "100.100.100.200/32",
  "127.0.0.0/8",
  "168.63.129.16/32",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.192/32",
  "192.168.0.0/16",
  "224.0.0.0/4",
  "240.0.0.0/4",
  "::/128",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
  "fd00:ec2::254/128",
  "ff00::/8",
  "2001::/23",
  "2001:db8::/32",
  "3fff::/20",
  "2002::/16",
].map((value) => parseScopeNetwork(value) as ScopeNetwork);

// Both sandbox backends refuse the NAT64 form (sandbox/never.go nat64Prefix,
// policy.go ipInScopeCIDR) of any denied IPv4 address, and configured Never
// ranges are not known here, so a grant overlapping the NAT64 well-known
// prefix cannot safely cover another row.
const coverageUnsafePrefixes = [...defaultDeniedPrefixes, parseScopeNetwork("64:ff9b::/96") as ScopeNetwork];

// enforceableGrant returns the CIDR a grant opens for ip/cidr coverage, or null
// when the sandbox cannot enforce it: a mapped prefix, or one overlapping a
// range both backends refuse to allow.
function enforceableGrant(value: string): ScopeNetwork | null {
  const grant = parseScopeNetwork(value);
  if (grant === null || grant.mapped) return null;
  return coverageUnsafePrefixes.some((denied) => networkOverlaps(grant, denied)) ? null : grant;
}

// Mirrors intercept/target_gate.go scopeGrantCover and sandbox egress CIDR
// containment for ip/cidr grants. Domain coverage is deliberately not
// considered; when enforcement differs, the row stays pending.
function scopeGrantCovers(grants: ScopeNetwork[], pending: TaskScopeRow): boolean {
  if (pending.kind !== "ip" && pending.kind !== "cidr") return false;
  const pendingNet = parseScopeNetwork(pending.net ?? "");
  return pendingNet !== null && grants.some((grant) => networkContains(grant, pendingNet));
}

// Egress is granted only by an approved, unexpanded row of THIS task (db/task_scope_egress.go),
// or by a CIDR frozen there from an approved company grant (egress, as db.TaskEgressGrants
// reports it); an approved row inherited from a source task grants nothing, so it must not
// mask a pending own row. A key approved here still clears identical inherited rows.
export function pendingScopeApprovals(
  rows: TaskScopeRow[],
  taskId: string,
  egress: TaskEgressGrant[] = [],
): ScopeApproval[] {
  const ownTaskID = Number(taskId);
  const approved = new Set<string>();
  const grants: ScopeNetwork[] = [];
  for (const row of rows) {
    if (row.task_id !== ownTaskID || row.approved_by_operator !== true || row.expanded === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    approved.add(`${target.kind}:${target.value}`);
    if (row.kind !== "ip" && row.kind !== "cidr") continue;
    const grant = enforceableGrant(row.net ?? "");
    if (grant !== null) grants.push(grant);
  }
  for (const entry of egress) {
    if (entry.kind !== "cidr") continue;
    const grant = enforceableGrant(entry.value);
    if (grant !== null) grants.push(grant);
  }
  // The target gate and the scope guard let the subdomains of a granted domain through.
  const domains = egress.filter((entry) => entry.kind === "domain").map((entry) => entry.value);
  const isOpen = ({ kind, domain }: TaskScopeRow) => {
    const host = (domain ?? "").toLowerCase();
    return (
      (kind === "root_domain" || kind === "subdomain") && domains.some((d) => host === d || host.endsWith(`.${d}`))
    );
  };
  const seen = new Set<string>();
  const pending: ScopeApproval[] = [];
  for (const row of rows) {
    if (row.approved_by_operator === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    const key = `${target.kind}:${target.value}`;
    if (approved.has(key) || isOpen(row) || scopeGrantCovers(grants, row) || seen.has(key)) continue;
    seen.add(key);
    pending.push({
      key,
      kind: target.kind,
      value: target.value,
      label: [row.domain, row.net, row.value, row.company_name].find(Boolean) ?? target.value,
      inherited: row.task_id !== ownTaskID,
    });
  }
  return pending;
}
