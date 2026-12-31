// Unapproved task scope rows: the worker's egress stays closed until an operator
// promotes each one through POST /api/tasks/{id}/scope.
import type { TaskEgressGrant, TaskScopeRow } from "@/lib/types";

export type ScopeApproval = {
  key: string;
  kind: TaskScopeRow["kind"];
  value: string;
  port?: number;
  label: string;
  inherited: boolean;
};

export type ScopeTarget = {
  kind: TaskScopeRow["kind"];
  value: string;
  port?: number;
};

export type ParsedScopeValuePort =
  | { ok: true; value: string; port: number }
  | { ok: false; reason: "invalid_port" | "invalid_syntax" };

// Only domain, IP, and CIDR task-scope rows accept a port restriction;
// company, icp, and keyword rows stay port-free (backend rejects nonzero port).
export function scopeKindSupportsPort(kind: TaskScopeRow["kind"]): boolean {
  return kind === "root_domain" || kind === "subdomain" || kind === "exact_host" || kind === "ip" || kind === "cidr";
}

// normalizeScopePort coerces an optional port into 0 (any port) or 1..65535.
export function normalizeScopePort(port: number | null | undefined): number {
  if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) return 0;
  return port;
}

// parseScopePort parses a numeric port in 1..65535 or the standard HTTP/HTTPS
// service names ("http" -> 80, "https" -> 443, case-insensitive), matching
// db/task_scope.go parseScopePort.
export function parseScopePort(raw: string): number | null {
  if (!raw || /\s/.test(raw)) return null;
  const lower = raw.toLowerCase();
  if (lower === "http") return 80;
  if (lower === "https") return 443;
  if (!/^\d+$/.test(raw)) return null;
  const port = Number(raw);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) return null;
  return port;
}

// scopePortCovers reports whether a grant with grantPort covers a target with
// targetPort: port 0 covers every port, while a pinned port covers only itself.
export function scopePortCovers(grantPort: number | undefined, targetPort: number | undefined): boolean {
  const gp = normalizeScopePort(grantPort);
  const tp = normalizeScopePort(targetPort);
  return gp === 0 || gp === tp;
}

// scopeTargetKey builds a collision-free deduplication key for (kind, value, port).
// Port 0 omits the suffix so portless keys preserve the historical "kind:value" format.
export function scopeTargetKey(kind: TaskScopeRow["kind"], value: string, port?: number): string {
  const p = normalizeScopePort(port);
  return p > 0 ? `${kind}:${value}#${p}` : `${kind}:${value}`;
}

function withOptionalPort(kind: TaskScopeRow["kind"], value: string, port: number): ScopeTarget {
  const p = scopeKindSupportsPort(kind) ? normalizeScopePort(port) : 0;
  return p > 0 ? { kind, value, port: p } : { kind, value };
}

// formatScopeHostPort renders a domain, IP, or CIDR with an optional :port suffix.
// IPv6 addresses use RFC 3986 brackets ("[2001:db8::1]:8443", "[2001:db8::]/32:8443").
export function formatScopeHostPort(hostOrNet: string, port?: number): string {
  const v = hostOrNet.trim();
  const p = normalizeScopePort(port);
  if (!v || p === 0) return v;
  const slash = v.indexOf("/");
  if (slash >= 0) {
    const addr = v.slice(0, slash);
    const bits = v.slice(slash + 1);
    if (addr.includes(":") && !addr.startsWith("[")) {
      return `[${addr}]/${bits}:${p}`;
    }
    return `${v}:${p}`;
  }
  if (v.includes(":") && !v.startsWith("[")) {
    return `[${v}]:${p}`;
  }
  return `${v}:${p}`;
}

// formatScopeRowLabel formats one TaskScopeRow for display in lists and banners.
// When port > 0 on a single-host ip row, the host mask (/32 or /128) is stripped
// so the label reads "203.0.113.10:8080" or "[2001:db8::1]:8443".
export function formatScopeRowLabel(
  row: Pick<TaskScopeRow, "kind" | "domain" | "net" | "value" | "company_id" | "company_name" | "port">,
): string {
  const port = scopeKindSupportsPort(row.kind) ? normalizeScopePort(row.port) : 0;
  if (row.domain) return formatScopeHostPort(row.domain, port);
  if (row.net) {
    if (port > 0 && row.kind === "ip") {
      const bare = hostMask(row.net);
      const canonical = bare ? canonicalHost(bare) : null;
      if (canonical && !isIPv4Mapped(canonical)) {
        return formatScopeHostPort(canonical, port);
      }
    }
    return formatScopeHostPort(row.net, port);
  }
  if (row.value) return row.value;
  if (row.company_name?.trim()) return row.company_name;
  return "";
}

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

function hasURLScheme(raw: string): boolean {
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw);
}

function hasUnsafeURLHostChar(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return true;
  }
  return /[/:@?#\\]/.test(text);
}

// decodeURLHost safely percent-decodes a URL hostname (matching Go's url.Parse)
// while rejecting malformed escape sequences, control characters, whitespace,
// or structural delimiter characters.
function decodeURLHost(rawHost: string): string | null {
  if (!rawHost) return null;
  let decoded = rawHost;
  if (rawHost.includes("%")) {
    try {
      decoded = decodeURIComponent(rawHost);
    } catch {
      return null;
    }
  }
  if (!decoded || hasUnsafeURLHostChar(decoded)) return null;
  return decoded;
}

// splitScopeValuePort extracts an optional inline :port suffix (numeric 1..65535
// or :http / :https) from a domain, IP, CIDR, or URL input, mirroring
// db/task_scope.go splitScopeDomainPort / parseTaskScopeIPCIDRPort.
export function splitScopeValuePort(kind: TaskScopeRow["kind"], raw: string): ParsedScopeValuePort {
  const v = raw.trim();
  if (!v) return { ok: false, reason: "invalid_syntax" };
  if (!scopeKindSupportsPort(kind)) return { ok: true, value: v, port: 0 };

  if (kind === "root_domain" || kind === "subdomain" || kind === "exact_host") {
    if (hasURLScheme(v)) {
      const afterScheme = v.slice(v.indexOf("://") + 3);
      const authorityEnd = afterScheme.search(/[/?#]/);
      const rawAuthority = authorityEnd < 0 ? afterScheme : afterScheme.slice(0, authorityEnd);
      const atIdx = rawAuthority.lastIndexOf("@");
      const hostPort = atIdx >= 0 ? rawAuthority.slice(atIdx + 1) : rawAuthority;
      if (!hostPort || hostPort.startsWith("[")) return { ok: false, reason: "invalid_syntax" };
      const colon = hostPort.indexOf(":");
      if (colon < 0) {
        const decoded = decodeURLHost(hostPort);
        return decoded ? { ok: true, value: decoded, port: 0 } : { ok: false, reason: "invalid_syntax" };
      }
      if (hostPort.indexOf(":", colon + 1) >= 0) return { ok: false, reason: "invalid_syntax" };
      const host = decodeURLHost(hostPort.slice(0, colon));
      const port = parseScopePort(hostPort.slice(colon + 1));
      if (!host) return { ok: false, reason: "invalid_syntax" };
      if (port === null) return { ok: false, reason: "invalid_port" };
      return { ok: true, value: host, port };
    }
    if (v.includes(":")) {
      const colon = v.indexOf(":");
      if (v.startsWith("[") || v.indexOf(":", colon + 1) >= 0) {
        return { ok: false, reason: "invalid_syntax" };
      }
      const host = v.slice(0, colon);
      const port = parseScopePort(v.slice(colon + 1));
      if (!host || /\s/.test(host)) return { ok: false, reason: "invalid_syntax" };
      if (port === null) return { ok: false, reason: "invalid_port" };
      return { ok: true, value: host, port };
    }
    return { ok: true, value: v, port: 0 };
  }

  // ip / cidr
  if (hasURLScheme(v)) {
    const afterScheme = v.slice(v.indexOf("://") + 3);
    const authorityEnd = afterScheme.search(/[/?#]/);
    const rest = authorityEnd < 0 ? "" : afterScheme.slice(authorityEnd);
    if (rest !== "" && rest !== "/") return { ok: false, reason: "invalid_syntax" };
    const hostPort = authorityEnd < 0 ? afterScheme : afterScheme.slice(0, authorityEnd);
    if (!hostPort || hostPort.includes("@")) return { ok: false, reason: "invalid_syntax" };
    return splitScopeValuePort(kind, hostPort);
  }

  if (v.includes("/")) {
    if (v.startsWith("[")) {
      const closeIdx = v.indexOf("]");
      if (closeIdx <= 1) return { ok: false, reason: "invalid_syntax" };
      const inside = v.slice(1, closeIdx);
      const rest = v.slice(closeIdx + 1);
      if (rest.startsWith("/")) {
        const afterSlash = rest.slice(1);
        if (afterSlash.includes("/")) return { ok: false, reason: "invalid_syntax" };
        const colon = afterSlash.indexOf(":");
        if (colon >= 0) {
          const cidr = `${inside}/${afterSlash.slice(0, colon)}`;
          const net = parseScopeNetwork(cidr);
          if (net?.family !== 6) return { ok: false, reason: "invalid_syntax" };
          const port = parseScopePort(afterSlash.slice(colon + 1));
          if (port === null) return { ok: false, reason: "invalid_port" };
          return { ok: true, value: cidr, port };
        }
        const cidr = `${inside}/${afterSlash}`;
        const net = parseScopeNetwork(cidr);
        if (net?.family !== 6) return { ok: false, reason: "invalid_syntax" };
        return { ok: true, value: cidr, port: 0 };
      }
      if (inside.includes("/")) {
        const net = parseScopeNetwork(inside);
        if (!net) return { ok: false, reason: "invalid_syntax" };
        if (rest === "") return { ok: true, value: inside, port: 0 };
        if (rest.startsWith(":")) {
          const port = parseScopePort(rest.slice(1));
          if (port === null) return { ok: false, reason: "invalid_port" };
          return { ok: true, value: inside, port };
        }
      }
      return { ok: false, reason: "invalid_syntax" };
    }
    const slash = v.indexOf("/");
    const before = v.slice(0, slash);
    const after = v.slice(slash + 1);
    if (after.includes("/")) return { ok: false, reason: "invalid_syntax" };
    const colon = after.indexOf(":");
    if (colon >= 0) {
      const cidr = `${before}/${after.slice(0, colon)}`;
      if (!parseScopeNetwork(cidr)) return { ok: false, reason: "invalid_syntax" };
      const port = parseScopePort(after.slice(colon + 1));
      if (port === null) return { ok: false, reason: "invalid_port" };
      return { ok: true, value: cidr, port };
    }
    return { ok: true, value: v, port: 0 };
  }

  if (v.startsWith("[")) {
    const closeIdx = v.indexOf("]");
    if (closeIdx <= 1) return { ok: false, reason: "invalid_syntax" };
    const inside = v.slice(1, closeIdx);
    const rest = v.slice(closeIdx + 1);
    if (!inside.includes(":") || !canonicalHost(inside)) return { ok: false, reason: "invalid_syntax" };
    if (rest === "") return { ok: true, value: inside, port: 0 };
    if (rest.startsWith(":")) {
      const port = parseScopePort(rest.slice(1));
      if (port === null) return { ok: false, reason: "invalid_port" };
      return { ok: true, value: inside, port };
    }
    return { ok: false, reason: "invalid_syntax" };
  }

  if (canonicalHost(v)) return { ok: true, value: v, port: 0 };

  const colon = v.indexOf(":");
  if (colon >= 0 && v.indexOf(":", colon + 1) < 0) {
    const host = v.slice(0, colon);
    if (!canonicalIPv4(host)) return { ok: false, reason: "invalid_syntax" };
    const port = parseScopePort(v.slice(colon + 1));
    if (port === null) return { ok: false, reason: "invalid_port" };
    return { ok: true, value: host, port };
  }
  return { ok: true, value: v, port: 0 };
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

// Only kinds the worker's egress allowlist reads (company, domain, exact_host, ip/cidr) return a
// target; approving an icp or keyword row would hide the banner without opening egress.
export function scopeApprovalTarget(row: TaskScopeRow): ScopeTarget | null {
  const port = scopeKindSupportsPort(row.kind) ? normalizeScopePort(row.port) : 0;
  switch (row.kind) {
    case "company":
      return (row.company_id ?? 0) > 0 ? { kind: row.kind, value: String(row.company_id) } : null;
    case "root_domain":
    case "subdomain":
    case "exact_host":
      return row.domain ? withOptionalPort(row.kind, row.domain, port) : null;
    case "ip":
      // An ip row stores a host network (a.b.c.d/32, v6/128). Approve it in the
      // canonical form so an ip/cidr twin is not granted twice.
      if (!row.net) return null;
      {
        const resolved = hostTarget(row.net) ?? { kind: row.kind, value: row.net };
        return withOptionalPort(resolved.kind, resolved.value, port);
      }
    case "cidr":
      // A host cidr and the matching ip row are the same grant; a wider network
      // keeps its cidr spelling.
      if (!row.net) return null;
      {
        const resolved = hostTarget(row.net) ?? { kind: row.kind, value: row.net };
        return withOptionalPort(resolved.kind, resolved.value, port);
      }
    default:
      // icp and keyword rows never open egress, so approving them would only hide the banner.
      return null;
  }
}

// scopeAddTarget applies the same host and port canonicalization to a scope value
// typed in Overview, so a manual add and a banner approval update one row instead of two.
// A bare IPv4-mapped IPv6 address is left as typed: storing it as a mapped /128
// grant would not match the gate's unmapped IPv4 target (a pre-existing gap in
// intercept/scopeGrantCover), so it keeps failing the way it did before.
export function scopeAddTarget(
  kind: TaskScopeRow["kind"],
  value: string,
  rows: TaskScopeRow[] = [],
  taskId?: string,
  explicitPort?: number,
): ScopeTarget {
  const normalizedExplicit = scopeKindSupportsPort(kind) ? normalizeScopePort(explicitPort) : 0;
  if (!scopeKindSupportsPort(kind)) return { kind, value };
  const v = value.trim();
  const split = splitScopeValuePort(kind, v);
  if (!split.ok) {
    return withOptionalPort(kind, v, normalizedExplicit);
  }
  if (split.port > 0 && normalizedExplicit > 0 && split.port !== normalizedExplicit) {
    return withOptionalPort(kind, v, normalizedExplicit);
  }
  const port = split.port || normalizedExplicit;
  if (kind !== "ip" && kind !== "cidr") {
    return withOptionalPort(kind, split.value, port);
  }
  const target = valueHostTarget(split.value);
  if (!target) return withOptionalPort(kind, split.value, port);
  if (target.kind === "ip") {
    // The server conflict key includes kind and port, so writing the canonical ip
    // next to an approved cidr /32 on the same port would create a second grant.
    const existing = equivalentApprovedHostRow(rows, taskId, scopeTargetKey("ip", target.value, port));
    const form = existing ? scopeRowTarget(existing) : null;
    if (form) return form;
  }
  return withOptionalPort(target.kind, target.value, port);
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
function scopeRowTarget(row: TaskScopeRow): ScopeTarget | null {
  const net = (row.net ?? "").trim();
  if (!net) return null;
  const port = normalizeScopePort(row.port);
  if (row.kind === "cidr") return withOptionalPort("cidr", net, port);
  if (row.kind === "ip") return withOptionalPort("ip", hostMask(net) ?? net, port);
  return null;
}

// equivalentApprovedHostRow finds an approved, unexpanded own-task grant for the
// same host and port, so a manual add updates that row instead of creating an ip/cidr twin.
// A pending or expanded row is not a grant: reusing one from stale Overview state
// (for example after the banner approved the host as a bare ip) would promote it
// next to the new grant and create a second one.
function equivalentApprovedHostRow(rows: TaskScopeRow[], taskId: string | undefined, key: string): TaskScopeRow | null {
  for (const row of rows) {
    if (taskId !== undefined && String(row.task_id) !== taskId) continue;
    if (row.kind !== "ip" && row.kind !== "cidr") continue;
    if (row.approved_by_operator !== true || row.expanded === true) continue;
    const host = hostTarget((row.net ?? "").trim());
    if (host !== null && scopeTargetKey(host.kind, host.value, row.port) === key) return row;
  }
  return null;
}

type ScopeNetwork = { family: 4 | 6; bytes: number[]; bits: number; mapped: boolean };
type ScopeNetworkGrant = { net: ScopeNetwork; port: number };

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

// Mirrors intercept/target_gate.go scopeGrantCover and sandbox egress CIDR + port
// containment for ip/cidr grants. Domain coverage is deliberately not
// considered; when enforcement differs, the row stays pending.
function scopeGrantCovers(grants: ScopeNetworkGrant[], pending: TaskScopeRow): boolean {
  if (pending.kind !== "ip" && pending.kind !== "cidr") return false;
  const pendingNet = parseScopeNetwork(pending.net ?? "");
  if (pendingNet === null) return false;
  const pendingPort = normalizeScopePort(pending.port);
  return grants.some((grant) => scopePortCovers(grant.port, pendingPort) && networkContains(grant.net, pendingNet));
}

// Egress is granted only by an approved, unexpanded row of THIS task (db/task_scope_egress.go),
// or by a CIDR frozen there from an approved company grant (egress, as db.TaskEgressGrants
// reports it); an approved row inherited from a source task grants nothing, so it must not
// mask a pending own row. A key approved here still clears identical inherited rows, and a
// portless (port=0) grant covers port-restricted pending rows on the same target.
export function pendingScopeApprovals(
  rows: TaskScopeRow[],
  taskId: string,
  egress: TaskEgressGrant[] = [],
): ScopeApproval[] {
  const ownTaskID = Number(taskId);
  const approvedPorts = new Map<string, Set<number>>();
  const grants: ScopeNetworkGrant[] = [];
  for (const row of rows) {
    if (row.task_id !== ownTaskID || row.approved_by_operator !== true || row.expanded === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    const baseKey = `${target.kind}:${target.value}`;
    let ports = approvedPorts.get(baseKey);
    if (!ports) {
      ports = new Set<number>();
      approvedPorts.set(baseKey, ports);
    }
    ports.add(normalizeScopePort(target.port));
    if (row.kind !== "ip" && row.kind !== "cidr") continue;
    const grant = enforceableGrant(row.net ?? "");
    if (grant !== null) grants.push({ net: grant, port: normalizeScopePort(row.port) });
  }
  for (const entry of egress) {
    if (entry.kind !== "cidr") continue;
    const grant = enforceableGrant(entry.value);
    if (grant !== null) grants.push({ net: grant, port: normalizeScopePort(entry.port) });
  }
  // The target gate and the scope guard let the subdomains of a granted domain through.
  const domains = egress.filter((entry) => entry.kind === "domain");
  const isOpen = ({ kind, domain, port }: TaskScopeRow) => {
    const host = (domain ?? "").toLowerCase();
    return (
      (kind === "root_domain" || kind === "subdomain") &&
      domains.some((d) => scopePortCovers(d.port, port) && (host === d.value || host.endsWith(`.${d.value}`)))
    );
  };
  const seen = new Set<string>();
  const pending: ScopeApproval[] = [];
  for (const row of rows) {
    if (row.approved_by_operator === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    const port = normalizeScopePort(target.port);
    const baseKey = `${target.kind}:${target.value}`;
    const key = scopeTargetKey(target.kind, target.value, port);
    const grantedPorts = approvedPorts.get(baseKey);
    const coveredByExact = grantedPorts !== undefined && (grantedPorts.has(0) || grantedPorts.has(port));
    if (coveredByExact || isOpen(row) || scopeGrantCovers(grants, row) || seen.has(key)) continue;
    seen.add(key);
    const label = formatScopeRowLabel(row) || formatScopeHostPort(target.value, port);
    pending.push({
      key,
      kind: target.kind,
      value: target.value,
      ...(port > 0 ? { port } : {}),
      label,
      inherited: row.task_id !== ownTaskID,
    });
  }
  return pending;
}
