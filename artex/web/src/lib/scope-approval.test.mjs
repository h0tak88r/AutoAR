import {
  formatScopeHostPort,
  formatScopeRowLabel,
  parseScopePort,
  pendingScopeApprovals,
  scopeAddTarget,
  scopeApprovalTarget,
  scopePortCovers,
  splitScopeValuePort,
} from "@/lib/scope-approval";

import assert from "node:assert/strict";
import test from "node:test";

function row(overrides) {
  return {
    id: 1,
    task_id: 7,
    kind: "cidr",
    source: "agent",
    approved_by_operator: false,
    ...overrides,
  };
}

test("approved rows are excluded", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "subdomain", domain: "acme.test", approved_by_operator: true }),
      row({ id: 2, kind: "subdomain", domain: "globex.test", approved_by_operator: false }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.value),
    ["globex.test"],
  );
});

test("only kinds that can open egress map to an approval target", () => {
  const cases = [
    [
      { kind: "company", company_id: 42 },
      { kind: "company", value: "42" },
    ],
    [
      { kind: "root_domain", domain: "example.com" },
      { kind: "root_domain", value: "example.com" },
    ],
    [
      { kind: "subdomain", domain: "api.example.com" },
      { kind: "subdomain", value: "api.example.com" },
    ],
    [
      { kind: "ip", net: "203.0.113.7" },
      { kind: "ip", value: "203.0.113.7" },
    ],
    [
      { kind: "cidr", net: "10.0.0.0/8" },
      { kind: "cidr", value: "10.0.0.0/8" },
    ],
    [{ kind: "icp", value: "ICP-123" }, null],
    [{ kind: "keyword", value: "portal" }, null],
  ];
  for (const [overrides, expected] of cases) {
    assert.deepEqual(scopeApprovalTarget(row(overrides)), expected);
  }
});

test("a company row without a positive id is skipped", () => {
  assert.equal(scopeApprovalTarget(row({ kind: "company" })), null);
  assert.equal(scopeApprovalTarget(row({ kind: "company", company_id: 0 })), null);
  assert.deepEqual(pendingScopeApprovals([row({ kind: "company" })], "7"), []);
});

test("rows with an empty value are skipped", () => {
  assert.equal(scopeApprovalTarget(row({ kind: "root_domain", domain: "" })), null);
  assert.equal(scopeApprovalTarget(row({ kind: "ip", net: "" })), null);
  assert.deepEqual(
    pendingScopeApprovals([row({ kind: "root_domain", domain: "" }), row({ kind: "ip", net: "" })], "7"),
    [],
  );
});

test("icp and keyword rows never become pending approvals", () => {
  assert.deepEqual(
    pendingScopeApprovals([row({ kind: "icp", value: "ICP-123" }), row({ kind: "keyword", value: "portal" })], "7"),
    [],
  );
});

test("an inherited duplicate keeps the first row and is marked inherited", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, task_id: 7, kind: "cidr", net: "10.0.0.0/8" }),
      row({ id: 2, task_id: 3, kind: "cidr", net: "10.0.0.0/8" }),
    ],
    "7",
  );
  assert.equal(pending.length, 1);
  assert.equal(pending[0].key, "cidr:10.0.0.0/8");
  assert.equal(pending[0].inherited, false);

  const inheritedOnly = pendingScopeApprovals([row({ task_id: 3, kind: "subdomain", domain: "vpn.test" })], "7");
  assert.equal(inheritedOnly[0].inherited, true);
});

test("an approved inherited row does not mask the same key in this task", () => {
  const pending = pendingScopeApprovals(
    [
      row({ task_id: 3, kind: "subdomain", domain: "a", approved_by_operator: true }),
      row({ task_id: 7, kind: "subdomain", domain: "a", approved_by_operator: false }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => ({ value: p.value, inherited: p.inherited })),
    [{ value: "a", inherited: false }],
  );
});

test("an approved expanded row still grants no egress and stays pending", () => {
  const pending = pendingScopeApprovals(
    [
      row({ task_id: 7, kind: "subdomain", domain: "a", approved_by_operator: true, expanded: true }),
      row({ task_id: 7, kind: "subdomain", domain: "a", approved_by_operator: false }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.value),
    ["a"],
  );
});

test("an approved own row clears the same key from an inherited task", () => {
  assert.deepEqual(
    pendingScopeApprovals(
      [
        row({ task_id: 7, kind: "subdomain", domain: "a", approved_by_operator: true }),
        row({ task_id: 3, kind: "subdomain", domain: "a", approved_by_operator: false }),
      ],
      "7",
    ),
    [],
  );
});

test("expanded has no effect on the approval list", () => {
  const base = pendingScopeApprovals([row({ kind: "ip", net: "203.0.113.7" })], "7");
  const expanded = pendingScopeApprovals([row({ kind: "ip", net: "203.0.113.7", expanded: true })], "7");
  assert.deepEqual(expanded, base);
});

test("label prefers the kind's own field", () => {
  const labels = pendingScopeApprovals(
    [
      row({ id: 1, kind: "company", company_id: 9, company_name: "Acme", value: "acme manual" }),
      row({ id: 2, kind: "subdomain", domain: "api.example.com", value: "ignored" }),
      row({ id: 3, kind: "ip", net: "203.0.113.7" }),
      row({ id: 4, kind: "cidr", net: "10.0.0.0/8" }),
      row({ id: 5, kind: "company", company_id: 10, company_name: "Globex" }),
    ],
    "7",
  );
  assert.deepEqual(
    labels.map((p) => p.label),
    ["acme manual", "api.example.com", "203.0.113.7", "10.0.0.0/8", "Globex"],
  );
});

test("approving an ip row sends the bare address", () => {
  assert.deepEqual(scopeApprovalTarget(row({ kind: "ip", net: "203.0.113.7/32" })), {
    kind: "ip",
    value: "203.0.113.7",
  });
  assert.deepEqual(scopeApprovalTarget(row({ kind: "ip", net: "2001:db8::1/128" })), {
    kind: "ip",
    value: "2001:db8::1",
  });
});

test("an ip row already approved as a host cidr stops being pending", () => {
  // The API stores a /32 approval as kind=cidr, while the agent's row is kind=ip.
  // Both open the same egress, so the banner must not keep asking for approval.
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "ip", net: "198.51.100.20/32" }),
      row({ id: 2, kind: "cidr", net: "198.51.100.20/32", approved_by_operator: true }),
    ],
    "7",
  );
  assert.deepEqual(pending, []);
});

test("the issue repro hides hosts covered by an approved IPv4 CIDR", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "198.51.100.0/24", approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "198.51.100.7/32" }),
      row({ id: 3, kind: "ip", net: "198.51.100.200/32" }),
      row({ id: 4, kind: "ip", net: "198.51.101.1/32" }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.key),
    ["ip:198.51.101.1"],
  );
});

test("a company's approved egress CIDR hides covered agent IPs", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "company", company_id: 9, approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "198.51.100.7/32" }),
      row({ id: 3, kind: "ip", net: "198.51.101.7/32" }),
    ],
    "7",
    [{ kind: "cidr", value: "198.51.100.0/24" }],
  );
  assert.deepEqual(
    pending.map((entry) => entry.key),
    ["ip:198.51.101.7"],
  );
});

test("an approved IPv6 CIDR hides only covered IPv6 hosts", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "2a00:1450::/32", approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "2a00:1450:4000::7/128" }),
      row({ id: 3, kind: "ip", net: "2a00:1451::1/128" }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.key),
    ["ip:2a00:1451::1"],
  );
});

test("a narrower grant does not hide a wider pending CIDR", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "198.51.100.128/25", approved_by_operator: true }),
      row({ id: 2, kind: "cidr", net: "198.51.100.0/24" }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.key),
    ["cidr:198.51.100.0/24"],
  );
});

test("expanded and inherited approvals do not cover pending rows", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "198.51.100.0/24", approved_by_operator: true, expanded: true }),
      row({ id: 2, task_id: 3, kind: "cidr", net: "203.0.113.0/24", approved_by_operator: true }),
      row({ id: 3, kind: "ip", net: "198.51.100.7/32" }),
      row({ id: 4, kind: "ip", net: "203.0.113.7/32" }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.value),
    ["198.51.100.7", "203.0.113.7"],
  );
});

test("a grant never covers a pending row from another address family", () => {
  const ipv6 = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "198.51.100.0/24", approved_by_operator: true }),
      row({ id: 2, kind: "cidr", net: "2a00:1450::/32" }),
    ],
    "7",
  );
  const ipv4 = pendingScopeApprovals(
    [
      row({ id: 3, kind: "cidr", net: "2a00:1450::/32", approved_by_operator: true }),
      row({ id: 4, kind: "ip", net: "198.51.100.7/32" }),
    ],
    "7",
  );
  assert.deepEqual(
    ipv6.map((p) => p.key),
    ["cidr:2a00:1450::/32"],
  );
  assert.deepEqual(
    ipv4.map((p) => p.key),
    ["ip:198.51.100.7"],
  );
});

test("malformed networks never cover or become covered", () => {
  const malformedGrant = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "not-a-network", approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "198.51.100.7/32" }),
    ],
    "7",
  );
  const malformedPending = pendingScopeApprovals(
    [
      row({ id: 3, kind: "cidr", net: "198.51.100.0/24", approved_by_operator: true }),
      row({ id: 4, kind: "cidr", net: "198.51.100.7/garbage" }),
    ],
    "7",
  );
  assert.deepEqual(
    malformedGrant.map((p) => p.key),
    ["ip:198.51.100.7"],
  );
  assert.deepEqual(
    malformedPending.map((p) => p.key),
    ["cidr:198.51.100.7/garbage"],
  );
});

test("host bits are masked consistently with scopeGrantCover", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "198.51.100.5/24", approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "198.51.100.7/32" }),
      row({ id: 3, kind: "cidr", net: "198.51.100.200/25" }),
    ],
    "7",
  );
  assert.deepEqual(pending, []);
});

test("IPv4 grants cover mapped hosts only as far as both server paths do", () => {
  const broad = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "198.51.100.0/24", approved_by_operator: true }),
      row({ id: 2, kind: "cidr", net: "::ffff:198.51.100.7/128" }),
      row({ id: 3, kind: "cidr", net: "::ffff:198.51.100.0/120" }),
    ],
    "7",
  );
  const narrow = pendingScopeApprovals(
    [
      row({ id: 4, kind: "cidr", net: "198.51.100.7/32", approved_by_operator: true }),
      row({ id: 5, kind: "cidr", net: "::ffff:198.51.100.0/120" }),
    ],
    "7",
  );
  const sameBase = pendingScopeApprovals(
    [
      row({ id: 6, kind: "cidr", net: "198.51.100.0/32", approved_by_operator: true }),
      row({ id: 7, kind: "cidr", net: "::ffff:198.51.100.0/120" }),
    ],
    "7",
  );
  assert.deepEqual(broad, []);
  assert.deepEqual(
    narrow.map((p) => p.key),
    ["cidr:::ffff:198.51.100.0/120"],
  );
  assert.deepEqual(
    sameBase.map((p) => p.key),
    ["cidr:::ffff:198.51.100.0/120"],
  );
});

test("a mapped IPv6 grant does not hide a row the target gate still blocks", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "::ffff:198.51.100.0/120", approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "198.51.100.7/32" }),
      row({ id: 3, kind: "cidr", net: "::ffff:198.51.100.7/128" }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.value),
    ["198.51.100.7", "::ffff:198.51.100.7/128"],
  );
});

test("an approved mapped CIDR exact key clears an inherited copy", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "::ffff:198.51.100.7/128", approved_by_operator: true }),
      row({ id: 2, task_id: 3, kind: "cidr", net: "::ffff:198.51.100.7/128" }),
    ],
    "7",
  );
  assert.deepEqual(pending, []);
});

test("an approved non-ASCII root domain exact key clears an inherited copy", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "root_domain", domain: "bücher.example", approved_by_operator: true }),
      row({ id: 2, task_id: 3, kind: "root_domain", domain: "bücher.example" }),
    ],
    "7",
  );
  assert.deepEqual(pending, []);
});

test("an approved trailing-dot root domain exact key clears an inherited copy", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "root_domain", domain: "example.com.", approved_by_operator: true }),
      row({ id: 2, task_id: 3, kind: "root_domain", domain: "example.com." }),
    ],
    "7",
  );
  assert.deepEqual(pending, []);
});

test("an approved root domain does not hide a pending subdomain", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "root_domain", domain: "example.com", approved_by_operator: true }),
      row({ id: 2, kind: "subdomain", domain: "api.example.com" }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.value),
    ["api.example.com"],
  );
});

test("a domain that the server grants needs no approval for its subdomains", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "root_domain", domain: "example.com" }),
      row({ id: 2, kind: "subdomain", domain: "API.example.com" }),
      row({ id: 3, kind: "subdomain", domain: "notexample.com" }),
      row({ id: 4, kind: "root_domain", domain: "example.org" }),
    ],
    "7",
    [
      { kind: "domain", value: "example.com" },
      { kind: "domain", value: "api.example.org" },
    ],
  );
  assert.deepEqual(
    pending.map((p) => p.value),
    ["notexample.com", "example.org"],
  );
});

test("default-denied overlap prevents a grant from covering other rows", () => {
  const cgnatOverlap = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "100.0.0.0/8", approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "100.1.2.3/32" }),
    ],
    "7",
  );
  const catchAlls = pendingScopeApprovals(
    [
      row({ id: 3, kind: "cidr", net: "0.0.0.0/0", approved_by_operator: true }),
      row({ id: 4, kind: "cidr", net: "::/0", approved_by_operator: true }),
      row({ id: 5, kind: "ip", net: "198.51.100.7/32" }),
      row({ id: 6, kind: "ip", net: "2a00:1450::7/128" }),
    ],
    "7",
  );
  assert.deepEqual(
    cgnatOverlap.map((p) => p.key),
    ["ip:100.1.2.3"],
  );
  assert.deepEqual(
    catchAlls.map((p) => p.key),
    ["ip:198.51.100.7", "ip:2a00:1450::7"],
  );
});

test("a grant overlapping the NAT64 prefix does not cover other rows", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "64:ff9b::/96", approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "64:ff9b::a00:1/128" }),
      row({ id: 3, kind: "ip", net: "64:ff9b::c633:6407/128" }),
    ],
    "7",
  );
  assert.equal(pending.length, 2);
});

test("an IPv6 /32 network is not a host mask and denied coverage does not alias kinds", () => {
  assert.deepEqual(scopeApprovalTarget(row({ kind: "ip", net: "2001:db8::/32" })), {
    kind: "ip",
    value: "2001:db8::/32",
  });
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "2001:db8::/32", approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "2001:db8::/32" }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.value),
    ["2001:db8::/32"],
  );
});

test("a cidr host prefix is approved as a bare ip", () => {
  assert.deepEqual(scopeApprovalTarget(row({ kind: "cidr", net: "203.0.113.7/32" })), {
    kind: "ip",
    value: "203.0.113.7",
  });
  assert.deepEqual(scopeApprovalTarget(row({ kind: "cidr", net: "2001:db8::1/128" })), {
    kind: "ip",
    value: "2001:db8::1",
  });
});

test("a bare approved ip clears a cidr host twin", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "ip", net: "203.0.113.7", approved_by_operator: true }),
      row({ id: 2, kind: "cidr", net: "203.0.113.7/32" }),
    ],
    "7",
  );
  assert.deepEqual(pending, []);
});

test("ip and cidr host rows collapse to one pending approval", () => {
  const pending = pendingScopeApprovals(
    [row({ id: 1, kind: "ip", net: "203.0.113.7/32" }), row({ id: 2, kind: "cidr", net: "203.0.113.7/32" })],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => ({ key: p.key, kind: p.kind, value: p.value })),
    [{ key: "ip:203.0.113.7", kind: "ip", value: "203.0.113.7" }],
  );
});

test("an approved IPv6 host twin clears a pending ip row", () => {
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "2001:db8::1/128", approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "2001:db8::1/128" }),
    ],
    "7",
  );
  assert.deepEqual(pending, []);
});

test("an IPv4-mapped IPv6 host keeps its cidr spelling", () => {
  assert.deepEqual(scopeApprovalTarget(row({ kind: "ip", net: "::ffff:203.0.113.7/128" })), {
    kind: "cidr",
    value: "::ffff:203.0.113.7/128",
  });
  assert.deepEqual(scopeApprovalTarget(row({ kind: "cidr", net: "::ffff:c000:201/128" })), {
    kind: "cidr",
    value: "::ffff:192.0.2.1/128",
  });
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "ip", net: "::ffff:203.0.113.7/128" }),
      row({ id: 2, kind: "cidr", net: "::ffff:203.0.113.7/128" }),
    ],
    "7",
  );
  assert.deepEqual(
    pending.map((p) => p.key),
    ["cidr:::ffff:203.0.113.7/128"],
  );
});

test("a manual host add matches the banner's canonical target", () => {
  assert.deepEqual(scopeAddTarget("cidr", "203.0.113.7/32"), { kind: "ip", value: "203.0.113.7" });
  assert.deepEqual(scopeAddTarget("ip", "203.0.113.7/32"), { kind: "ip", value: "203.0.113.7" });
  assert.deepEqual(scopeAddTarget("cidr", "2001:db8::1/128"), { kind: "ip", value: "2001:db8::1" });
  assert.deepEqual(scopeAddTarget("cidr", "198.51.100.0/24"), { kind: "cidr", value: "198.51.100.0/24" });
  assert.deepEqual(scopeAddTarget("cidr", "203.0.113.7/032"), { kind: "ip", value: "203.0.113.7" });
  assert.deepEqual(scopeAddTarget("cidr", "2001:db8::1/0128"), { kind: "ip", value: "2001:db8::1" });
  assert.deepEqual(scopeAddTarget("cidr", "::ffff:c000:201/128"), {
    kind: "cidr",
    value: "::ffff:192.0.2.1/128",
  });
  // A mapped network is not a host: do not append /128 to an existing mask.
  assert.deepEqual(scopeAddTarget("cidr", "::ffff:203.0.113.0/120"), {
    kind: "cidr",
    value: "::ffff:203.0.113.0/120",
  });
  // A bare mapped address is left as typed; it is not turned into a /128 grant.
  assert.deepEqual(scopeAddTarget("ip", "::ffff:203.0.113.7"), {
    kind: "ip",
    value: "::ffff:203.0.113.7",
  });
});

test("a malformed host prefix is left for the server to reject", () => {
  // The direct API rejects these values. Stripping the mask from a host prefix
  // that does not parse would send a bare host the server accepts after
  // discarding the port, creating a grant the original value could not.
  assert.deepEqual(scopeAddTarget("cidr", "203.0.113.7:8080/128"), {
    kind: "cidr",
    value: "203.0.113.7:8080/128",
  });
  assert.deepEqual(scopeAddTarget("ip", "example.com:443/128"), {
    kind: "ip",
    value: "example.com:443/128",
  });
  assert.deepEqual(scopeAddTarget("cidr", "2001:zz::1/128"), {
    kind: "cidr",
    value: "2001:zz::1/128",
  });
  assert.deepEqual(scopeAddTarget("cidr", "203.0.113.7 /32"), {
    kind: "cidr",
    value: "203.0.113.7 /32",
  });
  assert.deepEqual(scopeAddTarget("cidr", "2001:db8::1 /128"), {
    kind: "cidr",
    value: "2001:db8::1 /128",
  });
});

test("a manual host add reuses an equivalent approved grant", () => {
  const approvedCidr = row({ id: 1, kind: "cidr", net: "203.0.113.7/32", approved_by_operator: true });
  assert.deepEqual(scopeAddTarget("ip", "203.0.113.7/32", [approvedCidr], "7"), {
    kind: "cidr",
    value: "203.0.113.7/32",
  });
  assert.deepEqual(scopeAddTarget("cidr", "203.0.113.7", [approvedCidr], "7"), {
    kind: "cidr",
    value: "203.0.113.7/32",
  });

  const approvedIp = row({ id: 2, kind: "ip", net: "203.0.113.7/32", approved_by_operator: true });
  assert.deepEqual(scopeAddTarget("cidr", "203.0.113.7/32", [approvedIp], "7"), {
    kind: "ip",
    value: "203.0.113.7",
  });

  const approvedIpv6 = row({ id: 3, kind: "cidr", net: "2001:db8::1/128", approved_by_operator: true });
  assert.deepEqual(scopeAddTarget("ip", "2001:db8::1/128", [approvedIpv6], "7"), {
    kind: "cidr",
    value: "2001:db8::1/128",
  });

  // A pending row is not an active grant: after a banner approval a stale
  // Overview copy must not promote it; the canonical ip write is used instead.
  const pendingCidr = row({ id: 4, kind: "cidr", net: "203.0.113.7/32" });
  assert.deepEqual(scopeAddTarget("ip", "203.0.113.7/32", [pendingCidr], "7"), {
    kind: "ip",
    value: "203.0.113.7",
  });

  // An approved but expanded row is not a grant either.
  const expandedCidr = row({
    id: 6,
    kind: "cidr",
    net: "203.0.113.7/32",
    approved_by_operator: true,
    expanded: true,
  });
  assert.deepEqual(scopeAddTarget("ip", "203.0.113.7/32", [expandedCidr], "7"), {
    kind: "ip",
    value: "203.0.113.7",
  });

  // A grant on another task does not change this task's write.
  const otherTask = row({ id: 5, task_id: 8, kind: "cidr", net: "203.0.113.7/32", approved_by_operator: true });
  assert.deepEqual(scopeAddTarget("ip", "203.0.113.7/32", [otherTask], "7"), {
    kind: "ip",
    value: "203.0.113.7",
  });
});

test("equivalent IPv6 spellings are one host", () => {
  const approvedCidr = row({ id: 1, kind: "cidr", net: "2001:db8::1/128", approved_by_operator: true });
  // Expanded, uppercase and zero-padded text all reach the stored spelling.
  assert.deepEqual(scopeAddTarget("cidr", "2001:0db8:0:0:0:0:0:1/128", [approvedCidr], "7"), {
    kind: "cidr",
    value: "2001:db8::1/128",
  });
  assert.deepEqual(scopeAddTarget("ip", "2001:DB8::1/128", [approvedCidr], "7"), {
    kind: "cidr",
    value: "2001:db8::1/128",
  });
  assert.deepEqual(scopeAddTarget("ip", "2001:0DB8::1", [approvedCidr], "7"), {
    kind: "cidr",
    value: "2001:db8::1/128",
  });

  // The banner gets the same key for the same host in different spellings.
  const pending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "2001:DB8::1/128", approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "2001:0db8:0:0:0:0:0:1/128" }),
    ],
    "7",
  );
  assert.deepEqual(pending, []);
});

test("an equivalent mapped IPv6 spelling is one cidr host", () => {
  const approved = row({ id: 1, kind: "cidr", net: "::ffff:203.0.113.7/128", approved_by_operator: true });
  assert.deepEqual(scopeAddTarget("cidr", "::ffff:cb00:7107/128", [approved], "7"), {
    kind: "cidr",
    value: "::ffff:203.0.113.7/128",
  });
  assert.deepEqual(scopeAddTarget("cidr", "::FFFF:C000:201/128", [approved], "7"), {
    kind: "cidr",
    value: "::ffff:192.0.2.1/128",
  });
});

test("port parser accepts 1..65535 and http/https service names", () => {
  assert.equal(parseScopePort("80"), 80);
  assert.equal(parseScopePort("443"), 443);
  assert.equal(parseScopePort("8443"), 8443);
  assert.equal(parseScopePort("65535"), 65535);
  assert.equal(parseScopePort("http"), 80);
  assert.equal(parseScopePort("HTTP"), 80);
  assert.equal(parseScopePort("https"), 443);
  assert.equal(parseScopePort("HTTPS"), 443);
  assert.equal(parseScopePort("0"), null);
  assert.equal(parseScopePort("65536"), null);
  assert.equal(parseScopePort("-1"), null);
  assert.equal(parseScopePort("ssh"), null);
  assert.equal(parseScopePort(""), null);
  assert.equal(parseScopePort(" 80"), null);
});

test("port-scoped value parsing and formatting cover host:port, ip:port, [ipv6]:port, cidr:port, and :http/:https", () => {
  assert.deepEqual(splitScopeValuePort("root_domain", "example.com:8443"), {
    ok: true,
    value: "example.com",
    port: 8443,
  });
  assert.deepEqual(splitScopeValuePort("subdomain", "api.example.com:https"), {
    ok: true,
    value: "api.example.com",
    port: 443,
  });
  assert.deepEqual(splitScopeValuePort("exact_host", "https://api.example.com:8443/v1"), {
    ok: true,
    value: "api.example.com",
    port: 8443,
  });
  assert.deepEqual(splitScopeValuePort("exact_host", "https://b%C3%BCcher.test:8443/v1"), {
    ok: true,
    value: "bücher.test",
    port: 8443,
  });
  assert.deepEqual(splitScopeValuePort("subdomain", "https://b%C3%BCcher.test/v1"), {
    ok: true,
    value: "bücher.test",
    port: 0,
  });
  assert.deepEqual(splitScopeValuePort("exact_host", "https://bad%ZZ.test:8443/v1"), {
    ok: false,
    reason: "invalid_syntax",
  });
  assert.deepEqual(splitScopeValuePort("exact_host", "https://evil%00.test:8443/v1"), {
    ok: false,
    reason: "invalid_syntax",
  });
  assert.deepEqual(splitScopeValuePort("exact_host", "https://evil%2Fpath.test:8443/v1"), {
    ok: false,
    reason: "invalid_syntax",
  });
  assert.deepEqual(splitScopeValuePort("ip", "203.0.113.10:8080"), {
    ok: true,
    value: "203.0.113.10",
    port: 8080,
  });
  assert.deepEqual(splitScopeValuePort("ip", "203.0.113.10:http"), {
    ok: true,
    value: "203.0.113.10",
    port: 80,
  });
  assert.deepEqual(splitScopeValuePort("ip", "[2001:db8::1]:8443"), {
    ok: true,
    value: "2001:db8::1",
    port: 8443,
  });
  assert.deepEqual(splitScopeValuePort("cidr", "198.51.100.0/24:443"), {
    ok: true,
    value: "198.51.100.0/24",
    port: 443,
  });
  assert.deepEqual(splitScopeValuePort("cidr", "[2001:db8::1]/128:8443"), {
    ok: true,
    value: "2001:db8::1/128",
    port: 8443,
  });
  assert.deepEqual(splitScopeValuePort("cidr", "[2001:db8::/32]:8443"), {
    ok: true,
    value: "2001:db8::/32",
    port: 8443,
  });
  assert.deepEqual(splitScopeValuePort("cidr", "2001:db8::/32:https"), {
    ok: true,
    value: "2001:db8::/32",
    port: 443,
  });
  assert.deepEqual(splitScopeValuePort("root_domain", "example.com:0"), {
    ok: false,
    reason: "invalid_port",
  });

  assert.equal(formatScopeHostPort("api.example.com", 8443), "api.example.com:8443");
  assert.equal(formatScopeHostPort("2001:db8::1", 8443), "[2001:db8::1]:8443");
  assert.equal(formatScopeHostPort("198.51.100.0/24", 443), "198.51.100.0/24:443");
  assert.equal(formatScopeHostPort("2001:db8::/32", 8443), "[2001:db8::]/32:8443");
  assert.equal(formatScopeRowLabel(row({ kind: "ip", net: "203.0.113.10/32", port: 8080 })), "203.0.113.10:8080");
  assert.equal(formatScopeRowLabel(row({ kind: "ip", net: "2001:db8::1/128", port: 8443 })), "[2001:db8::1]:8443");
  assert.equal(formatScopeRowLabel(row({ kind: "cidr", net: "198.51.100.0/24", port: 443 })), "198.51.100.0/24:443");
  assert.equal(
    formatScopeRowLabel(row({ kind: "subdomain", domain: "api.example.com", port: 8443 })),
    "api.example.com:8443",
  );
  // Company rows remain port-free even if a stale/unexpected port field appears.
  assert.equal(formatScopeRowLabel(row({ kind: "company", company_id: 9, company_name: "Acme", port: 8443 })), "Acme");
});

test("scopeAddTarget canonicalizes port-scoped targets and keeps company rows port-free", () => {
  assert.deepEqual(scopeAddTarget("root_domain", "example.com:8443"), {
    kind: "root_domain",
    value: "example.com",
    port: 8443,
  });
  assert.deepEqual(scopeAddTarget("subdomain", "api.example.com:https"), {
    kind: "subdomain",
    value: "api.example.com",
    port: 443,
  });
  assert.deepEqual(scopeAddTarget("exact_host", "api.example.com", [], "7", 8443), {
    kind: "exact_host",
    value: "api.example.com",
    port: 8443,
  });
  assert.deepEqual(scopeAddTarget("ip", "203.0.113.10:8080"), {
    kind: "ip",
    value: "203.0.113.10",
    port: 8080,
  });
  assert.deepEqual(scopeAddTarget("ip", "[2001:0DB8::1]:8443"), {
    kind: "ip",
    value: "2001:db8::1",
    port: 8443,
  });
  assert.deepEqual(scopeAddTarget("cidr", "198.51.100.0/24:443"), {
    kind: "cidr",
    value: "198.51.100.0/24",
    port: 443,
  });
  assert.deepEqual(scopeAddTarget("cidr", "[2001:db8::1]/128:8443"), {
    kind: "ip",
    value: "2001:db8::1",
    port: 8443,
  });
  assert.deepEqual(scopeAddTarget("company", "42", [], "7", 8443), {
    kind: "company",
    value: "42",
  });

  // Reuse an approved cidr twin ONLY when the port also matches.
  const approvedCidrPort8080 = row({
    id: 1,
    kind: "cidr",
    net: "203.0.113.10/32",
    port: 8080,
    approved_by_operator: true,
  });
  assert.deepEqual(scopeAddTarget("ip", "203.0.113.10:8080", [approvedCidrPort8080], "7"), {
    kind: "cidr",
    value: "203.0.113.10/32",
    port: 8080,
  });
  assert.deepEqual(scopeAddTarget("ip", "203.0.113.10:8443", [approvedCidrPort8080], "7"), {
    kind: "ip",
    value: "203.0.113.10",
    port: 8443,
  });
});

test("port-aware coverage: port 0 covers any port, pinned port covers only itself", () => {
  assert.equal(scopePortCovers(0, 0), true);
  assert.equal(scopePortCovers(0, 8443), true);
  assert.equal(scopePortCovers(8443, 8443), true);
  assert.equal(scopePortCovers(8443, 80), false);
  assert.equal(scopePortCovers(8443, 0), false);

  // Port 0 domain grant covers pending port 8443 on the same domain.
  assert.deepEqual(
    pendingScopeApprovals(
      [
        row({ id: 1, kind: "subdomain", domain: "api.example.com", approved_by_operator: true }),
        row({ id: 2, kind: "subdomain", domain: "api.example.com", port: 8443 }),
      ],
      "7",
    ),
    [],
  );

  // Pinned port 8443 does NOT cover port 80 or port 0 (all-ports) pending entries.
  const pinnedPending = pendingScopeApprovals(
    [
      row({ id: 1, kind: "subdomain", domain: "api.example.com", port: 8443, approved_by_operator: true }),
      row({ id: 2, kind: "subdomain", domain: "api.example.com", port: 8443 }),
      row({ id: 3, kind: "subdomain", domain: "api.example.com", port: 80 }),
      row({ id: 4, kind: "subdomain", domain: "api.example.com" }),
    ],
    "7",
  );
  assert.deepEqual(
    pinnedPending.map((p) => ({ key: p.key, port: p.port, label: p.label })),
    [
      { key: "subdomain:api.example.com#80", port: 80, label: "api.example.com:80" },
      { key: "subdomain:api.example.com", port: undefined, label: "api.example.com" },
    ],
  );

  // Port-0 CIDR covers port-8443 host inside that CIDR; port-443 CIDR covers only port 443, not port 80 or port 0.
  assert.deepEqual(
    pendingScopeApprovals(
      [
        row({ id: 1, kind: "cidr", net: "198.51.100.0/24", approved_by_operator: true }),
        row({ id: 2, kind: "ip", net: "198.51.100.7/32", port: 8443 }),
      ],
      "7",
    ),
    [],
  );

  const cidrPinned = pendingScopeApprovals(
    [
      row({ id: 1, kind: "cidr", net: "198.51.100.0/24", port: 443, approved_by_operator: true }),
      row({ id: 2, kind: "ip", net: "198.51.100.7/32", port: 443 }),
      row({ id: 3, kind: "ip", net: "198.51.100.7/32", port: 80 }),
      row({ id: 4, kind: "ip", net: "198.51.100.7/32" }),
    ],
    "7",
  );
  assert.deepEqual(
    cidrPinned.map((p) => ({ key: p.key, port: p.port, label: p.label })),
    [
      { key: "ip:198.51.100.7#80", port: 80, label: "198.51.100.7:80" },
      { key: "ip:198.51.100.7", port: undefined, label: "198.51.100.7/32" },
    ],
  );

  // Egress grant carrying port 443 covers only port 443, never port 80.
  const egressPinned = pendingScopeApprovals(
    [
      row({ id: 1, kind: "ip", net: "198.51.100.7/32", port: 443 }),
      row({ id: 2, kind: "ip", net: "198.51.100.7/32", port: 80 }),
    ],
    "7",
    [{ kind: "cidr", value: "198.51.100.0/24", port: 443 }],
  );
  assert.deepEqual(
    egressPinned.map((p) => p.key),
    ["ip:198.51.100.7#80"],
  );

  // Distinct ports on the same IP do not collide during pending deduplication,
  // while ip/cidr twins on the same port collapse to one entry.
  const dedup = pendingScopeApprovals(
    [
      row({ id: 1, kind: "ip", net: "203.0.113.10/32", port: 8080 }),
      row({ id: 2, kind: "cidr", net: "203.0.113.10/32", port: 8080 }),
      row({ id: 3, kind: "ip", net: "203.0.113.10/32", port: 8443 }),
    ],
    "7",
  );
  assert.deepEqual(
    dedup.map((p) => ({ key: p.key, port: p.port })),
    [
      { key: "ip:203.0.113.10#8080", port: 8080 },
      { key: "ip:203.0.113.10#8443", port: 8443 },
    ],
  );
});
