# Browse a local VEDAS catalog

The optional operator CLI lists signature provenance, checks file digests and reads selected Nuclei metadata. It keeps duplicate template IDs as separate entries and marks the collision. The catalog runs as a one-shot command and does not start the ARTEX server.

Stage a reviewed VEDAS Git revision outside ARTEX's data directory, task workspaces and official template paths. From a trusted local VEDAS checkout, use a new staging directory and the full reviewed commit SHA.

```sh
revision=3a39c1dc807a3330fb3f2748fe734d0527304bc1
snapshot="$CATALOG_ROOT/$revision"
mkdir "$snapshot"
git -C "$VEDAS_CHECKOUT" archive "$revision" LICENSE NOTICE nuclei suricata |
  tar -x -C "$snapshot"
(
  cd "$snapshot"
  printf '%s\n' "$revision" > .revision
  find nuclei suricata -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.rules' \) -print |
    LC_ALL=C sort | xargs -r -d '\n' sha256sum > SHA256SUMS
)
artex -vedas-catalog-root "$CATALOG_ROOT" -vedas-revision "$revision" \
  -vedas-query CVE-2026 -vedas-limit 20
```

Keep the staged tree operator-owned and read-only to the process browsing it. For containers, bind it read-only in a separate one-shot invocation. Keep it out of the long-running panel and worker mounts. Stage a new revision in a new directory before selecting it. Select the previous revision to roll back. Preserve VEDAS's MIT LICENSE and NOTICE with each snapshot. No upstream signatures are included in ARTEX.

The manifest lists lowercase SHA-256 values and relative paths separated by two spaces and sorted by path. It verifies staged bytes against operator-prepared digests. Provenance depends on the trusted local checkout and staging process. A malformed manifest, missing source or incompatible revision fails the command. Individual unreadable or malformed files are reported with validation status. Use the returned `next_offset` with the same query and snapshot. Suricata records are file-level metadata. Catalog status records digest checks and metadata parsing. VEDAS warns that generated content needs logical tests and human review.

The isolated worker only receives its task workspace. ARTEX has no per-template approval record enforced by the worker, so this catalog has no import or activation action. Run ARTEX normally without the catalog flags to continue using the bundled official templates.

## Connecting an independent MCP service

ARTEX also supports independently deployed MCP servers through its existing System MCP configuration. Select HTTP transport and provide the service's private Streamable HTTP endpoint; configure any bearer authorization header through the existing secret handling. Ensure the panel can reach the service on its private network and that the service permits the panel's Host header. Follow the service operator's authentication and TLS guidance.

The existing loopback exception `ARTEX_MCP_ALLOW_LOCAL=1` affects all MCP connections for the panel and should only be enabled deliberately. Normal ARTEX tool approvals, task scope, and worker isolation continue to apply. Catalog inspection and MCP connection are independent; neither imports nor activates signatures.
