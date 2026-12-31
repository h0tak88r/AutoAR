# Metadata of compiled programs (`ingest_binary_surface`)

A worker that finds a compiled program in the evidence of an audit calls
`ingest_binary_surface` once and gets a structured description of it: format,
build, protections, imports by category, unusual sections, embedded addresses and
secret previews. ARTEX keeps a fact about it, registers the in-scope addresses as
assets and, in a coverage task, opens a few frontier cells.

The server reads the file (Go package `binaryintel`). Nothing is run, unpacked,
disassembled or changed, no request is made, and no other service is needed. For
the code itself use Ghidra (`docs/ghidra.md`) or REA.

## Input

| Parameter | Meaning |
|---|---|
| `path` | the file, relative to the working directory of the worker, or `../shared/<file>` |
| `target_host` | optional: a host or http(s) base URL of the declared scope that serves or ships the file |
| `android_package` | optional, instead of `target_host`: a declared app package that contains the file |
| `actor` | optional caller identity, kept in the fact |

```json
{"path": "downloads/agent.exe", "target_host": "https://app.example.com"}
{"path": "apk/lib/arm64-v8a/libcore.so", "android_package": "com.example.app"}
```

Formats: ELF (32 and 64 bit, both byte orders), PE (PE32, PE32+) and Mach-O, with
up to four architectures of a universal file. An archive must be unpacked first.

A path outside the two directories, a symlink, a hard link, a folder and a file over
256 MiB are refused. A target outside the declared scope is refused before the file
is opened; the tool never adds to the scope.

## Result

The result is JSON inside a data envelope, because it quotes the file. `surface` is
the document `artex.binary_surface.v1`:

| Part | Content |
|---|---|
| `sha256`, `size`, `format` | identity of the file; cite the hash in every finding |
| `images[]` | one per architecture: `arch`, `type`, `abi`, `linking`, `symbols`, `libraries`, `run_paths`, `build`, `toolchain`, `packages`, `hardening`, `sections`, `imports`, `exports`, `entitlements` |
| `endpoints` | URLs, host and port pairs and IP addresses in the strings, without user names, passwords, queries and the secret part of webhook addresses |
| `secrets` | kind, first and last characters, SHA-256 of the value; never the value |
| `strings` | other strings worth reading: paths, commands, SQL, routes, debug switches, switched-off TLS checks |
| `truncated`, `warnings` | lists the reader had to cut, and parts it could not read |

The text stays below 24,000 bytes. To fit, all lists shrink together;
`shown_in_part` names each shortened list with its full length.

Next to `surface` stand the counters: `already_ingested`, `frontier_*`,
`endpoints_in_scope`, `hosts_external`, `assets_written`, `facts_written`,
`facts_existing`, and `asset_errors` or `fact_errors` when something was not stored.

### States of a check

| State | Meaning |
|---|---|
| `present` | the file has the protection |
| `partial` | a weaker form of it |
| `absent` | the file lacks it |
| `unknown` | the file does not tell, for example a stack canary in a stripped program. Not a weakness |
| `not_applicable` | the question makes no sense for this file |

| Format | Checks |
|---|---|
| ELF | `pie`, `nx`, `relro`, `stack_canary`, `fortify`, `cet` (BTI and PAC on arm64), `safe_run_path`, `no_text_relocations` |
| PE | `aslr`, `high_entropy_va`, `dep`, `signature`, `cfg`, `cet`, `safe_seh`, `gs_cookie` |
| Mach-O | `pie`, `nx_stack`, `nx_heap`, `stack_canary`, `arc`, `encryption`, `code_signature`, `hardened_runtime`, `library_validation`, `safe_entitlements`, `restrict` |

A check that is `absent` or `partial` counts as a weak protection, except `cet`,
`encryption`, `restrict` and `signature`: most sound programs lack them, so they are
listed but open no cell. A missing protection alone is a hardening observation, not a
finding. An import category says what to read first, not that something is wrong.

## What is stored

**Facts.** One summary fact per file, target and actor, with the hash, the build, the
weak checks, up to ten names per import category, noted sections, secret previews and
counts. All hosts outside the declared scope, and those of known SDK services, go
into one `third_party_intel` fact with at most 50 names.

**Assets.** An http(s) URL on a host of the declared scope becomes an `endpoint` asset
with the method `UNKNOWN`. A declared host without a usable URL (another scheme, a
bare address, a URL that was cut) becomes a host asset. Both go through
`insert_assets`, so its checks apply; in a coverage task it opens the usual cells for
them, with or without a target.

**Frontier cells.** Only in a coverage task and only with a target, at most four:

| Vector | Risk area | Opened when |
|---|---|---|
| `static:native` | `native_code` | a weak protection, or an unbounded copy function such as `strcpy` is imported |
| `static:hardening` | `insecure_config` | a weak protection, weakening entitlements included |
| `static:secrets` | `hardcoded_secret` | a secret was found |
| `static:crypto` | `weak_crypto` | functions such as `MD5` or `DES_*` are imported |

The surface is `android:<package>` for an app: the cells are the ones
`ingest_android_surface` opens, so two libraries of one app share them. For a host it
is the base URL with the file name as last segment; that names the file and is not a
page to request. An open cell holds the coverage task open, whatever the coverage
profile is, until a worker records an outcome that cites a proven fact naming this
surface. Without a cell, `frontier_skipped` gives the reason.

**Second call.** The same content with the same target and actor returns the surface
again with `already_ingested: true` and writes nothing, under any file name. A run
that hit the time limit, a full frontier or an asset error is repeated in full.

## Limits

- Reading stops after 20 seconds. The hash is still completed, `warnings` names what
  is missing.
- Signatures are not verified. A packed or encrypted program shows little; high
  entropy and the packer hint say so.
- For an ELF object file or kernel module the imports are not read and no protection
  is judged.
- A Go program keeps its strings without separators, so a URL can end in the start of
  the next string. Check such an endpoint before you rely on it.
- Everything in the file can be faked. The document describes the file, it does not
  prove how the program behaves.
