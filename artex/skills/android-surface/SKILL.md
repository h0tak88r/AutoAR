---
name: android-surface
description: "Deterministic static surface extraction for an Android APK from an authorized target: manifest components (activities, services, receivers, providers), exported flags, intent filters and deep links, permissions, network security config, embedded hosts/URLs/secrets and native libraries, without running the app or using the network. Invoke when a task has an APK artifact and needs its attack surface enumerated or an Android testing plan."
---

# android-surface: offline APK surface extraction

`artex-android-surface` is a deterministic, offline worker helper. It reads one
APK and writes a versioned JSON document (`artex.android_surface.v1`). It never
executes package code and makes no network connections, so it runs inside the
sandbox like any other local tool.

```sh
# Run from your current working directory (the worker workspace, e.g. /workspace/i123).
artex-android-surface -o android_surface.json ./app.apk
jq '{app, permissions, components, network_security_config, hosts}' \
  android_surface.json
```

The JSON contains:

- `app`: package, versionName/versionCode, min/target SDK, debuggable,
  allowBackup, usesCleartextTraffic, testOnly, network security config ref,
  `shared_user_id`, `task_affinity` (present, possibly empty, only when the
  manifest declares it) and the backup attributes `full_backup_content`,
  `data_extraction_rules`, `full_backup_only`, `backup_agent`. The two rule
  attributes hold the raw value: a boolean, or a resource reference that is
  not resolved (`@0x7f...` in a compiled manifest).
- `permissions`: uses-permission entries.
- `custom_permissions`: the `<permission>` declarations of the package with
  their `protection_level` as the base level and its flags, for example
  `signature|privileged`; a declaration without the attribute is `normal`. A
  component guarded by a `normal` permission is reachable by any app, and by a
  `dangerous` one after a user grant.
- `components`: activity, activity-alias, service, receiver and provider with
  `exported` (explicit declaration), `exported_effective` (legacy default:
  an intent filter makes it exported), `has_intent_filter`, `permission`,
  provider `authorities`/`read_permission`/`write_permission`, and
  `intent_filters` (`actions`, `categories`, `data` schemes/hosts/ports/paths).
  Also `task_affinity` and `launch_mode` (task hijacking review),
  provider `grant_uri_permissions`, `uri_grant_paths` and `path_permissions`,
  the relevant `meta_data` of the component, and on each intent filter
  `auto_verify` and `web_link`: `web_link` marks a VIEW and BROWSABLE filter on
  http or https; `auto_verify` is the manifest's request for App Link
  verification, not proof that Android verified the domain association. Check
  the actual state on a device with `pm get-app-links <pkg>`.
- `provider_paths`: every `res/xml` file whose root is `<paths>` (FileProvider
  paths), with each entry's `type`, `name`, `path` and `broad`: true for a
  `root-path`, or a path that is empty, `.` or `/`.
- `backup_rules`: every `res/xml` file whose root is `<full-backup-content>` or
  `<data-extraction-rules>`, with its include and exclude rules by section.
- `meta_data`: the `<meta-data>` entries of the application whose name looks
  like a key, an identifier, an endpoint or a security switch. A value that
  looks like a credential, or a URL that carries a user name or a password, is
  replaced by a redacted preview with `redacted` and `value_sha256`, never
  emitted in clear.
- `signing`: the signature `schemes` present (`v1`, `v2`, `v3`, `v3.1`), the
  signer `certificates` (subject, issuer, SHA-256, validity) and
  `debug_certificate` when one of them is the Android debug certificate. This
  is presence only: no signature is verified. `certificates_truncated` says a
  limit left a certificate out of the list.
- `frameworks`: application frameworks recognized from bundled files
  (`flutter`, `react_native`, `cordova`, `capacitor`, `xamarin`, `unity`) with
  the files that prove them, and `hermes_bytecode` for a React Native bundle.
  Use it to choose the artifact to review: the JavaScript bundle or
  `assets/www` rather than the DEX files, or `libapp.so` for Flutter.
- `splits`: the split attributes of a split APK. The tool also accepts an
  archive of split APKs (`.apks`, `.xapk`, `.apkm`): it merges the members of
  the base package into one document, lists them under `splits.members`,
  counts the rest in `members_skipped`, and prefixes every path taken from a
  member with `<member>!/`.
- `truncated`: the names of the top-level lists that reached their cap
  (`assets`, `urls`, `custom_permissions`, `meta_data`, `provider_paths`,
  `backup_rules`), and `component_facts` when the cap shared by the
  per-component lists was reached. A component with `facts_truncated`, or a
  file with `paths_truncated` or `rules_truncated`, had one of its own lists
  cut. A string copied from the package is cut at 512 bytes and then ends in
  `...`.
- `network_security_config`: parsed `res/xml/*` configs with base and
  per-domain cleartext flags, `trust_user_certs` (user-installed CA trust in
  base/domain config), `debug_trust_user_certs` (user CA trust under
  `debug-overrides`, active only for debuggable builds), and certificate pins.
  `insecure_config` seeds when base/domain trust user CAs, or when a debuggable
  build trusts user CAs via debug-overrides.
- `urls`, `hosts` (with `third_party: true` tagged for known SDK/analytics/XML
  hosts and the files that mention each host), `secrets` (high-confidence
  patterns emitted as redacted `preview` + `sha256` fingerprint, never raw
  values, alongside their source files), `native_libs` (paths, sizes, SHA-256),
  `assets`.
- `apk`: path, SHA-256, size.

Resource files are recognized by their root element under `res/xml/`, like the
network security config: a package whose resource paths were shortened by a
resource shrinker keeps its manifest facts but loses `provider_paths` and
`backup_rules`.

## Workflow

1. Get the APK into your current working directory from an in-scope source,
   then hash it (`sha256sum`) and run `artex-android-surface -o android_surface.json ./app.apk`
   as above. Keep paths relative to the current directory: the sandbox rotates
   the working directory per intent and the ingest tool refuses absolute paths
   or `..` outside it.
2. Call `ingest_android_surface` with `path: "android_surface.json"`. It is the preferred path:
   it registers the app asset, registers non-third-party hosts and in-scope
   embedded `urls` (as `endpoint` assets with method `UNKNOWN`; userinfo, query
   and fragment are stripped) only when they fall inside a declared domain/IP
   root, records every third-party SDK and out-of-scope host as a
   `third_party_intel` fact, and seeds frontier candidates with their entry
   vector (`activity`, `provider`, `deeplink`, `manifest`, `secret:<kind>`,
   `static:native` when `native_libs` is non-empty, `runtime:logging`,
   `runtime:storage`, `static:crypto`, `runtime:webview`, `static:secrets`)
   and `requires_device` flag. The `android_apk` profile also carries the
   backend API risk areas (`route_discovery`, `authn_authz`, `idor_bola`,
   `injection`, `ssrf`, `business_logic`, `misconfig`) on those in-scope host
   and endpoint assets. The generic app-level cells ensure `insecure_logging`,
   `insecure_storage`, `weak_crypto`, `webview`, `native_code` (when `.so`
   libraries exist) and DEX/native hardcoded-secret review are covered even
   when the static surface found no manifest artifact for them; a clean
   `secrets` list never closes `static:secrets` by itself. It never adds
   `task_scope` rows.
   - `ingest_android_surface` only needs to be run once per APK on a task. If
     the task's facts or seeded frontier cells already show this APK was
     ingested (or `ingest_android_surface` returns `already_ingested: true`)
     and endpoint synchronization is complete, do not re-run
     `artex-android-surface` or re-ingest the same APK unless a new APK build
     (different SHA-256) appears, an app scope root was just added after a
     `frontier_skipped` result, a new backend scope root was added, or endpoint
     synchronization was incomplete (the tool reconciles missing endpoints
     without discarding existing verdicts).
   - Frontier candidates are seeded only when the app package is a declared app
     scope root (`task_scope kind=app`, for example `com.example.app`; the app
     scope is coverage-only and grants no network egress) and the task is in
     coverage mode. If the tool returns `frontier_skipped`, ask the planner or
     operator to declare the app scope; do not declare it yourself for every
     host and never declare third-party packages.
   - If you ingest manually, follow the same rules: host candidates are not
     scope, third-party SDK hosts are intel only, and never call
     `add_task_scope` for every host in the JSON.
3. Dispatch intents for the seeded cells and record outcomes with
   `record_coverage`, reusing the exact seeded `surface`, `risk_area`, `vector`,
   and `actor` from the seeded coverage frontier block verbatim rather than
   inventing custom surface or actor variants (exported component/deep
   link/provider cells use `app:external` by default; backend API cells use the
   host URL as `surface` with an empty `vector`, or the endpoint URL with the
   seeded `http:<method>` vector).
   Intent filters whose `exported_effective` is true without an explicit
   `exported` flag are especially worth checking on Android 12+ builds.
   Backend API cells require traffic or replay evidence; every new in-scope
   endpoint seen in app traffic must be registered with `insert_assets`
   (`type: "endpoint"`, `url` with userinfo, query string and fragment stripped,
   `method`, and `service_ip` set to the URL's IP literal when the host is an
   IP address) so its risk cells appear, then closed with `record_coverage`
   after testing every observed HTTP method for that URL (with a complete
   `discovery_artifact` for `route_discovery` closures; multiple methods on the
   same URL share one frontier cell, so if a new method appears after closure,
   record `needs_follow_up` and retest it).
4. Use the `rea` skill (or other available static tools) to decompile the
   classes behind an interesting component; use this JSON to choose what to
   decompile instead of reading the whole APK.
5. This surface is static only. `deeplink` and `provider_access` cells require a
   device: do not mark them tested without device evidence. Anything that needs
   a live device or emulator (runtime intent delivery, provider access, WebView
   behavior, logging, storage) is a device-required direction: follow the
   `android-device` skill for the procedures and the evidence each cell needs.
   If that skill is not available to you, ask the operator to enable it for
   your agent (`ask_operator`) and leave the device cells open. TLS pinning
   and root or emulator detection are recorded as observed controls, not
   bypassed.

## Safety and evidence

- Do not paste secret values into notes, findings or chat; reference the
  `secrets[].sources` file and exchange evidence instead, and report a secret
  as a finding only when it is in scope and reportable.
- The JSON file stays in your current working directory; read the fields you
  need with `jq` instead of printing the whole document into context.
- Run the tool only on APKs from the authorized engagement scope.

## Code anchors

`code_anchors` tells you where to look in the code for the four app-level
review cells, without a decompiler. The tool reads the tables and the method
bodies of the `classes*.dex` files and lists the methods that call the
platform APIs behind `webview`, `weak_crypto`, `insecure_logging` and
`insecure_storage`. A package without `classes*.dex` has no `code_anchors`.

```sh
jq '.code_anchors | {dex_files, classes_scanned, methods_scanned, classes_unread, methods_unread, truncated, dex_skipped}' android_surface.json
jq -r '.code_anchors.anchors[]? | [.risk_area, .api, .call_sites, .caller_methods] | @tsv' android_surface.json
jq '.code_anchors.anchors[]? | select(.risk_area == "weak_crypto")' android_surface.json
```

- The totals cover what was read. `dex_skipped` lists the files that were not
  read, each with its reason (not a DEX file, larger than the read limit, a
  DEX container with several files, past the limit of 32 files, unreadable in
  the package); `truncated` says a limit stopped the pass before the end;
  `classes_unread` and `methods_unread` count class data and method bodies
  that could not be walked to their end. When any of these is set, a missing
  anchor means less.
- Each anchor has `risk_area`, `api`, `call_sites` (invoke instructions),
  `caller_methods` (the method definitions that hold them), and `callers`: at
  most 25 of those methods with `class`, `method`, `descriptor` (the
  prototype, which tells overloads apart), `source_file` and `dex`,
  application code before classes in well-known library namespaces
  (`library: true`). `callers_truncated` says the list was cut; the two totals
  are never cut. `methods_scanned` counts method definitions, with or without
  code.
- `string_args` counts the string constants passed in the argument that is
  usually a literal: the transformation of `Cipher.getInstance`, the algorithm
  of `MessageDigest.getInstance`, the name of a preferences file, the URL of
  `WebView.loadUrl`. A constant is counted when it was loaded into the register
  of that argument within a few instructions before the call and nothing wrote
  that register in between. It is not data flow: a value built at run time or
  passed through a variable is not listed, so confirm in the decompiled
  method. A value that looks like a credential is never listed, nor is a
  constant longer than 1024 bytes, which cannot be checked whole;
  `string_args_truncated` marks a partial list.
- An anchor is a place to look, not a finding. `Cipher.getInstance` with
  `AES/ECB/PKCS5Padding`, `WebSettings.setJavaScriptEnabled` next to
  `WebView.addJavascriptInterface`, `SslErrorHandler.proceed`, or `Log.d` in a
  class that handles credentials tell you which classes to decompile with the
  `rea` skill and what to exercise first on a device.
- Methods of `Context` and `WebView` are matched by name on any class, because
  code calls them through its own subclasses; a method of an unrelated class
  with the same name can therefore appear.
- A risk area without anchors does not close its cell. Calls made by
  reflection, from native code, from the JavaScript or Dart bundle of a hybrid
  app, or through a wrapper library are not seen.
