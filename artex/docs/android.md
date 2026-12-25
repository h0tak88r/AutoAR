# Android targets (the android_apk profile)

ARTEX covers an Android app as a task against an APK artifact. The built-in `android_apk` coverage profile names the risk areas for that target, and the two shipped worker skills — `android-surface` and `android-device` — together with the deterministic extractor `artex-android-surface` and the ingest tool `ingest_android_surface` turn the APK into a tested surface: static facts first, device evidence second. Nothing executes the package's code, and the extractor makes no network connections, so the static half of the workflow is fully reproducible offline.

## The android_apk coverage profile

The profile carries 17 risk classes in two groups.

The 10 APK-specific app review classes:

- `exported_component`, `deeplink`, `provider_access`, `insecure_config`, `hardcoded_secret`
- `insecure_logging`, `insecure_storage`, `weak_crypto`, `webview`, `native_code`

The 7 backend API classes, shared with `web_api`:

- `route_discovery`, `authn_authz`, `idor_bola`, `injection`, `ssrf`, `business_logic`, `misconfig`

Seeding follows the declared scope:

- The APK-specific classes materialize only on app assets. Generic HTTP/IP asset seeding drops them, so a web endpoint never inherits component or app-level mobile checks.
- The backend API classes seed on in-scope host and endpoint assets, exactly as on a `web_api` task.
- A coverage-mode task that configures neither a profile nor custom classes defaults to `web_api`; `android_apk` is chosen when the task is created.

## Static surface: artex-android-surface

`artex-android-surface` reads one APK and writes a versioned JSON document (`artex.android_surface.v1`). It never executes code from the package and makes no network connections, so it runs inside the sandbox like any other local tool. It accepts a single `.apk` or an archive of split APKs (`.apks`, `.xapk`, `.apkm`): it merges the members of the base package into one document and lists them under `splits.members`.

```sh
artex-android-surface -o android_surface.json ./app.apk
jq '{app, permissions, components, network_security_config, hosts}' android_surface.json
```

The document covers:

- `app`: package, versionName/versionCode, min/target SDK, debuggable, allowBackup, usesCleartextTraffic, testOnly, the network security config reference, shared_user_id, task_affinity and the backup attributes.
- `permissions` and `custom_permissions`: uses-permission entries, and the package's own `<permission>` declarations with their protection level and flags.
- `components`: activities, activity-aliases, services, receivers and providers with `exported` (explicit), `exported_effective` (the explicit `exported` attribute when present — an intent filter implies exported only when `exported` is absent), intent filters (actions, categories, data schemes/hosts/ports/paths), task_affinity and launch_mode, provider authorities and read/write permissions.
- `provider_paths` and `backup_rules`: the `res/xml` FileProvider paths and backup/data-extraction rules, with each entry's type, name, path and breadth.
- `meta_data`: application meta-data whose name looks like a key, identifier, endpoint or security switch. A credential-like value is a redacted preview with a SHA-256 fingerprint, never the raw value — but values shorter than eight characters and numeric values are not classified as credentials and are emitted unchanged, so inspect and mask metadata before copying it into notes or chat.
- `signing`: the signature schemes present (v1, v2, v3, v3.1), the signer certificates and debug-certificate detection. Presence only: no signature is verified.
- `frameworks`: flutter, react_native, cordova, capacitor, xamarin, unity and hermes bytecode, with the files that prove them — this chooses the artifact to review (a JavaScript bundle or `assets/www` rather than the DEX files, or `libapp.so` for Flutter).
- `network_security_config`: base and per-domain cleartext flags, user-CA trust, debug-overrides trust and certificate pins.
- `urls`, `hosts` (third-party SDK and analytics hosts tagged), `secrets` (redacted previews plus fingerprints), `native_libs` (paths, sizes, SHA-256) and `assets`.
- `code_anchors`: a read of the `classes*.dex` tables and method bodies that lists the methods calling the platform APIs behind `webview`, `weak_crypto`, `insecure_logging` and `insecure_storage`. An anchor is a place to look, not a finding; a risk area without anchors does not close its cell, because calls made by reflection, from native code or from a hybrid bundle are not seen.
- `truncated`: the capped lists and partial passes, so a missing value is never read as an absent one. A provider-path file that exceeds its entry limit sets that file's own `paths_truncated` flag without adding `provider_paths` to this list, so check each provider-path file's flag as well.

Read fields with `jq` instead of printing the whole document into context.

## Ingest: ingest_android_surface

`ingest_android_surface` turns the surface document into task facts and seeded frontier cells. It is the preferred path after extraction:

- It registers the app asset and records the APK SHA-256.
- Non-third-party in-scope hosts become `ip` or `subdomain` assets. Eligible embedded URLs become `endpoint` assets with method `UNKNOWN`; userinfo, query and fragment are stripped so query credentials never reach the asset URL.
- Third-party SDKs and out-of-scope hosts are recorded as `third_party_intel` facts. Distinct hosts are sorted by name and only the first 500 are processed; hosts past that limit receive neither assets nor intel facts, and the result does not report the truncation, so treat the host inventory as bounded rather than complete.
- It seeds frontier candidates with their entry vector (`activity`, `provider`, `deeplink`, `manifest`, `secret:<kind>`, `static:native`, `runtime:logging`, `runtime:storage`, `static:crypto`, `runtime:webview`, `static:secrets`) and a `requires_device` flag. Exported component, deep link and provider cells use the `app:external` actor by default; backend API cells use the host or endpoint URL as surface with an empty vector.

Preconditions and limits:

- The task must be in coverage mode and the app package must be a declared app scope root (`task_scope` kind `app`, for example `com.example.app`). The app scope is coverage-only: it grants no network egress.
- If the tool returns `frontier_skipped`, read the returned reason. "task is not in coverage mode" means switch to a coverage-mode task; adding scope does not help. "app package is not in the task's declared scope" means ask the planner or operator to declare the app scope. Never declare scope for every host, and never declare third-party packages.
- Run it once per APK. Re-run when a new build (a different SHA-256) appears, an app scope root was added after a `frontier_skipped` result, a backend scope root was added, the frontier schema or generator changed (a different frontier hash), or endpoint synchronization was incomplete; the tool then reconciles only the missing frontier and endpoint rows while preserving existing verdicts.
- The generic app-level cells ensure `insecure_logging`, `insecure_storage`, `weak_crypto`, `webview`, `native_code` (when `.so` libraries exist) and DEX/native hardcoded-secret review are covered even when the static surface found no manifest artifact for them. A clean `secrets` list never closes `static:secrets` by itself.

Backend API cells close with traffic or replay evidence. Every new in-scope endpoint seen in app traffic must be registered with `insert_assets` (`type: "endpoint"`, URL normalized with userinfo, query string and fragment stripped, the method, and `service_ip` when the host is an IP literal) before `record_coverage` closes it. `route_discovery` closures need a complete `discovery_artifact`. Multiple HTTP methods on one URL share one frontier cell: test every observed method before closing, and record `needs_follow_up` when a new method appears after closure.

## Device procedures: the android-device skill

The device-required cells (`deeplink`, `provider_access`, `insecure_logging`, `insecure_storage`, `webview`) and the runtime confirmation of exported components close only with a device. The `android-device` skill carries the procedures; the rules that shape every step:

- One app, one device. Test only the package declared as the task's app scope, on the one device the task was given. The device can be shared: do not clear its logs, change its settings, uninstall or stop other packages, or reboot it.
- Controls are recorded, not bypassed. TLS pinning, root or emulator detection, integrity and debugger checks are controls of the app. When one stops a test, record it and leave the cell open with `needs_follow_up`. Do not patch or re-sign the APK, and do not hook a check's result.
- Evidence is a command and its verbatim output, recorded with the APK SHA-256 and the device build. A screenshot supports a fact; it does not replace the command output.
- No secret values in notes, findings or chat: mask tokens, passwords and personal data in the command itself, quote the masked line, and reference the file or log line that holds the value.
- The worker's ADB is pinned to one serial (`ARTEX_ADB_SERIAL`); another serial is refused with `device is not allowed for this task`. Server-wide commands (`host:kill`, `host:forward`, another device transport) and unsafe device services (`reboot`, `tcpip`) are refused; `adb forward` to a loopback port works. The runner configuration is in [SANDBOX.md](SANDBOX.md#android-adb-endpoint-worker-and-rea-mcp): `ARTEX_ADB_ENDPOINTS` exact `ip:port` entries get a SOCKS5-only allowance from the task egress proxy, never a CIDR and never HTTP/HTTPS, and the first entry becomes the worker's `ARTEX_ADB_ENDPOINT`.
- App traffic is captured only when the build accepts a user-installed certificate (`trust_user_certs`, debug-overrides trust on a debuggable build, or target SDK 23 or lower), the device already sends its traffic through the task proxy, and the task capture certificate is installed on the device as a user certificate. Otherwise fall back to replay from the worker and record the control.

When there is no usable device, do not mark a device cell tested from static reading alone: record `needs_follow_up` with the reason and continue with the static cells.

## Built-in skill visibility

`android-surface`, `android-device` and `api-recon` are built-in skills shipped in the image's `skills/` directory and visible by default to the pentest and worker agents. The seed is insert-if-absent, so an operator's toggle-off persists across restarts; deleting the skill is the only path that re-seeds it on reinstall. A host `skills/` bind mount overrides the built-in directory.

## End-to-end flow

1. Create the task in coverage mode with the `android_apk` profile (or custom risk classes) and the APK as an authorized target.
2. The worker hashes the APK, runs `artex-android-surface`, and ingests the document with `ingest_android_surface` once per build.
3. Dispatch intents for the seeded cells and record outcomes with `record_coverage`, reusing the seeded surface, risk_area, vector and actor verbatim.
4. Close the device cells on the task's device with the `android-device` skill; leave blocked cells open with `needs_follow_up`.
5. Close backend API cells with traffic or replay evidence, registering every in-scope endpoint first.