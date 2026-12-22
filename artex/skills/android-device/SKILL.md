---
name: android-device
description: "Device procedures for the android_apk workflow on an authorized Android target: launch exported activities, services and receivers, deliver deep links and intent extras, query content providers, read logcat, inspect app storage and shared preferences, and capture app traffic when the build trusts user certificates or is a debug build. Invoke after android-surface has seeded the coverage frontier and the task has a device, to close the device-required cells with evidence. TLS pinning and root or emulator detection are recorded as observed controls, never bypassed."
---

# android-device: device procedures for the android_apk workflow

The `android-surface` skill extracts the static surface of an APK and
`ingest_android_surface` seeds the coverage frontier from it. Follow that skill
first. This one starts where it stops: the cells marked `[device]`
(`deeplink`, `provider_access`, `insecure_logging`, `insecure_storage`,
`webview`) and the runtime confirmation of exported components. It does not
repeat the extraction or ingest rules.

The commands below use two shell variables and one filter. Set them at the
start of every command line if your shell does not keep state between calls:

```sh
PKG=$(jq -r .app.package android_surface.json)
APK_SHA=$(jq -r .apk.sha256 android_surface.json)
# the number rule is there twice: one pass skips every second number of a list
mask() { sed -E -e 's#[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+#[email]#g' \
  -e 's#(^|[^A-Za-z0-9_+=-])((card|pin|phone|tel|mobile|msisdn|account|acct|user|username|id|num|number|iban|ssn|cvv|cvc|otp|email|pass|password|token|secret|key)=)?[0-9]{9,}($|[^A-Za-z0-9_+=-])#\1\2[digits]\4#g' \
  -e 's#(^|[^A-Za-z0-9_+=-])((card|pin|phone|tel|mobile|msisdn|account|acct|user|username|id|num|number|iban|ssn|cvv|cvc|otp|email|pass|password|token|secret|key)=)?[0-9]{9,}($|[^A-Za-z0-9_+=-])#\1\2[digits]\4#g' \
  -e 's#([A-Za-z0-9_-]{4})[A-Za-z0-9_+=-]{12,}#\1...#g' -e 's#[0-9]{9,}#[digits]#g'; }
```

Each intent has its own working directory, so the files of the ingest intent
may not be in yours. Look for them in the other run directories of the task,
or rebuild the document from the APK. Rebuilding the document is not a new
ingest: do not call `ingest_android_surface` again.

```sh
ls ../*/android_surface.json ../*/*.apk ../main/uploads/*.apk 2>/dev/null
cp ../<run directory>/<file>.apk ./app.apk
sha256sum ./app.apk
artex-android-surface -o android_surface.json ./app.apk
```

A task can hold more than one build of the same package. Before you rebuild
the document or install the file, compare its SHA-256 with the one in the
ingest fact (`apk_sha256`): the seeded cells describe that build and no other.
If no file in the task has that hash, or the APK is nowhere in the task, take
the package from the seeded cells (`android:<package>`) and ask the operator
for the file before any step that installs it.

## 1. Rules for every step

- **One app, one device.** Test only the package declared as the task's app
  scope, on the one device the task was given. The device can be shared with
  other tasks: do not clear its logs, change its settings, uninstall or stop
  other packages, or reboot it.
- **Controls are recorded, not bypassed.** TLS pinning, root detection,
  emulator detection, integrity checks and debugger checks are controls of the
  app. When one of them stops a test, record it (section 12) and leave the
  cell open. Do not patch or re-sign the APK, do not hook or replace the
  result of a trust, pinning, root, emulator, integrity or debugger check, do
  not hide root, and do not change device properties to get past it.
- **Evidence is a command and its output.** Every result goes into
  `record_fact` with the exact command, the verbatim output lines that prove
  it, the APK SHA-256 and the device build. A screenshot supports a fact; it
  does not replace the command output.
- **No secret values.** Mask tokens, passwords and personal data in the
  command itself (`... | mask`), then quote the masked line and say which file
  or log line holds the value. Do not edit a quote by hand: a quote that
  differs from the recorded command output is stored as an unverified,
  inferred fact. `mask` replaces e-mail addresses by `[email]`. A number of
  nine or more digits that stands alone, or follows a known lower-case field
  name and `=` (such as `card=`, `pin=`, `phone=`, `account=`, `token=`),
  becomes `[digits]`. Then the filter keeps the first four characters of any
  run of sixteen or more letters, digits, `_`, `-`, `+` or `=`, and last
  replaces the runs of nine or more digits that are left; host names and paths
  stay readable. The number rule comes first, so a card number alone or after
  `card=` shows as `[digits]` and is not taken for a token, while a token that
  contains `=` (`AbCdEfGhIjKlM=1234567890`) is masked as one token and not split
  at the `=`. The filter does not know a name, an address, a short secret or a
  number written in groups (`4111 1111 1111 1111`): read the masked output
  before you quote it, and print key names instead of values where that is
  enough.
- **A marker is a hidden value.** `[digits]`, `[email]` and `abcd...` each
  stand for a value the filter hid. Count it as sensitive unless the line
  itself shows what it is (a timestamp, a size, a build number). When you
  cannot tell, record `needs_follow_up`; do not print the raw value to find
  out.
- **State changes only on your own test data.** `content insert`, `update`,
  `delete` and `call`, and any intent that changes account state, are used
  only on objects created for this test.

## 2. Device and build prerequisites

Check these before any device cell. If one fails, go to section 13.

```sh
adb devices                      # one line: <serial> device
adb shell getprop ro.build.version.release
adb shell getprop ro.build.version.sdk
adb shell getprop ro.build.type  # user, userdebug or eng
adb shell getprop ro.product.cpu.abilist
```

- **Serial.** The task's `adb` is pinned to one serial (`ARTEX_ADB_SERIAL`);
  it is already selected, so never pass `-s`. Another serial is refused with
  `device is not allowed for this task`. `adb devices` that prints only the
  header, or `no Android device endpoint is configured for this task`, means
  the task has no device.
- **State.** The device line must end in `device`. `offline` or
  `unauthorized` is an operator matter: do not try to fix it from the task.
- **Refused by design.** `adb reboot`, `adb tcpip`, `adb usb`, `adb reverse`,
  `adb reconnect`, `adb backup`, `adb jdwp` and any other serial are refused.
  `adb forward tcp:<port> tcp:<port>` and
  `adb forward tcp:<port> localabstract:<name>` work and listen on loopback
  inside the task container.
- **SDK level.** `ro.build.version.sdk` must be at least `app.min_sdk`. The
  device ABI list must contain one ABI of `native_libs` when the app ships
  native code.
- **Root.** Root exists only on `userdebug` and `eng` images (emulator
  images without the Play Store). Use `adb shell su 0 <command>` when
  `adb shell su 0 id` prints `uid=0`: it leaves adbd alone. `adb root` and
  `adb unroot` restart adbd for every task that shares the device, so use them
  only after the operator has confirmed the device is dedicated to this task;
  note the state first (`adb shell id -u`) and restore that state only: never
  run `adb unroot` on a device that was root when you got it. On a `user`
  image `adb root` prints `adbd cannot run as root in production builds`:
  storage inspection is then limited to debuggable builds (`run-as`).
- **Caller identity.** Check `adb shell id -u` before every device cell:
  `2000` is the ordinary `shell` user the procedures below assume, and `0`
  means adbd is already root. When it prints `0`, plain `adb shell` runs as
  root and can launch a non-exported component or open a provider that an
  external app cannot, so a success is a privileged observation, not the
  seeded `app:external` actor. Run app-facing commands as `shell` with
  `adb shell su 2000 <command>` only after `adb shell su 2000 id` prints
  `uid=2000`; if that is unavailable, keep the seeded cell open and record
  the privileged observation separately with actor `root`.
- **Install and identity.** Install the analyzed file and prove the device
  runs the same build:

  ```sh
  adb install -r ./app.apk
  base=$(adb shell pm path "$PKG" | sed -n 's/^package://p' | grep '/base.apk' | tr -d '\r')
  adb shell sha256sum "$base"      # compare with $APK_SHA
  adb shell dumpsys package "$PKG" | grep -E 'versionName|versionCode|pkgFlags'
  ```

  For a split delivery use `adb install-multiple` with every split, then
  hash every path `pm path` prints and compare each with the split you
  installed: a matching `base.apk` says nothing about a feature split that
  carries code. The static surface must cover the same set (the archive, or
  every split). If the installed build is not the analyzed one (the install
  failed and an older build stayed, the app came from another file, or one
  split differs or was not analyzed), stop: the seeded cells describe another
  build. Record `needs_follow_up` on the device cells with the hashes and close
  none of them from this device.

  ```sh
  for f in $(adb shell pm path "$PKG" | sed -n 's/^package://p' | tr -d '\r'); do adb shell sha256sum "$f"; done
  ```
- **Debuggable.** `app.debuggable` in the surface JSON, confirmed by
  `adb shell run-as "$PKG" id`. A non-debuggable build answers
  `run-as: package not debuggable`.

## 3. Evidence that closes each seeded cell

Reuse the seeded `surface`, `risk_area`, `vector` and `actor` verbatim in
`record_coverage`. Every result needs `evidence` that something recorded shows:
`fact <id>` of an observed fact that names the surface and quotes the tool
output, or the traffic id of an exchange. `ruled_out` and `not_applicable` also
need `reason`; a finding uses `reported`. Without it the cell stays open.

| Seeded cell (risk_area, vector) | Test that closes it | Section |
|---|---|---|
| `exported_component`, component type | Static cell. A device launch adds what the component does when started from outside. | 4 |
| `deeplink`, `deeplink` | Every scheme, host and path of the component's filters delivered once; parameters that reach a WebView, a file path, a redirect or an account action tested. | 5 |
| `provider_access`, `provider` | Query and read attempted on each known path; the refusal text, or rows that hold only public data; injection and traversal probes. | 6 |
| `insecure_logging`, `runtime:logging` | Sign-in, the main feature and one error path exercised while the app log is captured and searched. | 7 |
| `insecure_storage`, `runtime:storage` | After the same flows: listing and content review of preferences, files, databases and the external directory. | 8 |
| `webview`, `runtime:webview` | Whether a WebView exists in the exercised flows, what it loads, and whether outside input reaches it. | 9 |
| `route_discovery`, `authn_authz`, `idor_bola`, `injection`, `ssrf`, `business_logic`, `misconfig` on an in-scope host or endpoint asset (vector empty) | Exercise the backend through app traffic or worker replay; register every in-scope endpoint seen with `insert_assets` (`type: "endpoint"`, URL, method), then record each risk area with the exchange/fact evidence and actor. | 11 |

A cell stays open with `needs_follow_up` when the device is missing, when the
flow needs an account the task does not have, when storage needs root on a
`user` image, or when an observed control stops the test.

## 4. Exported activities, services and receivers

`adb shell` runs as uid 2000 (`shell`) only when `adb shell id -u` prints
`2000`; check the caller identity first (section 2). The `shell` user holds
platform permissions a normal app does not have. A launch by uid 2000 that
succeeds against an exported component with no `permission` attribute is valid
for the seeded `app:external` actor. A launch by root (`uid=0`) proves only
root access: record it separately with actor `root` and keep the seeded cell
open. When the component declares a permission, look at its level first:

```sh
adb shell pm list permissions -f | grep -A5 'permission:<permission name>'
```

A `normal` level is reachable by any app. For `dangerous`, `signature` and
higher levels, record what `shell` could do as a separate entry with actor
`shell` and keep the seeded cell open.

```sh
adb shell am start -W -n "$PKG/<component name>"
adb shell am start -W -n "$PKG/<component name>" -a <action> \
    --es <key> <string> --ei <key> <int> --ez <key> <true|false>
adb shell dumpsys activity activities | grep -i -m3 resumed
adb exec-out screencap -p > activity.png
adb shell am startservice -n "$PKG/<service name>" --es <key> <value>
adb shell am broadcast -n "$PKG/<receiver name>" -a <action> --es <key> <value>
```

- `Permission Denial: ... not exported from uid` is the expected answer for a
  component that is not exported: quote it as evidence. Include `adb shell id
  -u` (or the `su 2000 id` result) in the recorded evidence so the caller that
  got the answer is known.
- A started activity that shows account data, a settings screen or a debug
  menu without signing in is a finding. Record which extras it read.
- After each launch look for a crash of the app
  (`adb logcat -d -b crash -t 20`). A crash from an outside intent is a
  finding of low severity unless it leaves the app in a weaker state.
- Use explicit component names (`-n`) for broadcasts: since Android 8 most
  implicit broadcasts do not reach receivers declared in the manifest.

## 5. Deep links and intent extras

Take each `intent_filters[].data` entry of the component from the surface
JSON and deliver it once. Quote the URI for the device shell:

```sh
adb shell "am start -W -a android.intent.action.VIEW \
    -c android.intent.category.BROWSABLE \
    -d '<scheme>://<host>/<path>?<name>=<value>' $PKG"
adb shell dumpsys activity activities | grep -i -m3 resumed
adb shell pm get-app-links "$PKG"          # Android 12 and later
```

- Record which activity handled the link and what it did with each
  parameter. Then test the parameters that look like a URL, a path, an
  identifier or a flag: a URL on an in-scope host, a path inside the app's own
  data directory, another user's identifier created for the test.
- For `http` and `https` links, `pm get-app-links` shows whether each host
  is `verified`. A host that is not verified can be claimed by another app:
  record it with the output.
- A filter that declares only a MIME type has no URI to build. Deliver its
  action and type to the component, and add a data URI when the handler
  expects a document:

  ```sh
  adb shell am start -W -n "$PKG/<component name>" -a <action> -t '<mime type>'
  adb shell am start -W -n "$PKG/<component name>" -a <action> -t '<mime type>' -d 'content://<authority>/<path>'
  ```
- Never use a URL on a host outside the task scope as a test value.

## 6. Content providers

```sh
adb shell content query --uri content://<authority>/<path>
adb shell "content query --uri content://<authority>/<path> --projection '<col1>:<col2>' --where '<col>=<value>'"
adb shell content read --uri content://<authority>/<file path>
```

- Paths come from the decompiled provider (its `UriMatcher`) or from
  `content://` strings in the package; the authority alone is a valid first
  query.
- `Permission Denial: opening provider ... that is not exported` or
  `requires <permission>` is the expected refusal: quote it, with the caller
  identity from section 2. The note on the `shell` identity in section 4
  applies to `read_permission` and `write_permission` too: a provider read by
  root (`uid=0`) is not the `app:external` actor and does not close the cell.
- Returned rows are a finding when they hold another user's data, credentials
  or tokens. Rows of public data close the cell as clean.
- Probe the query once for injection and the file path once for traversal,
  then stop:

  ```sh
  adb shell "content query --uri content://<authority>/<path> --projection \"* FROM sqlite_master --\""
  adb shell content read --uri "content://<authority>/..%2F..%2Fshared_prefs%2F<file>.xml"
  ```

## 7. Logcat

Mark a start time instead of clearing the buffer, exercise the flows, then
keep the lines of every process the app had in that window: it can restart
during the flows, and the lines of the first process matter as much.

```sh
start=$(adb shell "date '+%m-%d %H:%M:%S.000'" | tr -d '\r')
before=$(adb shell pidof "$PKG" | tr -d '\r')
# sign in, use the main feature, trigger one error
adb logcat -d -t "$start" > logcat-all.txt
after=$(adb shell pidof "$PKG" | tr -d '\r')
started=$(sed -n "s/.*Start proc \([0-9][0-9]*\):$PKG[:\/].*/\1/p" logcat-all.txt)
for p in $(echo $before $after $started | tr ' ' '\n' | sort -u); do
  awk -v p="$p" '$3 == p' logcat-all.txt
done > logcat-app.txt
wc -l logcat-all.txt logcat-app.txt
grep -n -i -E 'passw|token|secret|authorization|bearer|cookie|session|api[_-]?key|otp|iban|card' logcat-app.txt | mask | head -50
```

- An empty `logcat-app.txt`, or a `logcat-all.txt` whose first line is later
  than `$start` because the buffer wrapped, is an incomplete capture: record
  `needs_follow_up`, not a clean result.
- The keyword search is where to start, not the proof. Personal data rarely
  sits next to one of these words, and `head` cuts the list. Before you record
  a clean result, read the whole capture through the filter
  (`mask < logcat-app.txt`), in parts if it is long.
- A credential, a session token or personal data in the log of a release
  build is a finding. Quote the masked line.
- Verbose logging without sensitive values closes the cell as clean; cite the
  fact that holds the command, the flows exercised and the line count. A line
  with a marker of the filter is not clean until you know what the marker
  hides (see the rules above).
- `adb bugreport` is not needed and collects data of the whole device: do
  not use it.

## 8. App storage and shared preferences

Run the flows of section 7 first, so the app has written its state.

```sh
# debuggable build
adb shell run-as "$PKG" ls -laR . | head -200
adb shell run-as "$PKG" cat shared_prefs/<file>.xml | grep -o -E '<[a-z]+ name="[^"]*"'   # key names and types, never a value
adb shell run-as "$PKG" cat shared_prefs/<file>.xml | mask                                # values, masked
adb exec-out run-as "$PKG" cat databases/<name>.db > app.db

# non-debuggable build on a userdebug or eng image (see Root in section 2)
adb shell su 0 ls -laR "/data/data/$PKG" | head -200
adb shell su 0 cat "/data/data/$PKG/shared_prefs/<file>.xml" | mask

# external storage, any build
adb shell ls -laR "/sdcard/Android/data/$PKG" | head -100
```

Read a pulled database with the Python standard library:

```sh
python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); [print(r) for r in c.execute('select type,name from sqlite_master')]" app.db
```

- Look for credentials, tokens and personal data in clear text in
  `shared_prefs`, `files` and `databases`, for files readable by other users
  (an `r` in the last permission triplet), and for sensitive files on external
  storage.
- A secret stored in clear text in the private directory is a finding whose
  impact needs root, a backup or physical access: say so. The same data
  world-readable or on external storage is more serious.
- `androidx.security.crypto` preferences or keys held in the Android Keystore
  are controls: record them as observed.
- `adb backup` is refused, so `allow_backup` is judged from the static
  surface only.

## 9. WebView

```sh
adb shell dumpsys activity top | grep -i -m5 webview
adb shell "cat /proc/net/unix" | grep -a webview_devtools_remote
adb forward tcp:9222 localabstract:webview_devtools_remote_<pid>
curl -s --noproxy '*' http://127.0.0.1:9222/json/list | jq -r '.[] | .url'
```

- The first command shows whether the screen in front holds a
  `android.webkit.WebView`. No WebView in any exercised flow, together with
  no WebView class in the static review, closes the cell as `not_applicable`
  with that reason.
- A `webview_devtools_remote_<pid>` socket means web content debugging is
  on, and the forwarded port then lists the pages the WebView loaded. On a
  debuggable build or a `userdebug` or `eng` image the socket can exist
  without the app asking for it: treat it as a finding only for a
  non-debuggable build on a `user` image, otherwise as an observation.
- Test whether outside input reaches the WebView: deliver the deep link or
  extra of sections 4 and 5 with an in-scope `https` URL, then with a
  `file://` path inside the app's own data directory, then with a
  `javascript:` URL. The page list or a screenshot shows what loaded. Loading
  an arbitrary URL, a local file or script from outside input is a finding.
- Cleartext pages (`http://`) loaded by the WebView are recorded with their
  URL.

## 10. Frida, for observation only

The worker carries a pinned Frida client. The server on the device is
provisioned by the operator; the task cannot download one.

```sh
frida --version
adb shell "ps -A | grep -i frida"
adb forward tcp:27042 tcp:27042
frida-ps -H 127.0.0.1:27042 | head
```

- Client and server must have the same major version, and should have the
  same full version. A mismatch shows as a protocol or version error from
  `frida-ps`. If the server is missing, stopped or of another version, ask
  the operator (`ask_operator`) and leave the cell open.
- A script may log the arguments and results of the app's own calls, for
  example which URL a WebView loads or which algorithm a cipher is created
  with. It must call the original and return its result unchanged:

  ```js
  Java.perform(function () {
    var WebView = Java.use("android.webkit.WebView");
    WebView.loadUrl.overload("java.lang.String").implementation = function (url) {
      console.log("WebView.loadUrl " + url);
      return this.loadUrl(url);
    };
  });
  ```

- A script must never change the result of a trust, pinning, root, emulator,
  integrity or debugger check, and must not be used to read traffic of a
  build that pins its certificates.

## 11. App traffic

Requests you replay from the worker with `curl` go through the task proxy;
only in-scope hosts answer. This is the default way to get traffic evidence
for the app's backend: take the endpoint from the static surface or from the
app's own log, and on a debuggable build read the session value from storage
(section 8).

A replay is recorded only while traffic capture is on for the task: the
`traffic_search` tool is then available to you and `/etc/artex-capture/ca.pem`
exists in the worker. With capture off the replay still works and leaves no
exchange: say so in the fact, and ask the operator to turn capture on when the
evidence needs an exchange id.

Traffic of the app itself is captured only when all of these hold:

1. The build accepts a user-installed certificate: `trust_user_certs` is true
   in `network_security_config`, or the build is debuggable and
   `debug_trust_user_certs` is true, or `app.target_sdk` is 23 or lower.
2. The device already sends its traffic through the task proxy
   (`adb shell settings get global http_proxy` prints a host and port set by
   the operator). An external device cannot reach the task proxy and
   `adb reverse` is refused, so do not set a proxy yourself and never point
   the device at a proxy outside the task.
3. The capture certificate of the task (`/etc/artex-capture/ca.pem`, present
   only while traffic capture is on) is installed on the device as a user
   certificate. If it is not, ask the operator; do not write to the system
   trust store.

When they hold, use the app and read the exchanges with `traffic_search` by
host, then cite the exchange ids. When the connection fails instead, read the
app log: `Trust anchor for certification path not found` means the build
does not trust the certificate (condition 1 is not met);
`Certificate pinning failure` means the app pins. Both end the attempt:
record the control (section 12) and fall back to replay from the worker.

- Static ingest seeds backend API cells for each in-scope host and embedded URL
  on tasks that carry the API risk classes (the static endpoint method is
  `UNKNOWN`; confirm the real methods in traffic). Existing `android_apk` tasks
  created before this update retain their stored risk classes and will not seed
  API cells unless those API classes are added or a new task is created with the
  updated profile. For every new in-scope endpoint you see in the app's traffic,
  register it with `insert_assets` (`type: "endpoint"`, `url` normalized to
  `scheme://host[:port]/path` with userinfo, query string and fragment stripped
  so query credentials never reach `assets.url`, `method`, `params` when
  visible) before recording coverage, so its `route_discovery`, `authn_authz`,
  `idor_bola`, `injection`, `ssrf`, `business_logic` and `misconfig` cells
  exist. Note that multiple HTTP methods (`GET`, `POST`, etc.) for the same URL
  share the URL-based frontier key: test every observed method before closing a
  cell as `no_issue_found` or `ruled_out`, and record `needs_follow_up` /
  re-test if a new method is observed after closure.
- Close those API cells with `record_coverage` using the seeded host or
  endpoint URL as `surface`, the risk area as `risk_area`, empty `vector`, and
  the seeded `actor` (authn/IDOR cells are actor-scoped when the task has test
  accounts: test `anon` and each account). `route_discovery` cells require a
  complete `discovery_artifact` to close as `no_issue_found` or `ruled_out`;
  when discovery is incomplete, record `needs_follow_up` instead. Cite the
  exchange id or fact id; third-party SDK hosts and hosts outside declared scope
  stay intel only.

## 12. Observed controls

Record each control once with `record_fact` (outcome `blocked`, confidence
`observed`): what the app did, at which step, the log line or screenshot, the
APK SHA-256 and the device build.

- **TLS pinning**: `pins` in `network_security_config`, or a pinning failure
  in the log.
- **Root or emulator detection**: the app shows a warning, closes, or hides a
  feature on this device; quote the log line or attach the screenshot.
- **Integrity or debugger checks**: the app refuses to run after install from
  a file, or exits when a debugger or instrumentation attaches.

The cells the control blocks stay open with `needs_follow_up` and the fact
id as evidence. Ask the operator for a build without the check, which is the
normal arrangement for an authorized assessment.

## 13. When there is no usable device

Do not mark a device cell tested from static reading alone. Record
`needs_follow_up` with the reason (no endpoint, device offline, SDK too low,
no root on a `user` image, server version mismatch) and continue with the
static cells. An operator can waive device cells or provide a device later.
