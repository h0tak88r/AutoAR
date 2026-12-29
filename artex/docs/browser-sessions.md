# Live Multi-Account Browser Sessions

The ARTEX browser extension (`extension/`) can record HTTP traffic and sync two
live browser sessions simultaneously — one in a **Normal** window and one in an
**Incognito** window — into ARTEX's RAM-only session vault for `AuthMatrix`
authorization testing.

Because authentication happens in your regular browser, targets protected by
SSO, MFA/2FA, Passkeys/WebAuthn, hardware keys, CAPTCHAs, or enterprise
password managers work without scripting login flows or exposing raw cookies to
the LLM.

## Setup

1. Open `chrome://extensions` (or `edge://extensions`), enable **Developer
   mode**, and click **Load unpacked** pointing at the repository's `extension/`
   directory.
2. Click **Details** on **ARTEX Traffic Capture** and enable **Allow in
   Incognito**. The extension runs in `"incognito": "spanning"` mode so a single
   service worker observes the Normal cookie jar (`storeId: "0"`) and the
   Incognito cookie jar (`storeId: "1"`) side by side.
3. Open the extension popup and configure:
   - **ARTEX URL**: your ARTEX server (`https://` is required for remote hosts;
     plain `http://` is allowed only for loopback addresses).
   - **Token**: your ARTEX JWT (`localStorage.artex_token`).
   - **Allowed hosts** (optional): exact hostnames or `*.domain.tld` patterns
     (defaults to the active tab's host).
   - **Sync live browser session for AuthMatrix (RAM-only)**: enabled by default.
   - **Redact Authorization / Cookie / Set-Cookie in recorded traffic**
     (optional, recommended when using live browser sessions): strips
     `Authorization`, `Proxy-Authorization`, `Cookie`, and `Set-Cookie` from
     recorded traffic stored in SQLite while keeping the RAM-only session vault
     functional.

## Two-Account Workflow with `AuthMatrix`

1. **Account A (Normal window)**: Log into the target as your first test
   account (for example `account_a` or `admin`). Open the popup — the header
   badge shows **Normal window** — verify the account label, and click **Start
   capture**.
2. **Account B (Incognito window)**: Open a new Incognito window and log into
   the target as your second test account (for example `account_b` or
   `customer`). Open the popup — the header badge shows **Incognito window** —
   confirm a distinct account label, and click **Start capture**.
3. **Browse the application**: Visit the pages and API actions you want tested.
   - Captured HTTP exchanges batch to `POST /api/traffic/ingest`.
   - Scoped cookies and observed auth/CSRF headers (`Authorization`,
     `X-CSRF-Token`, `X-XSRF-Token`, `X-Api-Key`, and matching auth/token/CSRF
     headers) sync continuously to `POST /api/traffic/sessions`.
   - Cookie updates (`chrome.cookies.onChanged`) and rotated auth/CSRF headers
     debounce (~400 ms) and push a fresh snapshot automatically.
4. **Discover sessions and run authorization checks**:
   - Call the read-only `browser_sessions` tool to list synced live sessions as
     `{label, jar, sites, cookie_count, token_headers, updated_at}` — cookie
     and token values are never exposed.
   - Pass session labels into `AuthMatrix` via `owner.session` and
     `identities[].session`:

     ```json
     {
       "endpoints": ["ex_1"],
       "owner": {"session": "account_a"},
       "identities": [{"label": "account_b", "session": "account_b"}]
     }
     ```

   - `AuthMatrix` replays recorded endpoints under the synced session labels,
     swapping per-session cookies, auth headers, and double-submit CSRF cookie
     and header tokens on mutating routes automatically, using RAM-only blind
     recording so raw vault credentials are redacted from stored replay
     exchanges and never returned to the model. See
     [docs/identity-diff.md](identity-diff.md) for how `AuthMatrix` classifies
     responses.
5. **Stop when finished**: Press **Stop** in each window. The extension flushes
   queued exchanges, calls `DELETE /api/traffic/sessions/<label>` to revoke the
   session from server RAM, and wipes all in-memory tokens.

## Security and Privacy Guarantees

- **RAM-only session vault and blind `AuthMatrix` replay**: The RAM-only
  storage guarantee applies to the live session vault (`/api/traffic/sessions`)
  and session-backed `AuthMatrix` replay. Vault credentials live in ARTEX server
  memory only and are injected inside the replay engine: the read-only
  `browser_sessions` tool exposes only `{label, jar, sites, cookie_count,
  token_headers, updated_at}`, `AuthMatrix` results show only labels, counts,
  header names, and opaque hashes, and session-backed replay exchanges are
  redacted before being recorded to task evidence. Recorded browser traffic
  sent to `/api/traffic/ingest` follows a separate path and is persisted to
  SQLite; check **Redact Authorization / Cookie / Set-Cookie in recorded
  traffic** (`redactHeaders`) in the popup (recommended whenever using live
  browser sessions) to strip `Authorization`, `Proxy-Authorization`, `Cookie`,
  and `Set-Cookie` from recorded traffic before it is stored in SQLite.
- **RAM-only in the extension**: Synced cookies and observed credential headers
  are never written to `chrome.storage.local` or `chrome.storage.session`
  (`chrome.storage.local` holds only your server URL, ARTEX token, host scope,
  and account labels; `chrome.storage.session` holds only non-secret capture
  ownership metadata so `webRequest` fallback survives MV3 service-worker
  suspension).
- **Strict scoping**: Only cookies and token headers belonging to
  `allowedHosts` are synced. Partitioned cookies must match both `allowedHosts`
  and the captured tab's top-level site, with unpartitioned cookies preferred
  and ambiguous cross-partition collisions excluded rather than overwriting each
  other in the flat session vault. Cookies and requests for the ARTEX panel
  origin or carrying the extension's own ARTEX JWT are always excluded.
- **Redaction separation and limits**: Turning on **Redact Authorization /
  Cookie / Set-Cookie in recorded traffic** (`redactHeaders`, off by default and
  recommended whenever using live browser sessions) replaces `Authorization`,
  `Proxy-Authorization`, `Cookie`, and `Set-Cookie` with `[REDACTED]` in
  recorded exchanges sent to `/api/traffic/ingest` before they are written to
  SQLite, while still syncing live cookies and auth/CSRF headers to the
  ephemeral `/api/traffic/sessions` vault. `redactHeaders` only strips those
  four headers on the ingest path; custom headers (such as `X-CSRF-Token` or
  `X-Api-Key`) and request/response bodies in recorded traffic are not
  automatically redacted.
- **Label rules**: Labels must match `^[A-Za-z0-9_-]{1,24}$`, cannot use
  reserved names (`anon`, `signed_out`, `signed-out`), and must be distinct
  between concurrent Normal and Incognito captures.

## `chrome.webRequest` Fallback

Some login flows (such as browser password manager iframes or an already-open
DevTools window) temporarily refuse `chrome.debugger.attach`. When that happens,
the extension automatically falls back to **`webRequest` mode**:

- Captures in-scope request URL, method, headers, status code, live token
  headers, and `chrome.cookies` sync (response bodies are omitted in fallback
  mode).
- Applies the same host scope, panel-origin exclusion, extension-JWT exclusion,
  and optional header redaction.
- Flushes queued exchanges promptly before MV3 idle suspension and restores
  non-secret capture ownership from `chrome.storage.session` if Chrome suspends
  the service worker while in fallback mode (keeping all cookies and token
  values strictly RAM-only).
- Automatically upgrades back to **`debugger` mode** (restoring full response
  body capture) once the tab finishes its next navigation, or immediately when
  you click **Retry debugger**, without losing queued exchanges or synced
  session state.

## Server API Contract

- `GET /api/traffic/sessions` (`Authorization: Bearer <token>`) — lists
  RAM-only session metadata summaries (`{label, jar, sites, cookie_count,
  token_headers, updated_at}`); never returns cookie or token values.
- `POST /api/traffic/sessions` (`Authorization: Bearer <token>`) — upserts a
  RAM-only session snapshot (`label`, `jar`, `sites`, `cookies`, `tokens`).
- `DELETE /api/traffic/sessions/<label>` (`Authorization: Bearer <token>`) —
  revokes and deletes the RAM-only session for `<label>`.
- `DELETE /api/traffic/sessions` (`Authorization: Bearer <token>`) — clears all
  RAM-only sessions.
