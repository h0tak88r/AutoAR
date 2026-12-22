# Recording Proxy — traffic auto-capture & replay

AutoAR can run a local HTTP(S) **recording proxy**. You route your own
authorized, in-scope testing traffic through it; it records each request/response
exchange to the database with a unique id so you can list it, replay it, and
attach it to a finding as a replayable PoC — AutoAR "keeps its receipts".

This records **your own routed testing of in-scope targets only**. It adds no
anti-bot, stealth, or evasion behaviour of any kind. The MITM CA below is
**operator-local**: it is generated on your machine, stays on your machine, and
is never AutoAR's and never shared.

## Enabling it

The proxy is **off by default**. It starts with the API server when you set its
listen address:

```bash
# Where the proxy listens (e.g. point your browser/Burp/ZAP upstream here)
export AUTOAR_RECORDING_PROXY_ADDR=127.0.0.1:8899

# Optional: enable HTTPS recording (MITM). Without these two, HTTPS is
# blind-tunnelled (not recorded) and only plain HTTP is captured.
export AUTOAR_RECPROXY_CA_CERT=/home/you/.autoar/recproxy-ca.crt
export AUTOAR_RECPROXY_CA_KEY=/home/you/.autoar/recproxy-ca.key
```

On first start with the CA paths set, AutoAR generates an operator-local CA at
those paths (the key is written `0600`) and logs where it is.

## HTTPS MITM — operator-local CA setup

To record HTTPS, the proxy terminates TLS with a leaf certificate it signs on
the fly from your CA. For your client to trust those leaves you must install the
**CA certificate** (`AUTOAR_RECPROXY_CA_CERT`) as a trusted root on the machine
whose traffic you route through the proxy:

- **Firefox**: Settings → Privacy & Security → Certificates → View Certificates →
  Authorities → Import → select the `.crt` → "Trust this CA to identify
  websites".
- **macOS**: `security add-trusted-cert -d -r trustRoot -k ~/Library/Keychains/login.keychain-db recproxy-ca.crt`
- **Linux (Debian/Ubuntu)**: copy to `/usr/local/share/ca-certificates/recproxy-ca.crt` then `sudo update-ca-certificates`.
- **Burp/ZAP users**: keep using your own intercepting proxy and chain its
  *upstream proxy* to `AUTOAR_RECORDING_PROXY_ADDR`; AutoAR records what passes
  through.

Only install the CA on your own testing machine, and remove it when you are
done. Never install it on anyone else's device.

## Where exchanges go

Every captured exchange is stored in the `captured_traffic` table, tagged with
the program/platform the host resolves to. Access is through the `autoar` MCP
server's **`captured_traffic`** tool:

| action   | who       | what it does                                                            |
|----------|-----------|-------------------------------------------------------------------------|
| `list`   | member+   | matching exchanges; **header values and bodies redacted** (prefix+length) |
| `get`    | member+   | one exchange, redacted                                                  |
| `reveal` | **admin** | the raw request/response in full; **audited**                           |
| `replay` | member+   | re-send a recorded request, store the new response (result redacted)    |
| `attach` | member+   | fold an exchange onto a finding as a PoC (auth headers redacted in evidence; for a member as `get` shows it) |
| `delete` | **admin** | remove one exchange; audited                                            |

Secret-safe by design: listings never echo a token, `reveal` is admin-only and
audited, and `attach` scrubs auth-header values (and anything that reuses them)
out of the evidence written to a finding. Live secrets a target leaks still
belong in `found_secrets`, not in captured traffic.
