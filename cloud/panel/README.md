# AutoAR panel — operator control panel

An operator-only web UI to run the per-person AutoAR fleet. No billing. It does
three things:

1. **Tenants** — create / suspend / resume / remove instances (shells
   [`../tenantctl.sh`](../tenantctl.sh)).
2. **Users** — inside any instance: list, add, enable/disable, change role,
   reset password, delete (calls that instance's own `/api/users`).
3. **Status** — per instance: registry status, container state, health.

Impersonation ("log in as a tenant") is intentionally **not** included — it
needs a new auth endpoint in AutoAR core, which we chose to skip for now. For
support, use the admin credentials in the instance's env file directly.

Zero new dependencies (standard library only).

## How it reaches the fleet

Run the panel as a container on the **same `autoar-tenants` network** as the
instances. It reaches each one at `http://tenant-<name>:8000` (internal, no
TLS) and reads the instance's admin credentials from
`/opt/autoar-cloud/tenants.d/<name>.env` (mounted read-only) to call its API.
It shells `tenantctl` for lifecycle actions, so it needs the Docker socket.

## Run it locally

```bash
PANEL_ADMIN_PASSWORD=choose-a-password go run ./cloud/panel \
  -tenantctl /usr/local/bin/tenantctl -cloud-dir /opt/autoar-cloud
```

Open <http://localhost:9000>, sign in with that password.

## Configuration (flag / env)

| Flag | Env | Default | Meaning |
|------|-----|---------|---------|
| `-addr` | `PANEL_ADDR` | `:9000` | listen address |
| — | `PANEL_ADMIN_PASSWORD` | _(required)_ | the operator login |
| — | `PANEL_SESSION_SECRET` | _(random)_ | cookie-signing secret; set it so sessions survive restarts |
| `-tenantctl` | `PANEL_TENANTCTL` | `/usr/local/bin/tenantctl` | path to tenantctl.sh |
| `-cloud-dir` | `PANEL_CLOUD_DIR` | `/opt/autoar-cloud` | registry + per-tenant env files |
| `-base-domain` | `PANEL_BASE_DOMAIN` | `autoar.app` | for instance links |
| `-tenant-url` | `PANEL_TENANT_URL` | `http://tenant-%s:8000` | how to reach a tenant's API |
| `-secure-cookies` | `PANEL_SECURE_COOKIES` | `false` | set `true` behind HTTPS |

## Deploy (behind Caddy)

```bash
docker run -d --name autoar-panel --restart unless-stopped \
  --network autoar-tenants \
  -e PANEL_ADMIN_PASSWORD='…' -e PANEL_SESSION_SECRET='…' -e PANEL_SECURE_COOKIES=true \
  -v /opt/autoar-cloud:/opt/autoar-cloud:ro \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /usr/local/bin/tenantctl:/usr/local/bin/tenantctl:ro \
  <panel-image>
```

Then add a Caddy route for it, e.g. `panel.autoar.app { reverse_proxy autoar-panel:9000 }`.

## Security

- **This panel is the keys to the kingdom** — it can reach every tenant's admin
  API and the Docker socket. Put it on its own hostname, behind HTTPS with
  `-secure-cookies=true`, and give it a strong `PANEL_ADMIN_PASSWORD`. Consider
  IP-allowlisting it in Caddy.
- It mounts `/opt/autoar-cloud` (which holds every tenant's admin credentials)
  read-only, and the Docker socket (root-equivalent) — only run it somewhere you
  trust.
- It is single-operator (one password), not multi-user.

## Tests

```bash
go test ./cloud/panel/
```

Covers the auth gate (page redirect + API 401), provision/suspend/resume/
deprovision against a fake manager, user CRUD proxying, and the real
`HTTPTenantAPI` (login + token caching + user calls) against a fake AutoAR.
