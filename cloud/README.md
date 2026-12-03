# AutoAR hosting — per-person instances (Postgres per tenant)

Run a separate AutoAR instance per person. Every instance is the **same AutoAR
image** pointed at its **own Postgres database** on a shared Postgres server —
same project, same everything, only the database (and subdomain) differ per
person, so tenants are fully isolated. You provision them with `tenantctl.sh`.

There is **no payment or billing here** — access is handled outside the product.
`tenantctl.sh` just creates, stops, and removes instances on demand. A control
panel (manage tenants + their users, status, impersonate) is planned on top of
this and reads the per-tenant env files described below.

## How it fits together

```
          *.autoar.app  (wildcard DNS → host IP)
                      │
                 ┌────▼────┐   TLS per subdomain (Let's Encrypt, on first hit)
                 │  Caddy  │   reverse_proxy by Host header
                 └────┬────┘
      autoar-tenants docker network
   ┌──────────────┬──────────────┬───────────────┐
tenant-amir:8000  tenant-sara:8000   …        autoar-pg  (shared Postgres)
   │ results vol      │ results vol             ├─ db tenant_amir  (own role)
   └─DB_HOST ─────────┴─DB_HOST ────────────────┴─ db tenant_sara  (own role)
```

Each person's container connects to its own database `tenant_<name>` owned by
its own role. The connection string + the first-admin credentials live in a
locked-down env file at `/opt/autoar-cloud/tenants.d/<name>.env` (mode 600).

## One-time host setup

On the host that will run the instances (any VPS):

1. **Wildcard DNS**: `*.autoar.app  A  <host-ip>` (and `autoar.app` / `www`).
2. **Docker + GHCR login** (the image is private):
   ```bash
   gh auth token | docker login ghcr.io -u h0tak88r --password-stdin
   ```
3. **Shared network**:
   ```bash
   docker network create autoar-tenants
   ```
4. **Shared Postgres** on that network (one server; a database per tenant):
   ```bash
   docker run -d --name autoar-pg --restart unless-stopped \
     --network autoar-tenants \
     -e POSTGRES_PASSWORD='<a-strong-superuser-password>' \
     -v /opt/autoar-cloud/pgdata:/var/lib/postgresql/data \
     postgres:18
   ```
   (tenantctl creates each tenant's DB + role via `docker exec autoar-pg psql`;
   the containers reach it at `autoar-pg:5432` on the network.)
5. **State dirs + Caddy config**:
   ```bash
   sudo mkdir -p /opt/autoar-cloud/caddy-tenants /opt/autoar-cloud/caddy-data /opt/autoar-cloud/caddy-config
   sudo cp cloud/caddy/Caddyfile /opt/autoar-cloud/Caddyfile   # edit the email first
   ```
6. **Run Caddy** on the shared network, ports 80/443:
   ```bash
   docker run -d --name caddy --restart unless-stopped \
     --network autoar-tenants -p 80:80 -p 443:443 \
     -v /opt/autoar-cloud/Caddyfile:/etc/caddy/Caddyfile:ro \
     -v /opt/autoar-cloud/caddy-tenants:/etc/caddy/tenants:ro \
     -v /opt/autoar-cloud/caddy-data:/data \
     -v /opt/autoar-cloud/caddy-config:/config \
     caddy:2
   ```
7. **Install the tool**:
   ```bash
   sudo cp cloud/tenantctl.sh /usr/local/bin/tenantctl && sudo chmod +x /usr/local/bin/tenantctl
   ```

## Day-to-day

```bash
tenantctl provision amir amir@example.com   # create DB + instance, prints URL + first-login creds
tenantctl list                              # the registry
tenantctl status amir                        # container state + /health
tenantctl suspend amir                       # stop + unroute (DB + data kept)
tenantctl resume amir                        # bring it back
tenantctl deprovision amir                    # remove container, KEEP DB/data (provision again to reactivate)
tenantctl deprovision amir --purge            # remove container AND drop the DB/role/volume (irreversible)
tenantctl upgrade amir v4.46.0                # redeploy one instance onto a new image tag (DB preserved)
tenantctl upgrade-all v4.46.0                 # roll a release across every instance
```

Config via env (defaults shown): `BASE_DOMAIN=autoar.app`,
`AUTOAR_IMAGE=ghcr.io/h0tak88r/autoar:latest`,
`AUTOAR_NETWORK=autoar-tenants`, `CADDY_CONTAINER=caddy`,
`PG_CONTAINER=autoar-pg`, `PG_SUPERUSER=postgres`, `PG_HOST=autoar-pg`,
`PG_PORT=5432`, `AUTOAR_CLOUD_DIR=/opt/autoar-cloud`, `TENANT_MEMORY=1g`,
`TENANT_CPUS=1.0`.

The registry (`/opt/autoar-cloud/tenants.tsv`) holds no secrets. Each tenant's
DB connection string + admin credentials live in
`/opt/autoar-cloud/tenants.d/<name>.env` (mode 600) — that's what the control
panel will read to manage users and impersonate.

## Things to keep in mind

- **Cost per instance.** Each container runs scanning tooling + its own schema
  in the shared Postgres. `TENANT_MEMORY`/`TENANT_CPUS` cap each one; watch
  `docker stats` and Postgres connection counts as you add people.
- **Abuse / authorization.** Scans run from *this host's* IP, so anyone you give
  an instance to can land abuse complaints on you if they scan targets they
  don't own. Only share with people you trust, keep AutoAR's scope gating on,
  and `suspend` fast if needed.
- **Backups.** Two things per tenant: the Postgres database
  (`docker exec autoar-pg pg_dump -U postgres tenant_<name>`) and the results
  volume (`tenant-<name>-results`). Snapshot both on a schedule, plus
  `/opt/autoar-cloud/tenants.d` (the secrets).
