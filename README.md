# NetGather

A lightweight, single-node computer and network inventory tool built with Go, SQLite, and Svelte 5.

> [!WARNING]
> **Disclaimer — Read Before Deploying:** This repository is a sanitized public release of an internal tool originally built for a single environment. It is **not thoroughly vetted** for general production use and **probably needs some work before it's ready to monitor *your* network** (auth headers, reverse-proxy rules, collectors, SNMP/API polling profiles, OS lifecycle rules, and retention defaults should all be reviewed and adapted to your environment). Provided as-is under the [MIT License](LICENSE).

## Demo

![NetGather animated walkthrough](docs/demo/netgather-demo.gif)

**[Watch the full HD demo video (`docs/demo/netgather-demo.mp4`)](docs/demo/netgather-demo.mp4)** — recorded against synthetic seed data (`cmd/seed-demo`).

## What It Does
- **Endpoint inventory:** Tracks Windows desktops/servers (via PowerShell 5.1 collector) and Debian/Ubuntu/Proxmox Linux hosts (via pure Python 3 stdlib collector) including hardware, OS/patch status, Secure Boot, clock offset, NICs/MACs, disk health/space, user profiles, and machine + per-user software.
- **Network visibility:** Optional read-only SNMPv3 switch polling (LLDP neighbors, ports, VLANs, FDB/ARP tables) and Ruckus SmartZone REST API polling for APs and wireless clients, with embedded IEEE OUI vendor lookup.
- **Optional MDM sync:** Optional read-only Microsoft Entra ID / Intune device sync via Graph API credentials.
- **Change history & pruning:** Deduplicates software in `software_catalog`, stores lightweight heartbeats plus change-only gzipped snapshots, and runs tiered daily pruning.
- **Read-only by design:** No remote command execution, scripting, or device control.

## Quick Start (Local Demo)

The Go build embeds the checked-in UI bundle from `internal/web/static/spa`.

```bash
# Seed a rich synthetic database
go run ./cmd/seed-demo ./demo.db

# Run the server locally in dev mode (binds 127.0.0.1:8080)
NETGATHER_DB_PATH=./demo.db NETGATHER_DEV_MODE=true go run ./cmd/netgather
```

Open `http://127.0.0.1:8080`.

For a minimal synthetic dataset without `cmd/seed-demo`:

```bash
NETGATHER_DEV_MODE=true go run ./cmd/netgather --seed
```

## Local Development & Testing

After changing frontend source, use Node 22.18+ and rebuild the embedded SPA assets:

```bash
(cd frontend && npm ci && npm test && npm run check && npm run build)
```

Run Go tests and build:

```bash
go test ./...
go build ./cmd/netgather
```

## Deployment Notes

Production deployment uses [Dockerfile](Dockerfile) and [compose.example.yaml](compose.example.yaml). NetGather expects to sit behind an **auth-enforcing reverse proxy** (Caddy, Traefik, nginx + oauth2-proxy, etc.) that terminates TLS, authenticates human users, strips any client-supplied auth headers, and forwards:

- `X-Proxy-Auth` (configurable via `NETGATHER_PROXY_AUTH_HEADER`) — shared secret matching `NETGATHER_PROXY_SECRET`
- `X-Auth-Email` (configurable via `NETGATHER_PROXY_EMAIL_HEADER`) — verified authenticated email address

Do not expose the container directly to untrusted networks.

### Environment Variables

Required when `NETGATHER_DEV_MODE` is false/unset:
- `NETGATHER_PROXY_SECRET` — shared secret verified against `NETGATHER_PROXY_AUTH_HEADER`
- `NETGATHER_ALLOWED_ADMINS` — comma-separated list of authorized admin email addresses
- `NETGATHER_DB_PATH` — path to SQLite file on a local persistent volume (default `/data/netgather.db`)

Common optional variables:
- `NETGATHER_PROXY_AUTH_HEADER` (default `X-Proxy-Auth`)
- `NETGATHER_PROXY_EMAIL_HEADER` (default `X-Auth-Email`)
- `NETGATHER_BOOTSTRAP_INGEST_TOKEN` — seeds an initial hashed ingest token (min 24 chars) if none exist
- `NETGATHER_READ_API_TOKEN` — enables optional bearer-authenticated read API endpoints (min 24 chars)
- `NETGATHER_INGEST_RFC1918_ONLY=true` (default) — restricts `POST /api/v1/ingest` to RFC1918 source IPs (configure your reverse proxy to enforce this at ingress too and verify split-horizon DNS passes real private IPs)
- `NETGATHER_TRUST_PROXY_HOPS=1` — number of trusted reverse-proxy hops when reading `X-Forwarded-For`
- `NETGATHER_RETENTION_ALL_DAYS` (7), `NETGATHER_RETENTION_DAILY_DAYS` (30), `NETGATHER_RETENTION_WEEKLY_DAYS` (730)

Optional integrations (configured via env vars; credentials are never stored in SQLite):
- **Network polling (SNMPv3 / Ruckus SmartZone):** See [docs/NETWORK_POLLING.md](docs/NETWORK_POLLING.md)
- **Microsoft Intune / Entra ID sync:** `NETGATHER_INTUNE_TENANT_ID`, `NETGATHER_INTUNE_CLIENT_ID`, `NETGATHER_INTUNE_CLIENT_SECRET`, `NETGATHER_INTUNE_POLL_INTERVAL_MINUTES`

### Collectors & Docs
- Windows PowerShell 5.1 collector: [collector/README.md](collector/README.md)
- Linux / Proxmox Python 3 collector: [collector/README-linux.md](collector/README-linux.md)
- Network polling setup: [docs/NETWORK_POLLING.md](docs/NETWORK_POLLING.md)
- Planning & API notes: [docs/planning/ARCHITECTURE.md](docs/planning/ARCHITECTURE.md), [docs/planning/INGEST_SCHEMA.md](docs/planning/INGEST_SCHEMA.md)

### Backup & Recovery
Use SQLite `VACUUM INTO '/path/to/backup.db'` or `.backup` (never blindly copy a live WAL database file), and back up your `.env` separately. Rolling back a container image does **not** undo schema migrations, so take a snapshot before upgrading.

## Security Considerations
- **Ingest endpoint (`POST /api/v1/ingest`):** Write-only bearer token (hashed in SQLite), RFC1918 source check, body-size limit, strict JSON validation, identity-conflict quarantine, and per-IP rate limiting. Passing the fleet token via GPO Scheduled Task command-line arguments is a convenience trade-off; review whether it fits your threat model.
- **Username normalization:** No organization-specific domain/prefix rules are seeded by default. Add your own under **Settings → User Aliases**.
- **Privacy:** No telemetry or external API calls are made unless you explicitly configure Intune, SNMP, or SmartZone polling.

## License

[MIT](LICENSE)
