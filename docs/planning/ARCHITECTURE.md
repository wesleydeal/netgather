# NetGather — Architecture & Planning Spec (v1)

> Status: Draft planning document. Captures the agreed scope for v1 (domain-joined Windows desktops and servers) plus hook points for Phase 2 network correlation.

## 1. Scope & Goals

**v1 solves:** For domain-joined Windows desktops and servers (currently without RMM/MDM/inventory software), give IT one fast interface to answer:
1. **What's active?** Recently seen, stale, or missing devices.
2. **Who's using what?** Current user, recent profiles, and inferred primary user (with ignore list + manual override).
3. **Where is it?** Subnet/VLAN → building/floor mapping and manual room/location overrides in v1; exact switch port / AP correlation in Phase 2.
4. **What software is installed?** Both machine-wide and per-user installs, normalized and searchable across the fleet, with drift/history over time.

**Out of scope for v1:**
- Remote command, control, or script remediation (permanent non-goal per [README.md](../../README.md)).
- Compliance/remediation reporting from the legacy pre-logon script (inventory only for now).
- Non-Windows collectors (Linux, macOS, Chromebooks, iPads, Entra-joined Windows) — schema is versioned so they can be added later without redesigning storage.
- Active polling of ProCurve/ArubaOS-switch switches and Ruckus SmartZone (Phase 2).

## 2. Deployment & Technology Stack

Aligned with single-node operational simplicity:
- **Single monolith:** Go backend + SQLite (local persistent volume, WAL mode, short transactions, busy timeout).
- **Frontend:** Server-rendered HTML with minimal, vendored CSS/JS. Classic, high-density admin tables; zero CDN dependencies or required JS build chain.
- **Container:** Non-root user, small image, CPU/memory/PID limits, bounded logs, health endpoint (`/healthz`), graceful shutdown.
- **Network & ingress:** Hosted at `netgather.example.org` behind a reverse proxy on a dedicated per-app frontend network with no host-published ports.

### Expected load
At small-to-medium campus scale (hundreds of Windows endpoints checking in 1–4×/day, small IT team viewing the UI):
- Ingest averages well under 1 req/sec (even with startup bursts smoothed by random jitter).
- SQLite handles concurrent reads + serialized short writes comfortably.
- Primary disk driver is change history and snapshots; software catalog deduplication + tiered pruning keep database size small.

## 3. Trust Boundaries & Security

Two distinct surfaces exist and must be enforced independently:

### A. Admin UI & Read/Manage API (human access)
- Protected by Caddy + Authcrunch Google Workspace SSO.
- **Backend verification:** Reject requests missing/failing the per-app proxy proof credential; never trust `X-Auth-Email` alone.
- **Authorization:** Enforce an explicit IT allowlist or DB-backed roles in the backend (not general employee access).
- **Session/CSRF:** Do not rely on the central SSO cookie; require CSRF defenses on all state-changing requests (`GET` never mutates state).

### B. Agent Ingest Endpoint (`POST /api/v1/ingest`)
This route intentionally **bypasses SSO** and therefore needs standalone controls:
- **RFC1918 source restriction (defense in depth):**
  - Enforce in Caddy so non-RFC1918 clients are rejected at ingress.
  - Also check the proxy-overwritten client IP (`X-Forwarded-For` / `X-Real-IP`) in Go after validating the proxy proof header.
  - *Deployment check:* Confirm split-horizon DNS / internal routing delivers actual RFC1918 source IPs to Caddy rather than a NATed public address.
- **Authentication:** Rotatable, scoped bearer ingest token (`Authorization: Bearer <token>`), stored hashed in SQLite (or env/secret for bootstrap) so tokens can be rotated/revoked without redeploying the server. Optional upgrade path later: per-device tokens issued on enrollment.
- **Write-only surface:** Returns only HTTP status + minimal ack (`202 Accepted` / error code). Never returns other devices' data, commands, or executable scripts.
- **Input & abuse limits:** Bounded body size (e.g., `1 MiB`), strict JSON decoding and field length limits, rate limit per source IP and device ID, audit log for rejected/anomalous requests (never logging bearer tokens).

### Data sensitivity & blast radius
Inventory data includes internal hostnames, IPs, MACs, serial numbers, OS build/patch levels, Secure Boot status, and usernames (which can reveal unpatched targets or user-to-machine mappings).
- Keep access strictly limited to IT.
- No external APIs or AI services receive inventory data.
- Use synthetic fixtures for development and testing.
- Back up SQLite with `.backup` or `VACUUM INTO` (never blindly copy a live database file) and verify a representative restore.

## 4. Collection Agent (Windows PowerShell 5.1)

No compiled binary to sign or trust:
- **Runtime:** Single pure PowerShell 5.1 script (`collector.ps1`), compatible with Windows 10/11 and Windows Server 2016+.
- **Deployment:** GPO **Scheduled Task** running as `SYSTEM` (preferred over startup-only scripts so long-running desktops/servers don't go stale). Script stored on `SYSVOL`/`NETLOGON` so script updates stay within AD control rather than being pulled from NetGather.
- **Schedule:**
  - At startup (random delay 1–5 min)
  - Periodic (e.g., every 4–6 hours for desktops, or daily; random jitter 0–30 min)
  - Short HTTPS timeout; fail silently without blocking logon or showing UI.
- **Transport:** `Invoke-RestMethod` over HTTPS (`TLS 1.2+`) to `https://netgather.example.org/api/v1/ingest`.
- **Key collection improvements over the legacy pre-logon script:**
  - **Stable identity:** `Win32_ComputerSystemProduct.UUID` + BIOS/chassis serial (so renames and re-images map to the same device record).
  - **OS role & virtualization:** `Win32_OperatingSystem.ProductType` (`1` = workstation, `2` = DC, `3` = server) plus manufacturer/model hints to identify VMs vs physical hardware.
  - **Active & recent users:** Combine currently active interactive session (`Win32_ComputerSystem.UserName` / `quser`), recent Security Event 4624 logons (types 2, 10, 11 when accessible), and `Win32_UserProfile` (`LastUseTime`, `LastWriteTime`).
  - **Machine-wide AND per-user software:**
    - `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*` and `WOW6432Node` (`scope: "machine"`).
    - Loaded user hives under `HKU:\<SID>\Software\Microsoft\Windows\CurrentVersion\Uninstall\*` (`scope: "user"` with resolved username), skipping built-in SIDs (`S-1-5-18/19/20` and `*_Classes`).
    - Unloaded user profile hives: temporarily mount `NTUSER.DAT` into a scratch key under `HKU`, read uninstall entries, and always unload in `finally` (with `[gc]::Collect()` + retry; log and continue if locked/corrupt).
    - Tag common runtime/component entries (e.g., VC++ redistributables, Office C2R components, WebView2) so the UI can hide noise by default while keeping full precision.
  - **Clean NIC reporting:** Flag virtual adapters (`WAN Miniport`, `Wi-Fi Direct Virtual Adapter`, `Kernel Debug`, Bluetooth PAN) separately from physical wired/wireless NICs, and normalize MAC addresses.
  - **Time sync:** Report both `w32tm` sync source/stratum/leap indicator and measured offset when available.

## 5. Primary User Heuristic

Computed on ingest/update and whenever ignore rules change; never overwrites a manual admin assignment:
1. If `primary_user_override` is set on the device, display that as primary (while still showing computed candidate + current user).
2. Otherwise, ignore accounts matching configurable patterns (e.g., `LocalAdmin`, `Administrator`, `Default*`, `Public`, `dsignage`, kiosk/service accounts).
3. Exclude devices whose `role` is `server`, `appliance`, or `kiosk` from "expected primary user" attention alerts.
4. Score remaining profiles using interactive logon frequency/recency (when available) and `last_use_at`, favoring recent sustained interactive use over one-off IT logins.

## 6. Data Model (SQLite Sketch)

### Current state (normalized, fast queries)
- `devices`: `id`, `smbios_uuid`, `serial`, `hostname`, `domain`, `platform`, `is_virtual`, `manufacturer`, `model`, `sku`, `bios_version`, `cpu_model`, `cpu_cores`, `cpu_threads`, `ram_bytes`, `os_name`, `os_version`, `os_build`, `os_product_type`, `os_license_status`, `secure_boot`, `boot_mode`, `role` (`desktop`/`server`/`appliance`/`lab`/`kiosk`), `role_override`, `location_override`, `owner_override`, `primary_user_computed`, `primary_user_override`, `current_user`, `notes`, `status` (`active`/`stale`/`retired`), `time_source`, `time_offset_ms`, `time_sync_ok`, `agent_version`, `first_seen_at`, `last_seen_at`, `last_snapshot_hash`.
- `device_nics`: `device_id`, `name`, `mac_normalized`, `adapter_type` (`ethernet`/`wifi`/`bluetooth`/`virtual`/`other`), `is_virtual`, `link_speed_mbps`, `link_up`, `ipv4_cidr`, `ipv6`, `gateway`, `dhcp_server`, `dns_servers`, `dns_domain`, `last_seen_at`.
- `device_dimms`: `device_id`, `slot`, `capacity_bytes`, `manufacturer`, `part_number`.
- `device_disks`: `device_id`, `disk_index`, `model`, `serial`, `size_bytes`, `health_status`, `media_type`.
- `device_volumes`: `device_id`, `disk_index`, `mount_point`, `label`, `filesystem`, `size_bytes`, `free_bytes`.
- `device_updates`: `device_id`, `kb_id`, `installed_on`.
- `device_profiles`: `device_id`, `username`, `sid`, `last_use_at`, `last_profile_write_at`, `recent_logon_count`, `is_ignored`.
- `device_displays` & `device_printers`: optional lightweight tables.
- `software_catalog`: `id`, `name`, `version`, `publisher`, `arch`, `is_component`. Unique index on `(name, version, publisher, arch)`.
- `device_software`: `device_id`, `software_id`, `scope` (`machine`/`user`), `install_user`, `install_date`, `source`.
  - Deduplicating into `software_catalog` keeps disk usage low and makes *"find all devices with Chrome < X"* an instant indexed query.

### Configuration & access
- `subnets`: `id`, `cidr`, `label`, `building`, `floor`, `vlan`, `notes` (maps device IP to location in v1).
- `ignored_users`: `pattern`, `reason`.
- `ingest_tokens`: `id`, `label`, `token_hash`, `created_at`, `last_used_at`, `revoked_at`, `notes`.
- `admin_users` / `audit_log`: IT user access + audit events for token changes, manual edits, and rejected ingest attempts.

### History & tiered retention
- `device_heartbeats`: lightweight check-in row (`device_id`, `captured_at`, `primary_ip`, `current_user`, `free_disk_bytes`, `time_offset_ms`).
- `device_snapshots`: compressed JSON report (`device_id`, `captured_at`, `payload_hash`, `zstd_payload`), written **only** when normalized inventory changes (or periodically as an anchor) so unchanged check-ins don't bloat disk.
- `device_changes`: human-readable diff rows (`device_id`, `detected_at`, `category`, `summary`) generated on ingest (e.g., `software: Chrome 158.0 -> 159.0`, `network: IP changed`, `user: new profile`).
- **Daily pruner (configurable defaults per [README.md](../../README.md)):**
  - `< 7 days`: keep all data points.
  - `7–30 days`: keep 1 per day per device.
  - `30 days–2 years`: keep 1 per week per device.
  - `> 2 years`: delete.

## 7. Admin UI Views

1. **Overview:** Active / stale (`>7d`, `>30d`) / retired counts; desktop vs server split; attention cards (EOL OS builds, stale KBs, Secure Boot off, low disk, clock drift, duplicate hostnames/serials).
2. **Devices (primary table):** Filter by role (`desktop`/`server`/`appliance`/`lab`), building/subnet, status, OS; single search across hostname, user, serial, IP, MAC, and software; dense sortable columns; CSV export.
3. **Device detail:** Single scannable page covering hardware, OS/security, NICs, disks/volumes, updates, profiles, printers/displays, software (with `All / Apps only` and `All / Machine / User` toggles), inline metadata edits (location, role, owner, notes, retired), and Change Timeline.
4. **Software catalog:** Grouped by application name showing installed versions and counts (machine vs per-user); click any version to list affected devices.
5. **Users lookup:** Search by username → every device they've used, last-seen date, primary vs secondary, and any per-user software tied to their account.
6. **Settings:** Subnet → location mappings, ignored account patterns, ingest token create/rotate/revoke, retention/stale thresholds.

## 8. Phase 2 Hook Points (Switches & Ruckus SmartZone)

No polling in v1, but v1 stores the exact join keys needed so Phase 2 is purely additive:
- **Normalized MAC addresses** (`device_nics.mac_normalized`, lower/upper consistent format, wired + wireless, physical vs virtual flag).
- **IPv4/IPv6, DHCP server, gateway, DNS, and timestamps** per NIC.

Planned Phase 2 additions inside the same Go monolith (or optional lightweight relay if the management VLAN isn't reachable):
- **ProCurve / ArubaOS-switch poller:** Read-only SNMP (v3 preferred) for LLDP neighbors, bridge/FDB MAC tables, `ifIndex`/`ifName`, port status, VLAN, PoE, and descriptions.
- **Ruckus SmartZone poller:** Read-only REST API for AP inventory, AP neighbor info (when reported), WLAN/SSID, and associated wireless clients (MAC, AP, radio, RSSI, IP).
- **Tables:** `network_devices`, `network_ports`, `mac_sightings` (plus `wireless_associations` or unified sightings).
- **UI payoff:** Every device row gains `Port / AP` context (e.g., `sw-hs-2f 1/14 (VLAN 40)` or `ap-hs-204 (Staff)`), plus visibility into unknown MACs (stepping stone for Chromebooks, iPads, printers, and rogue devices).

## 9. MVP Implementation Sequence

1. **Core server skeleton:** Go module, SQLite schema/migrations, WAL setup, config via env, `/healthz`, graceful shutdown.
2. **Ingest pipeline:** `POST /api/v1/ingest` (proxy proof + RFC1918 check + bearer token + limits + validation + catalog dedup + change diffing + retention pruner).
3. **Synthetic generator + tests:** Focused tests covering auth/spoofing rejection, RFC1918 enforcement, device deduplication on rename, per-user software merging, primary-user heuristic, and retention pruning.
4. **PowerShell collector:** `collector.ps1` implementing [INGEST_SCHEMA.md](INGEST_SCHEMA.md) + short GPO Scheduled Task setup doc.
5. **Admin UI:** Auth middleware + Overview, Devices, Device Detail, Software Catalog, Users Lookup, Settings (with vendored assets).
6. **Production readiness:** Dockerfile (non-root), Compose example, backup/restore drill, and security/deployment checklist.
