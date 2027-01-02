# NetGather — Ingest API & Payload Contract (v1)

## Endpoint

- **Method & URL:** `POST https://netgather.example.org/api/v1/ingest`
- **Access controls:**
  - RFC1918 source IP only (enforced by Caddy and re-checked by NetGather after verifying the proxy proof header).
  - `Authorization: Bearer <ingest-token>` (write-only token; no read access).
  - `Content-Type: application/json` (optionally `Content-Encoding: gzip` later).
  - Max body size: `1 MiB` (uncompressed).
- **Responses:**
  - `202 Accepted` — `{"status":"accepted","device_id":"..."}`
  - `400 Bad Request` — invalid JSON, unsupported `schema_version`, or validation failure.
  - `401 Unauthorized` — missing/invalid/revoked bearer token.
  - `403 Forbidden` — non-RFC1918 source IP.
  - `413 Payload Too Large` — exceeded max body size.
  - `429 Too Many Requests` — rate limit exceeded.

The endpoint never returns inventory data, commands, or script updates.

## Identity & Matching Rules

Server resolves a device record in order:
1. `device_identity.smbios_uuid` (ignoring known garbage/placeholder values like `00000000-0000-0000-0000-000000000000` or `FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF`), paired with `serial` when needed (some OEM boards/VMs reuse placeholder UUIDs).
2. `device_identity.serial` (ignoring placeholder values like `To be filled by O.E.M.` / `Default string`).
3. Fallback: `hostname` + `domain` (flagged for review if ambiguous).

`mac_normalized` is stored lowercase colon-separated (`aa:bb:cc:dd:ee:ff`) or stripped 12-hex (implementation choice; pick one and enforce uniformly on ingest and Phase 2 pollers).

## Field Notes

- **`schema_version`:** Integer (`1`). Reject unknown major versions cleanly.
- **`platform`:** `"windows"` for v1 (future: `"linux"`, `"macos"`, `"chromeos"`).
- **`device_identity.product_type`:** Windows `Win32_OperatingSystem.ProductType` (`1` = workstation, `2` = domain controller, `3` = member server). Server uses this to default `role` to `desktop` or `server` when no manual override exists.
- **`software[]`:**
  - `scope`: `"machine"` (`HKLM` 64-bit / `WOW6432Node`) or `"user"` (`HKU` loaded or temporarily mounted `NTUSER.DAT`).
  - `install_user`: required when `scope == "user"`, omitted/null when `scope == "machine"`.
  - `is_component`: optional collector hint (`false` by default); server may also apply name-matching rules to mark runtimes/components for default UI filtering.
- **`network[]`:** Include physical NICs; virtual adapters may be included with `is_virtual: true` (or omitted by collector). Always keep Ethernet and Wi-Fi NICs even when disconnected so Phase 2 MAC matching has complete coverage.
- **`users.profiles[]`:** `username` normalized without domain prefix if local vs `DOMAIN\user` (prefer keeping `username` + optional `sid` so identically named local vs domain accounts don't collide).
- **Empty/unavailable fields:** Omit or set `null` rather than using sentinel strings like `"N/A"` or `"???"`.
- **Timestamps:** RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`); date-only fields as `YYYY-MM-DD`.

## Synthetic Example Payload

```json
{
  "schema_version": 1,
  "platform": "windows",
  "collector": {
    "name": "win-ps1",
    "version": "0.1.0",
    "run_context": "system_scheduled_task"
  },
  "collected_at": "2026-12-28T13:00:00Z",
  "device_identity": {
    "hostname": "LAB-PC-01",
    "fqdn": "LAB-PC-01.example.local",
    "domain": "example.local",
    "domain_joined": true,
    "smbios_uuid": "4c4c4544-0058-3010-8034-c2c04f323331",
    "serial": "SYNTH0001",
    "product_type": 1,
    "is_virtual": false,
    "manufacturer": "ExampleCorp",
    "model": "OptiBox 7000",
    "sku": "EX-7000-SFF"
  },
  "hardware": {
    "bios_version": "1.14.0",
    "cpu_model": "Intel(R) Core(TM) i5-12500",
    "cpu_cores": 6,
    "cpu_threads": 12,
    "ram_bytes": 17179869184,
    "dimms": [
      {
        "slot": "DIMM1",
        "capacity_bytes": 8589934592,
        "manufacturer": "ExampleMem",
        "part_number": "EM8G-DDR4"
      },
      {
        "slot": "DIMM2",
        "capacity_bytes": 8589934592,
        "manufacturer": "ExampleMem",
        "part_number": "EM8G-DDR4"
      }
    ],
    "disks": [
      {
        "index": 0,
        "model": "ExampleNVMe 512GB",
        "serial": "NVME-SYNTH-01",
        "media_type": "SSD",
        "size_bytes": 512110190592,
        "health_status": "Healthy"
      }
    ],
    "volumes": [
      {
        "disk_index": 0,
        "mount_point": "C:",
        "label": "Windows",
        "filesystem": "NTFS",
        "size_bytes": 510900000000,
        "free_bytes": 312400000000
      }
    ]
  },
  "os": {
    "name": "Microsoft Windows 11 Education",
    "version": "24H2",
    "build": "26100",
    "arch": "64-bit",
    "boot_mode": "UEFI",
    "secure_boot": true,
    "license_status": "Licensed",
    "license_channel": "VOLUME_KMSCLIENT",
    "last_boot_at": "2026-12-27T12:15:00Z"
  },
  "time": {
    "timezone": "Eastern Standard Time",
    "utc_offset_minutes": -300,
    "source": "dc01.example.local",
    "leap_indicator": 0,
    "stratum": 3,
    "offset_ms": 12.4,
    "sync_ok": true
  },
  "network": [
    {
      "name": "Ethernet",
      "mac": "02:00:00:11:22:33",
      "adapter_type": "ethernet",
      "is_virtual": false,
      "link_up": true,
      "link_speed_mbps": 1000,
      "ipv4": ["10.10.20.42/24"],
      "ipv6": ["fe80::200:ff:fe11:2233/64"],
      "gateway": "10.10.20.1",
      "dhcp_server": "10.10.1.10",
      "dns_servers": ["10.10.1.10", "10.10.1.11"],
      "dns_domain": "example.local"
    },
    {
      "name": "Wi-Fi",
      "mac": "02:00:00:11:22:34",
      "adapter_type": "wifi",
      "is_virtual": false,
      "link_up": false,
      "link_speed_mbps": null,
      "ipv4": [],
      "ipv6": [],
      "gateway": null,
      "dhcp_server": null,
      "dns_servers": [],
      "dns_domain": null
    }
  ],
  "updates": [
    { "kb_id": "KB5049622", "installed_on": "2026-12-10" },
    { "kb_id": "KB5048667", "installed_on": "2026-12-08" }
  ],
  "software": [
    {
      "name": "Google Chrome",
      "version": "131.0.6778.205",
      "publisher": "Google LLC",
      "arch": "x64",
      "scope": "machine",
      "install_user": null,
      "install_date": "2026-12-02",
      "source": "registry"
    },
    {
      "name": "Visual Studio Code (User)",
      "version": "1.96.2",
      "publisher": "Microsoft Corporation",
      "arch": "x64",
      "scope": "user",
      "install_user": "EXAMPLE\\jdoe",
      "install_date": "2026-11-18",
      "source": "registry_hive"
    }
  ],
  "users": {
    "current_user": "EXAMPLE\\jdoe",
    "profiles": [
      {
        "username": "EXAMPLE\\jdoe",
        "sid": "S-1-5-21-0000000000-0000000000-0000000000-1001",
        "last_use_at": "2026-12-28T12:45:00Z",
        "last_profile_write_at": "2026-12-28T12:40:00Z",
        "recent_logon_count": 14
      },
      {
        "username": "LocalAdmin",
        "sid": "S-1-5-21-1111111111-1111111111-1111111111-500",
        "last_use_at": "2026-12-01T15:10:00Z",
        "last_profile_write_at": "2026-12-01T15:12:00Z",
        "recent_logon_count": 1
      }
    ]
  },
  "printers": [
    "Microsoft Print to PDF"
  ],
  "displays": [],
  "collector_warnings": [
    "No monitor EDID found in SYSTEM session"
  ]
}
```
